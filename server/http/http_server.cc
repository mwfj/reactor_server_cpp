#include "http/http_server.h"
#include "http/http_status.h"
#include "http/push_helper.h"
#include "config/config_loader.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_web_bridge.h"
#include "net/dns_resolver.h"            // IsValidHostOrIpLiteral grammar
#include "upstream/upstream_manager.h"
#include "upstream/proxy_handler.h"
#include "auth/auth_manager.h"
#include "auth/upstream_http_client.h"
#include "observability/batch_span_processor.h"
#include "observability/counter.h"
#include "observability/metrics_catalog.h"
#include "observability/observability_manager.h"
#include "observability/observability_middleware.h"
#include "observability/observability_snapshot.h"
#include "observability/otlp_http_exporter.h"
#include "observability/otlp_transport.h"
#include "observability/periodic_metric_reader.h"
#include "auth/auth_middleware.h"
#include "circuit_breaker/circuit_breaker_manager.h"
#include "circuit_breaker/circuit_breaker_host.h"
#include "circuit_breaker/circuit_breaker_slice.h"
#include "upstream/pool_partition.h"
#include "log/logger.h"
#include "log/log_utils.h"
#include <netdb.h>                        // getaddrinfo (bind-host resolve)

// Definition of the per-thread sync push slot. See declaration in
// include/http/http_server.h. Initial value is nullptr — the helper
// HTTP2_PUSH_NAMESPACE::PushResource() returns -1 with a debug log
// when the slot is null (called outside any sync dispatch).
thread_local HTTP_CALLBACKS_NAMESPACE::ResourcePusher*
    HttpServer::current_sync_pusher_ = nullptr;

// Compute the wire body size for the given response under H1/H2
// bodyless-status semantics. HEAD requests + 1xx / 204 / 304 statuses
// always emit zero body; other statuses emit response.body.size()
// bytes (modulo HEAD-strip, which is applied at the wire level inside
// the connection handler). Mirrors the helper in
// http_connection_handler.cc but exposed here for FinalizeIfSnapshot.
static uint64_t ObsWireBodySize(const HttpResponse& response,
                                  bool was_head_request) noexcept {
    if (was_head_request) return 0;
    const int status = response.GetStatusCode();
    if (status >= 100 && status < 200) return 0;
    // 204 No Content / 205 Reset Content / 304 Not Modified all
    // forbid a body — HttpResponse::Serialize + the H2 submit path
    // suppress the body bytes on the wire, so observability must
    // record 0 even if a handler accidentally left a body on the
    // response object.
    if (status == HttpStatus::NO_CONTENT
        || status == HttpStatus::RESET_CONTENT
        || status == HttpStatus::NOT_MODIFIED) {
        return 0;
    }
    return static_cast<uint64_t>(response.GetBody().size());
}

// static
void HttpServer::FinalizeIfSnapshot(HttpRequest& request,
                                      HttpResponse& response,
                                      std::string error_type) {
    // Both gRPC wraps MUST run BEFORE the snapshot captures the status
    // so observability records the post-bridge wire shape (Trailers-Only
    // OR in-stream trailer frame for gRPC-Web) rather than the pre-
    // synthesis HTTP status. Idempotent — the gRPC reject wrap short-
    // circuits on !req.is_grpc_ or already-Trailers-Only; the gRPC-Web
    // rewrite short-circuits on !req.is_grpc_web_ or already-rewritten
    // (IsGrpcWebRewritten).
    //
    // H1 vs H2 wrap-ownership asymmetry: FinalizeIfSnapshot owns BOTH
    // wraps for H1 paths because H1 finalizes BEFORE wire submit. H2
    // callsites run both wraps explicitly BEFORE SubmitResponse because
    // H2 ordering requires submit-then-finalize for correctness — the
    // defense-in-depth wraps here still cover H2 too (idempotent), but
    // the authoritative wrap on H2 is at the callsite.
    GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(request, response);
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(request, response);

    if (!request.obs_snapshot) return;
    auto& snap = *request.obs_snapshot;
    auto mgr = snap.manager.lock();
    if (!mgr) return;  // manager torn down before finalize — kill loop ran.
    const bool was_head = (request.method == "HEAD");
    const uint64_t wire_body_size = ObsWireBodySize(response, was_head);
    const int status = response.GetStatusCode();
    mgr->FinalizeFromSnapshot(snap, status, wire_body_size,
                               std::move(error_type));
}

// Factory for the H2 ResourcePusher closure. Both the async (bound on
// the AsyncHandler signature) and sync (installed into
// HttpServer::current_sync_pusher_) paths need the same weak_ptr +
// stream_id capture; factoring here avoids drift between them and keeps
// the binding logic in one place.
static HTTP_CALLBACKS_NAMESPACE::ResourcePusher
MakeH2ResourcePusher(std::weak_ptr<Http2ConnectionHandler> h2_weak,
                     int32_t stream_id) {
    return [h2_weak, stream_id](const std::string& method,
                                 const std::string& scheme,
                                 const std::string& authority,
                                 const std::string& path,
                                 const HttpResponse& resp) -> int32_t {
        auto h2 = h2_weak.lock();
        if (!h2) return -1;
        return h2->PushResource(stream_id, method, scheme,
                                authority, path, resp);
    };
}

namespace HTTP2_PUSH_NAMESPACE {

int32_t PushResource(const std::string& method,
                     const std::string& scheme,
                     const std::string& authority,
                     const std::string& path,
                     const HttpResponse& response) {
    auto* p = HttpServer::current_sync_pusher_;
    if (!p || !*p) {
        // No active sync dispatch on this thread, or the pusher slot
        // was installed but the closure itself is empty. Either way,
        // treat as "push not available right now" rather than crashing.
        logging::Get()->debug(
            "HTTP2_PUSH_NAMESPACE::PushResource called outside a sync dispatch; ignored");
        return -1;
    }
    return (*p)(method, scheme, authority, path, response);
}

}  // namespace HTTP2_PUSH_NAMESPACE

// RAII guard: decrements an atomic counter on scope exit. Used in request
// dispatch callbacks to ensure active_requests_ is decremented even on throw.
// Takes the shared_ptr by reference so the guard doesn't extend the atomic's
// lifetime on its own — only the async completion callback needs that.
struct RequestGuard {
    std::shared_ptr<std::atomic<int64_t>>& counter;
    bool armed = true;
    ~RequestGuard() { if (armed) counter->fetch_sub(1, std::memory_order_relaxed); }
    // Disarm so the decrement does NOT fire on scope exit. Used by async
    // routes: the request is logically still in-flight after the handler
    // returns, and active_requests_ must stay elevated until the
    // completion callback fires. The callback path handles the decrement.
    void release() { armed = false; }
    RequestGuard(const RequestGuard&) = delete;
    RequestGuard& operator=(const RequestGuard&) = delete;
};

static std::string LowerHeaderName(const std::string& name) {
    std::string lower(name);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return lower;
}

// Snapshot of the three X-Auth-* debug response headers that
// AuthManager::RecordVerdict stamps on the middleware response when
// auth.debug_response_headers=true. Captured BEFORE the sync route
// handler runs so we can re-stamp dropped values AFTER it returns —
// some handlers do `response = HttpResponse::Ok().Body(...)` which
// wholesale-replaces the response object and wipes middleware-set
// headers. The async path already merges middleware headers; this
// keeps sync ALLOW responses honoring the same debug-header contract.
struct DebugAuthHeaderCapture {
    std::string decision;
    std::string issuer;
    std::string cache;
    bool empty() const noexcept {
        return decision.empty() && issuer.empty() && cache.empty();
    }
};

static DebugAuthHeaderCapture CaptureDebugAuthHeaders(
        const HttpResponse& resp) {
    DebugAuthHeaderCapture out;
    for (const auto& h : resp.GetHeaders()) {
        const std::string lower = LowerHeaderName(h.first);
        if (lower == "x-auth-decision") {
            out.decision = h.second;
        } else if (lower == "x-auth-issuer") {
            out.issuer = h.second;
        } else if (lower == "x-auth-cache") {
            out.cache = h.second;
        }
    }
    return out;
}

// Re-stamp captured X-Auth-* headers ONLY if the post-handler response
// no longer carries them. Handler-set values win on collision (matches
// the MergeAsyncResponseHeaders semantic for the async path). No-op
// when nothing was captured (debug_response_headers=false steady state
// path) so the cost is one GetHeaders() iteration in that case.
static void RestoreDebugAuthHeaders(HttpResponse& resp,
                                      const DebugAuthHeaderCapture& cap) {
    if (cap.empty()) return;
    bool has_decision = false;
    bool has_issuer = false;
    bool has_cache = false;
    for (const auto& h : resp.GetHeaders()) {
        const std::string lower = LowerHeaderName(h.first);
        if (lower == "x-auth-decision") has_decision = true;
        else if (lower == "x-auth-issuer") has_issuer = true;
        else if (lower == "x-auth-cache") has_cache = true;
    }
    if (!has_decision && !cap.decision.empty()) {
        resp.Header("X-Auth-Decision", cap.decision);
    }
    if (!has_issuer && !cap.issuer.empty()) {
        resp.Header("X-Auth-Issuer", cap.issuer);
    }
    if (!has_cache && !cap.cache.empty()) {
        resp.Header("X-Auth-Cache", cap.cache);
    }
}

namespace {

// Build the resume callback for a suspended async-middleware request.
// Shared by the H1 and H2 paths — the outer scaffolding (handle.lock,
// GetConnection guard, payload heap-copy, RunOnDispatcher, cancelled
// check, exception-safe finalizer + DispatchHandler, do_bookkeeping)
// is identical between the two; only three protocol-specific callables
// differ:
//
//   pre_dispatch(handle) -> bool
//     Runs after the cancelled-check, before the dispatch try-block.
//     Return false to drop the resume (do_bookkeeping fires, no submit).
//     May have side effects.
//       H1: returns h.IsAsyncResponsePending().
//       H2: erases the stream's abort hook and returns true.
//
//   tweak_response(resp, threw)
//     Runs after the try/catch, before submit. Lets the protocol layer
//     stamp Connection: close (H1) or no-op (H2) based on shutdown
//     state and whether the user handler threw.
//
//   submit(handle, req, resp, error_type)
//     Sends the final response AND owns the FinalizeIfSnapshot call.
//     Each protocol's submit decides the finalize ordering:
//       H1: FinalizeIfSnapshot BEFORE CompleteAsyncResponse — that
//           call replays deferred_pending_buf_ which can synchronously
//           start the next pipelined request, so the finalize must
//           land first to avoid racing with request B's snapshot.
//       H2: FinalizeIfSnapshot AFTER SubmitStreamResponse — submit
//           returns the nghttp2 result, and even on success the post-
//           submit flush can discard frames if the peer batched
//           RST_STREAM. The H2 submit checks the actual wire outcome
//           via WasStreamClosedSuccessfully and finalizes accordingly.
//     `error_type` is computed by MakeAsyncResumeCallback (handler_threw
//     / rejected_by_async_middleware / "" on success-shaped) and passed
//     through verbatim so each path can decide whether to override on
//     wire-level failure.
//
// Lifetime: state, req, resp are shared_ptrs captured by value; HandlerT
// is held weakly and re-locked at each invocation so a torn-down
// connection short-circuits to bookkeeping cleanup.
template <typename HandlerT, typename PreDispatch,
          typename TweakResp, typename SubmitFn>
std::function<void(HttpRouter::AsyncMiddlewarePayload)>
MakeAsyncResumeCallback(
        HttpRouter& router,
        std::weak_ptr<HandlerT> handler_weak,
        std::shared_ptr<HttpRequest> req,
        std::shared_ptr<HttpResponse> resp,
        std::shared_ptr<HttpRouter::AsyncPendingState> state,
        PreDispatch pre_dispatch,
        TweakResp tweak_response,
        SubmitFn submit) {
    return [&router, handler_weak, req, resp, state,
            pre_dispatch = std::move(pre_dispatch),
            tweak_response = std::move(tweak_response),
            submit = std::move(submit)]
        (HttpRouter::AsyncMiddlewarePayload payload) mutable {
        auto do_bookkeeping = [state]() { state->DecrementOnce(); };
        auto handle = handler_weak.lock();
        if (!handle) { do_bookkeeping(); return; }
        auto conn = handle->GetConnection();
        if (!conn) { do_bookkeeping(); return; }
        auto shared_payload =
            std::make_shared<HttpRouter::AsyncMiddlewarePayload>(
                std::move(payload));
        conn->RunOnDispatcher(
            [&router, handle, req, resp, state, shared_payload, do_bookkeeping,
             pre_dispatch, tweak_response, submit]() mutable {
            if (state->cancelled()) { do_bookkeeping(); return; }
            if (!pre_dispatch(*handle)) { do_bookkeeping(); return; }
            // Aborted-body guard: if the inbound body-stream was aborted
            // during the async-middleware suspend window (body-size
            // enforcement fired, client disconnected mid-upload, or parser
            // error mid-body), the request body is invalid and we MUST NOT
            // forward it to the route handler. Map the abort reason to the
            // appropriate HTTP status: body-size-limit overflow → 413
            // PayloadTooLarge; any other abort → 400 BadRequest.
            // tweak_response(err, threw=true) adds Connection: close on H1
            // (H2's tweak_response is a no-op). ClearStreamingUploadInFlight
            // is real on H1, a no-op on H2.
            if (req->body_stream && req->body_stream->Aborted()) {
                const std::string& reason = req->body_stream->AbortReason();
                HttpResponse err;
                const char* outcome_tag;
                if (reason == "body_size_limit_exceeded") {
                    err = HttpResponse::PayloadTooLarge();
                    outcome_tag = "streaming_body_size_limit_during_async";
                } else {
                    err = HttpResponse::BadRequest();
                    outcome_tag = "streaming_body_aborted_during_async";
                }
                // gRPC final-emission wrap on the body-abort branch.
                // Mirrors the post-handler wrap at the bottom of this
                // closure — body-size-exceeded / body-aborted on a
                // gRPC route must become Trailers-Only RESOURCE_EXHAUSTED
                // / INTERNAL rather than a plain HTTP 413 / 400. No-op
                // for non-gRPC requests (the wrapper short-circuits on
                // `!req.is_grpc_`).
                GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(*req, err);
                const int err_status = err.GetStatusCode();
                tweak_response(err, /*threw=*/true);
                err.ClearDeferred();
                handle->ClearStreamingUploadInFlight();
                try {
                    submit(*handle, *req, err, std::string{outcome_tag});
                } catch (const std::exception& e) {
                    logging::Get()->error(
                        "Failed to send {} after body-abort-during-async: {}",
                        err_status, e.what());
                    HttpServer::FinalizeIfSnapshot(*req, err, "submit_failed");
                }
                do_bookkeeping();
                return;
            }
            // Mirror the sync-path catch in HttpConnectionHandler: on
            // user-handler / finalizer throw, replace the in-flight
            // response with a generic 500 so the client always gets a
            // reply and active_requests_ is released via do_bookkeeping
            // at the end. Never leak e.what() over the wire.
            bool threw = false;
            try {
                if (shared_payload->finalizer) {
                    shared_payload->finalizer(*req, *resp);
                }
                if (shared_payload->result ==
                        HttpRouter::AsyncMiddlewareResult::PASS) {
                    // Snapshot X-Auth-* before the user handler runs;
                    // a handler that does `response = HttpResponse::Ok()...`
                    // wipes the middleware-stamped debug headers, mirroring
                    // the sync ALLOW path that uses the same Capture/Restore
                    // helpers (search for CaptureDebugAuthHeaders below).
                    const auto auth_hdrs = CaptureDebugAuthHeaders(*resp);
                    if (!router.DispatchHandler(*req, *resp)) {
                        resp->Status(HttpStatus::NOT_FOUND).Text("Not Found");
                    }
                    RestoreDebugAuthHeaders(*resp, auth_hdrs);
                }
            } catch (const std::exception& e) {
                threw = true;
                logging::Get()->error(
                    "Exception in resumed request handler: {}", e.what());
                *resp = HttpResponse::InternalError();
            }
            // gRPC final-emission wrap (async-resume path). Mirrors the
            // sync H1 and the H2 dispatch sites — every middleware
            // reject 4xx/5xx becomes Trailers-Only on a gRPC request.
            // No-op for non-gRPC paths / 2xx responses.
            GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(*req, *resp);
            tweak_response(*resp, threw);
            // Compute error_type but DO NOT finalize here — each
            // protocol's submit owns the finalize call (see the
            // SubmitFn contract docstring above for why H1 wants
            // finalize-before-submit and H2 wants finalize-after-
            // submit).
            std::string error_type;
            if (threw) {
                error_type = "handler_threw";
            } else if (shared_payload->result ==
                           HttpRouter::AsyncMiddlewareResult::DENY) {
                error_type = "rejected_by_async_middleware";
            }
            try {
                submit(*handle, *req, *resp, std::move(error_type));
            } catch (const std::exception& e) {
                logging::Get()->error(
                    "Exception sending resumed response: {}", e.what());
                // submit() owns the FinalizeIfSnapshot call; pre_dispatch
                // already erased the H2 abort hook, so a throw here
                // would leave neither success-finalize nor
                // client_disconnect-finalize landing — the snapshot
                // would stay registered until the shutdown kill loop.
                // Defensively finalize as "submit_failed"; the CAS gate
                // makes this idempotent against any partial finalize
                // submit may have done before the throw.
                HttpServer::FinalizeIfSnapshot(*req, *resp, "submit_failed");
            }
            do_bookkeeping();
        });
    };
}

}  // namespace

// Thread-local scope flag that lets MarkServerReady's internal
// registration pass (pending_proxy_routes_ + RegisterProxyRoutes) call
// back through the public entry points without tripping the startup
// gate. Only MarkServerReady sets this — and only on its own dispatcher
// thread — so user-threaded Post()/Proxy() calls on other threads still
// see the gate closed.
static thread_local bool tls_internal_registration_pass = false;

struct InternalRegistrationScope {
    InternalRegistrationScope() { tls_internal_registration_pass = true; }
    ~InternalRegistrationScope() { tls_internal_registration_pass = false; }
    InternalRegistrationScope(const InternalRegistrationScope&) = delete;
    InternalRegistrationScope& operator=(const InternalRegistrationScope&) = delete;
};

// Collects (method, patterns) pairs during proxy route pre-checking.
// Used by both Proxy() and RegisterProxyRoutes() to filter per-(method,
// pattern) collisions atomically before any RouteAsync call mutates the
// router.
struct MethodRegistration {
    std::string method;
    std::vector<std::string> patterns;
};

// Ceiling division: convert a timeout in milliseconds to whole seconds,
// rounding up. Used for sizing a cap / upper bound (e.g., the async
// deferred safety cap) where we want strict "at least as large as the
// input ms." The naive `(ms + 999) / 1000` on plain int overflows for
// ms values near INT_MAX — ConfigLoader::Validate does not currently
// cap these fields, so an operator typo like response_timeout_ms=
// 2147483647 would drive the result negative. Promoting to int64_t
// and saturating to INT_MAX keeps the rounding safe and monotonic.
//
// Returns at least 1 and at most INT_MAX.
static int CeilMsToSec(int ms) {
    if (ms <= 0) return 1;
    int64_t sec64 = (static_cast<int64_t>(ms) + 999) / 1000;
    if (sec64 > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    if (sec64 < 1) return 1;
    return static_cast<int>(sec64);
}

// Normalize a route pattern for dedup comparison by stripping all param
// and catch-all names. E.g., "/api/:id/users/*rest" → "/api/:/users/*".
// This way, semantically identical routes with different param names
// (like /api/:id/*rest vs /api/:user/*tail) produce the same dedup key.
// Regex constraints like :id([0-9]+) are PRESERVED — the route trie treats
// /users/:id([0-9]+) and /users/:name([a-z]+) as distinct routes, so the
// dedup key must distinguish them too.
static std::string NormalizeRouteForDedup(const std::string& pattern) {
    std::string result;
    result.reserve(pattern.size());
    size_t i = 0;
    while (i < pattern.size()) {
        bool at_seg_start = (i == 0) || (result.back() == '/');
        if (at_seg_start && pattern[i] == ':') {
            result += ':';
            ++i;
            // Skip param name (until '/', '(' for regex constraint, or end)
            while (i < pattern.size() && pattern[i] != '/' && pattern[i] != '(') {
                ++i;
            }
            // Preserve regex constraint if present: "([0-9]+)".
            // Balance nested parentheses, mirroring route_trie::ExtractConstraint.
            if (i < pattern.size() && pattern[i] == '(') {
                int depth = 0;
                while (i < pattern.size()) {
                    char c = pattern[i];
                    // Handle backslash escapes like \( \) so they don't affect depth
                    if (c == '\\' && i + 1 < pattern.size()) {
                        result += c;
                        result += pattern[i + 1];
                        i += 2;
                        continue;
                    }
                    if (c == '(') ++depth;
                    else if (c == ')') --depth;
                    result += c;
                    ++i;
                    if (depth == 0) break;
                }
            }
        } else if (at_seg_start && pattern[i] == '*') {
            result += '*';
            // Skip catch-all name (rest of string — catch-all must be last)
            break;
        } else {
            result += pattern[i];
            ++i;
        }
    }
    return result;
}

// Generate a catch-all param name that doesn't collide with existing
// param names in the route pattern. Starts with "proxy_path", falls
// back to "_proxy_tail", then appends numeric suffixes.
static std::string GenerateCatchAllName(const std::string& pattern) {
    auto has_param = [&](const std::string& name) {
        return pattern.find(":" + name) != std::string::npos;
    };
    if (!has_param("proxy_path")) return "proxy_path";
    if (!has_param("_proxy_tail")) return "_proxy_tail";
    for (int i = 0; i < 100; ++i) {
        std::string candidate = "_pp" + std::to_string(i);
        if (!has_param(candidate)) return candidate;
    }
    return "_proxy_fallback";  // extremely unlikely
}

// Headers that can legitimately appear multiple times in a response. When
// merging middleware + handler/upstream headers in the async completion
// path, these names are preserved from BOTH sources (so middleware-added
// caching/policy headers aren't silently dropped when the upstream also
// emits the same name). All other headers are treated as single-value and
// the handler/upstream wins (middleware copy is dropped to avoid invalid
// duplicates like two Content-Type or two Location headers).
//
// Includes Set-Cookie / authenticate headers that literally cannot be
// combined into one line (RFC 6265, RFC 7235) plus common list-based
// response headers that often carry gateway/middleware-added values
// alongside upstream values (Cache-Control, Link, Via, Vary, Warning,
// Allow, Content-Language).
static bool IsRepeatableResponseHeader(const std::string& name) {
    std::string lower(name);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return lower == "set-cookie" ||
           lower == "www-authenticate" ||
           lower == "proxy-authenticate" ||
           lower == "cache-control" ||
           lower == "link" ||
           lower == "via" ||
           lower == "warning" ||
           lower == "vary" ||
           lower == "allow" ||
           lower == "content-language";
}

struct TopLevelAuthPolicyMergeResult {
    std::vector<AUTH_NAMESPACE::AuthPolicy> policies;
    bool topology_changed = false;
};

// Preserve the LIVE top-level auth policy topology across SIGHUP. Top-level
// policy fields (enabled / applies_to / issuers / required_scopes /
// required_audience / on_undetermined / realm) are live-reloadable BY
// IDENTITY, using stable `name` (required + uniqueness enforced by the
// top-level-policy validator).
//
// The hazardous case is a policy edit whose staged `issuers[]` references
// an issuer that isn't in the LIVE AuthManager::issuers_ map (issuer add
// is restart-required). Operators typically edit staged peer fields
// (`required_audience`, `required_scopes`, `on_undetermined`, `realm`,
// `applies_to`, `enabled`) TO MATCH the new issuer in the same reload.
// A partial-apply that took the staged peers while pinning issuers to
// the live list would apply new-issuer-tuned rules to old-issuer traffic
// → 401/403 on previously-working tokens. The fix is **whole-policy
// defer** for that case: preserve the ENTIRE live policy for that
// identity, not just the issuers list.
//
// Rules:
//   - Edit (name matches live): if staged.issuers[] ⊆ live_issuer_names,
//     commit staged wholesale (all reloadable fields take effect). If
//     ANY staged issuer is non-live, preserve the ENTIRE live policy
//     and flag topology_changed.
//   - Removed (live name absent in staged): drop from the live matcher.
//     Removal is the operator's explicit intent and is live-reloadable
//     per the design; no topology_changed flag.
//     EXCEPTION (prefix-scoped): if the same reload has a DEFERRED add
//     (enabled, issuers-non-live) whose applies_to shares SOME prefixes
//     with the removed live policy, preserve a TRIMMED copy of the live
//     policy covering only the overlapping prefixes (+ topology_changed).
//     Non-overlapping prefixes still drop — operator's explicit removal
//     of unrelated coverage takes effect. Example: live A has
//     applies_to=["/admin/", "/internal/"]; deferred replacement covers
//     only /admin/ ⇒ preserve A' with applies_to=["/admin/"] and drop
//     /internal/ coverage. Rationale: whole-policy preserve would keep
//     unrelated coverage alive on prefixes the operator asked to
//     unprotect.
//   - Renamed: surfaces here as live-removal of the old name + add of
//     the new name. Under the prefix-scoped preserve, the live matcher
//     keeps old-name coverage whenever the add's issuers aren't live
//     yet AND both policies share a prefix; when the add CAN go live,
//     the old name drops and the new name commits — net matcher swap
//     with unchanged coverage.
//   - Added (staged name absent in live): if staged.issuers[] ⊆
//     live_issuer_names, commit live (append to merged vector). If any
//     staged issuer is non-live, defer the SINGLE policy add (don't
//     enter merged vector) and flag topology_changed. Per-add gating —
//     unrelated adds whose issuers are all live still apply immediately.
//
// Live vector ORDER is preserved for matched identities; new live-safe
// adds append at the end. Longest-prefix matching is the sole runtime
// tie-breaker, so vector order only affects inert cases.
static TopLevelAuthPolicyMergeResult MergeTopLevelAuthPoliciesPreservingLiveTopology(
        const std::vector<AUTH_NAMESPACE::AuthPolicy>& live_policies,
        const std::vector<AUTH_NAMESPACE::AuthPolicy>& staged_policies,
        const std::unordered_set<std::string>& live_issuer_names) {
    TopLevelAuthPolicyMergeResult out;
    out.policies.reserve(live_policies.size());

    auto issuers_all_live = [&](const AUTH_NAMESPACE::AuthPolicy& p) {
        // Fail-closed when there is no live auth runtime but the policy
        // names issuers: the policy can't match anything safely, so
        // whole-policy defer (matches "never fail open" — rules file).
        // Empty staged issuers are fine — a policy with no issuer refs
        // matches nothing anyway; no identity-check is meaningful.
        if (p.issuers.empty()) return true;
        if (live_issuer_names.empty()) return false;
        for (const auto& iss : p.issuers) {
            if (live_issuer_names.count(iss) == 0) return false;
        }
        return true;
    };

    // Index staged by name for O(1) lookup. Duplicate names are rejected
    // at ConfigLoader::Validate time (uniqueness is load-bearing for this
    // merge — without it a collision would silently bind two live
    // policies to the same staged entry).
    std::unordered_map<std::string, const AUTH_NAMESPACE::AuthPolicy*>
        staged_by_name;
    staged_by_name.reserve(staged_policies.size());
    for (const auto& p : staged_policies) {
        staged_by_name.emplace(p.name, &p);
    }

    // Index live policies by name so the staged walks below don't need
    // O(N*M) lookups against live_policies.
    std::unordered_set<std::string> live_names;
    live_names.reserve(live_policies.size());
    for (const auto& live : live_policies) live_names.insert(live.name);

    // Pre-pass: collect applies_to prefixes from DEFERRED ENABLED adds.
    // A deferred add = staged policy whose name is absent from live AND
    // whose issuers reference a non-live issuer. These prefixes are the
    // ones where a concurrent REMOVE of a live policy would leave an
    // auth-coverage gap — the operator's replacement can't go live this
    // cycle, so dropping the old entry on the same prefix would silently
    // unprotect it until restart.
    //
    // Disabled deferred adds don't participate — they never enter the
    // matcher, so no preserve is needed to avoid a gap.
    //
    // Scope is PER-PREFIX (not blanket): an unrelated removed policy on
    // a different prefix still drops as intended by the operator. This
    // also prevents shadowing: a new live-commitable add on the same
    // prefix as a removed policy can't be overshadowed by the old
    // preserved entry, because the removed entry only preserves when a
    // DEFERRED add shares its prefix (and the new live add committed
    // this cycle is in the output ahead of any preserve).
    std::unordered_set<std::string> deferred_add_prefixes;
    for (const auto& p : staged_policies) {
        if (live_names.count(p.name) != 0) continue;  // edit, handled later
        if (!p.enabled) continue;                      // inert, no matcher role
        if (issuers_all_live(p)) continue;             // live-committable add
        for (const auto& pref : p.applies_to) {
            deferred_add_prefixes.insert(pref);
        }
    }

    auto overlap_with_deferred =
        [&](const AUTH_NAMESPACE::AuthPolicy& live_p) {
            std::vector<std::string> out_prefixes;
            if (deferred_add_prefixes.empty()) return out_prefixes;
            out_prefixes.reserve(live_p.applies_to.size());
            for (const auto& pref : live_p.applies_to) {
                if (deferred_add_prefixes.count(pref)) {
                    out_prefixes.push_back(pref);
                }
            }
            return out_prefixes;
        };

    // EDIT pass.
    for (const auto& live : live_policies) {
        auto it = staged_by_name.find(live.name);
        if (it == staged_by_name.end()) {
            // Staged removed or renamed this policy. Default: drop
            // (live-reloadable removal). BUT if the SAME reload has a
            // DEFERRED ADD covering SOME of this
            // policy's prefixes, treat those specific prefixes as a
            // migration-in-progress and preserve a TRIMMED copy of the
            // live policy that only covers the overlapping prefixes.
            // Non-overlapping prefixes (the operator's explicit removals
            // of unrelated coverage) actually drop. Whole-policy preserve
            // would keep unrelated coverage alive — e.g. live A has
            // applies_to=["/admin/", "/internal/"] and deferred staged
            // replacement covers only /admin/ ⇒ /internal/ must drop
            // because that's what the operator asked for.
            auto preserved_prefixes = overlap_with_deferred(live);
            if (!preserved_prefixes.empty()) {
                out.topology_changed = true;
                AUTH_NAMESPACE::AuthPolicy trimmed = live;
                trimmed.applies_to = std::move(preserved_prefixes);
                out.policies.push_back(std::move(trimmed));
            }
            continue;
        }
        const auto& staged = *it->second;
        if (!issuers_all_live(staged)) {
            // Issuer-refs point at non-live issuers. Two sub-cases:
            //
            // A) staged.enabled=true — whole-policy defer. Applying
            //    staged peer fields
            //    (required_audience, required_scopes, etc.) against
            //    traffic still flowing through the OLD live issuer
            //    would 401/403 previously-working tokens. Preserve the
            //    entire live policy for this identity.
            //
            // B) staged.enabled=false — the operator asked to DISABLE
            //    the policy. A disabled policy doesn't enforce, so the
            //    non-live-issuer-ref concern doesn't apply: there's no
            //    traffic this policy will validate until the operator
            //    re-enables post-restart. Preserving the live enabled
            //    entry here would ignore the disable request — the
            //    policy would keep enforcing on the existing prefix
            //    until restart, silently overriding the operator's
            //    explicit intent. Commit the staged disable live.
            if (staged.enabled) {
                out.topology_changed = true;
                out.policies.push_back(live);
                continue;
            }
            // fall through to the live-commit path below: publishing a
            // disabled policy is a no-op for the matcher (disabled
            // entries are filtered out by BuildAppliedPolicyList), so
            // this is equivalent to removing the live coverage for
            // this identity — which IS what the operator asked for.
        }
        AUTH_NAMESPACE::AuthPolicy merged = staged;
        merged.name = live.name;
        out.policies.push_back(std::move(merged));
    }

    // ADDS (staged name absent in live). Per-add gating: live-safe adds
    // commit immediately; adds whose issuers reference a non-live issuer
    // defer per-policy. Runs regardless of whether the EDIT pass already
    // flagged topology_changed — per-add deferral is independent.
    for (const auto& p : staged_policies) {
        if (live_names.count(p.name) != 0) continue;
        if (!issuers_all_live(p)) {
            out.topology_changed = true;
            continue;
        }
        out.policies.push_back(p);
    }

    return out;
}

static AUTH_NAMESPACE::AuthConfig BuildLiveAppliedAuthConfig(
        const AUTH_NAMESPACE::AuthConfig& live_auth,
        const AUTH_NAMESPACE::AuthConfig& staged_auth,
        std::vector<AUTH_NAMESPACE::AuthPolicy> live_top_level_policies) {
    AUTH_NAMESPACE::AuthConfig applied = live_auth;
    applied.enabled = staged_auth.enabled;
    applied.debug_response_headers = staged_auth.debug_response_headers;
    applied.issuers = staged_auth.issuers;
    applied.forward = staged_auth.forward;
    applied.policies = std::move(live_top_level_policies);
    // Process-local HMAC key material is startup-only.
    applied.hmac_cache_key_env = live_auth.hmac_cache_key_env;
    return applied;
}

static HttpResponse MergeAsyncResponseHeaders(
    const HttpResponse& final_resp,
    const std::vector<std::pair<std::string, std::string>>& mw_headers) {
    HttpResponse merged;
    merged.Status(final_resp.GetStatusCode(),
                  final_resp.GetStatusReason());
    merged.Body(final_resp.GetBody());
    if (final_resp.IsContentLengthPreserved()) {
        merged.PreserveContentLength();
    }
    // Preserve the Trailers-Only marker AND any attached trailer block
    // through the async-completion merge. Trailers + the marker were
    // previously dropped because this function pre-dated their
    // introduction (the static factory landed for the inbound HTTP /
    // headers path only). The buffered gRPC path attaches grpc-status
    // / grpc-message via HttpResponse::Trailer() and synthesized
    // Trailers-Only responses set the marker — both must survive the
    // merge or downstream H2 emission has nothing to forward.
    if (final_resp.IsTrailersOnly()) {
        merged.MarkTrailersOnly();
    }
    for (const auto& [k, v] : final_resp.GetTrailers()) {
        merged.Trailer(k, v);
    }
    // Preserve the gRPC-Web bridge-rewritten marker. The async-completion
    // closure calls MaybeSynthesizeGrpcRejectFromHttpStatus which guards on
    // IsGrpcWebRewritten() to avoid clobbering the upstream's grpc-status that
    // already lives in the in-body trailer frame. Without this copy the guard
    // would miss: the merged response is a fresh HttpResponse with the flag
    // cleared, so the synthesis would overwrite the authoritative grpc-status.
    if (final_resp.IsGrpcWebRewritten()) {
        merged.MarkGrpcWebRewritten();
    }

    std::unordered_set<std::string> final_non_repeatable;
    std::vector<const std::pair<std::string, std::string>*> final_headers_to_append;
    final_headers_to_append.reserve(final_resp.GetHeaders().size());
    for (const auto& fh : final_resp.GetHeaders()) {
        if (IsRepeatableResponseHeader(fh.first)) {
            final_headers_to_append.push_back(&fh);
            continue;
        }
        std::string lower = LowerHeaderName(fh.first);
        if (final_non_repeatable.insert(std::move(lower)).second) {
            final_headers_to_append.push_back(&fh);
        }
    }
    for (const auto& mh : mw_headers) {
        std::string lower = LowerHeaderName(mh.first);
        if (!IsRepeatableResponseHeader(mh.first) &&
            final_non_repeatable.count(lower)) {
            continue;
        }
        merged.AppendHeader(mh.first, mh.second);
    }

    for (const auto* fh : final_headers_to_append) {
        merged.AppendHeader(fh->first, fh->second);
    }
    return merged;
}

class MiddlewareMergingStreamSenderImpl final
    : public HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::Impl {
public:
    using SendResult =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult;
    using AbortReason =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::AbortReason;
    using DrainListener =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::DrainListener;

    MiddlewareMergingStreamSenderImpl(
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender inner,
        std::vector<std::pair<std::string, std::string>> mw_headers)
        : inner_(std::move(inner)),
          mw_headers_(std::move(mw_headers)) {}

    int SendHeaders(const HttpResponse& headers_only_response) override {
        return inner_.SendHeaders(
            MergeAsyncResponseHeaders(headers_only_response, mw_headers_));
    }

    SendResult SendData(const char* data, size_t len) override {
        return inner_.SendData(data, len);
    }

    SendResult End(
        const std::vector<std::pair<std::string, std::string>>& trailers) override {
        return inner_.End(trailers);
    }

    void Abort(AbortReason reason) override {
        inner_.Abort(reason);
    }

    void SetDrainListener(DrainListener listener) override {
        inner_.SetDrainListener(std::move(listener));
    }

    void ConfigureWatermarks(size_t high_water_bytes) override {
        inner_.ConfigureWatermarks(high_water_bytes);
    }

    Dispatcher* GetDispatcher() override {
        return inner_.GetDispatcher();
    }

private:
    HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender inner_;
    std::vector<std::pair<std::string, std::string>> mw_headers_;
};

// Ensure the pattern has a NAMED catch-all so ProxyHandler can extract the
// strip_prefix tail from request.params. Handles three cases:
//   1. No catch-all          → append "/*<generated>"
//   2. Unnamed catch-all "*" → rewrite to "*<generated>" in place
//   3. Already named "*name" → return unchanged
// Without (2), patterns like /api/:version/* would leave catch_all_param_
// empty in ProxyHandler, and strip_prefix would fall back to static_prefix_
// stripping (only the leading static segment), misrouting every request.
static std::string EnsureNamedCatchAll(const std::string& pattern) {
    // Non-origin-form patterns (e.g. "*" for OPTIONS *) are treated as
    // EXACT static routes by RouteTrie::ParsePattern when they don't
    // start with '/'. Never rewrite them — "*" as a catch-all is only
    // meaningful at a segment boundary of an origin-form path.
    if (pattern.empty() || pattern.front() != '/') {
        return pattern;
    }

    bool has_catch_all = false;
    bool is_named = false;
    size_t catch_all_pos = std::string::npos;
    for (size_t i = 0; i < pattern.size(); ++i) {
        if (pattern[i] == '*' && (i == 0 || pattern[i - 1] == '/')) {
            has_catch_all = true;
            catch_all_pos = i;
            // Named if there's a character after '*' (catch-all must be last,
            // so anything after '*' is the name).
            is_named = (i + 1 < pattern.size());
            break;
        }
    }

    if (has_catch_all && is_named) {
        return pattern;
    }

    std::string generated = GenerateCatchAllName(pattern);

    if (!has_catch_all) {
        std::string result = pattern;
        if (result.empty() || result.back() != '/') result += '/';
        result += "*" + generated;
        return result;
    }

    // Unnamed catch-all: insert the generated name right after '*'.
    return pattern.substr(0, catch_all_pos + 1) + generated;
}

int HttpServer::ComputeTimerInterval(int idle_timeout_sec, int request_timeout_sec) {
    int idle_iv = idle_timeout_sec > 0
        ? std::max(idle_timeout_sec / 6, 1) : 0;
    int req_iv = request_timeout_sec > 0
        ? std::max(request_timeout_sec / 3, 1) : 0;
    // Both user timeouts disabled, but protocol-level deadlines (WS close
    // handshake 5s, HTTP close-drain 30s) still need the timer scan.
    int interval;
    if (idle_iv == 0 && req_iv == 0) interval = 5;
    else if (idle_iv == 0) interval = req_iv;
    else if (req_iv == 0) interval = idle_iv;
    else interval = std::min(idle_iv, req_iv);
    // Cap at 5s — the shortest protocol deadline (WS close-handshake 5s).
    // Protocol-level deadlines (WS close 5s, HTTP drain 30s) need the timer
    // scan regardless of idle/request timeout tuning. Without this cap,
    // large timeouts push the scan cadence past protocol deadlines.
    // Log rotation checks also run on this cadence; 5s is reasonable
    // (they use try_lock, near-zero cost when not due).
    static constexpr int PROTOCOL_DEADLINE_CAP = 5;
    return std::min(interval, PROTOCOL_DEADLINE_CAP);
}

bool HttpServer::HasPendingH1Output() {
    std::lock_guard<std::mutex> lck(conn_mtx_);
    for (const auto& [fd, http_conn] : http_connections_) {
        auto conn = http_conn->GetConnection();
        if (!conn || conn->IsClosing()) continue;
        // Use atomic flags as a race-free proxy for "output buffer not empty":
        // close_after_write is set by the close sweep, and cleared (via
        // ForceClose → IsClosing) when the buffer drains to zero. Reading
        // OutputBufferSize() directly would be UB (non-atomic std::string
        // read while dispatcher threads write).
        if (conn->IsCloseDeferred()) return true;
        // Deferred async responses (HTTP/1 async routes waiting on upstream
        // or other external work) are exempt from the close sweep. Their
        // completion callbacks still need to run and write their response,
        // so HttpServer::Stop()'s H1 drain loop must stay alive for them
        // too — otherwise the drain exits early, the event loops stop,
        // and the deferred response is silently dropped.
        if (conn->IsShutdownExempt()) return true;
    }
    return false;
}

std::unordered_set<std::string> HttpServer::LiveAuthIssuerNames() const {
    if (!auth_manager_) return {};
    return auth_manager_->LiveIssuerNames();
}

std::optional<AUTH_NAMESPACE::AuthManager::SnapshotView>
HttpServer::GetAuthSnapshot() const {
    if (!auth_manager_) return std::nullopt;
    return auth_manager_->SnapshotAll();
}

void HttpServer::MarkServerReady() {
    // Late stop gate: Start()'s Phase-A/B/C gates protect everything up
    // to net_server_.Start(). The ready callback (firing this method)
    // runs after net_server_'s reactor threads come up, which can be
    // AFTER a concurrent Stop() has already published stopping_=true
    // and stored server_ready_=false. Without this gate, the final
    // server_ready_.store(true) below silently overwrites Stop()'s
    // false store — test `DualStack: stopping_ release-store visible
    // before mutex acquire` flagged the race at ~1/10 rounds.
    // Acquire-load pairs with Stop's release-store on stopping_.
    if (stopping_.load(std::memory_order_acquire)) {
        logging::Get()->info(
            "MarkServerReady: stop requested before ready callback fired; "
            "skipping middleware install and server_ready_ flip");
        return;
    }

    // Bypass RejectIfServerLive for the internal registration pass below.
    // MarkServerReady runs on the dispatcher thread and is the ONLY
    // legitimate mutator of router_/pending_proxy_routes_ between Start()
    // and server_ready_ = true. The thread-local scope is narrow so a
    // user-threaded Post()/Proxy() call on another thread still sees the
    // gate closed (as intended).
    InternalRegistrationScope scope;

    // Assign dispatcher indices for upstream pool partition affinity
    const auto& dispatchers = net_server_.GetSocketDispatchers();
    for (size_t i = 0; i < dispatchers.size(); ++i) {
        dispatchers[i]->SetDispatcherIndex(static_cast<int>(i));
    }

    // Rate limit: always create manager + register middleware, even when
    // disabled or no zones. Reload() can enable/add zones later, and
    // middleware cannot be registered after MarkServerReady() returns.
    rate_limit_manager_ = std::make_unique<RateLimitManager>(rate_limit_config_);
    {
        RateLimitManager* rl = rate_limit_manager_.get();
        router_.PrependMiddleware([rl](
            HttpRequest& request, HttpResponse& response) -> bool {
            if (!rl->enabled()) return true;

            if (!rl->Check(request, response)) {
                if (rl->dry_run()) {
                    // Shadow mode: Check() already wrote Retry-After
                    // and RateLimit headers. Strip Retry-After because
                    // the request is being allowed through — leaving it
                    // would advertise a retry delay on a 200 response,
                    // which may trigger incorrect client backoff.
                    // The RateLimit headers are kept (they carry
                    // informational data on quota state).
                    response.RemoveHeader("Retry-After");
                    logging::Get()->info(
                        "Rate limit dry-run: would deny {} {} from {}",
                        request.method,
                        logging::SanitizePath(request.path),
                        request.client_ip);
                    return true;
                }
                int code = rl->status_code();
                response.Status(code);
                std::string reason = response.GetStatusReason();
                response.Header("Content-Type", "text/plain")
                        .Text(std::to_string(code) + " " + reason);
                return false;
            }
            return true;
        });
    }

    // Create upstream pool manager if upstreams are configured.
    // This is fatal: if upstreams are explicitly configured, the server
    // cannot serve proxy traffic without them. On failure, stop the server
    // (dispatchers are already running) and rethrow so the caller sees the
    // error instead of silently starting without upstream pools.
    if (!upstream_configs_.empty()) {
        try {
            // use the 3-arg production ctor with the
            // resolved-endpoint map built by HttpServer::Start's DNS
            // batch. UpstreamManager uses each resolved IP as the
            // pool's connect host and preserves the original
            // `upstream.host` for effective-SNI derivation.
            upstream_manager_ = std::make_unique<UpstreamManager>(
                upstream_configs_, dispatchers, upstream_resolved_);
            // Forward the observability manager into every PoolPartition
            // BEFORE CommitHttp2Snapshots (which may trigger partition-side
            // work) so pool gauge emits land on a wired manager. Pre-this-
            // call partitions stay quiet (obs_manager_ stays null inside
            // each partition); post-this-call every gauge / histogram emit
            // routes through the catalog.
            upstream_manager_->SetObservabilityManager(
                observability_manager_.get());
            // Initial H2 snapshot bootstrap. Reload uses the same path
            // for live propagation. Disabled-H2 entries publish a
            // shared_ptr<const Http2UpstreamConfig> with enabled=false
            // so observers see the off state explicitly.
            upstream_manager_->CommitHttp2Snapshots(upstream_configs_);
        } catch (...) {
            logging::Get()->error("Upstream pool init failed, stopping server");
            net_server_.Stop();
            throw;
        }
    }

    // Forward observability into peer subsystems whose emit sites do not
    // depend on upstream pool existence — DNS resolver (always present)
    // and rate-limit manager (created above unconditionally). Done after
    // the upstream block so the wire-up order is consistent regardless
    // of whether upstreams are configured.
    if (dns_resolver_) {
        dns_resolver_->SetObservabilityManager(observability_manager_.get());
    }
    if (rate_limit_manager_) {
        rate_limit_manager_->SetObservabilityManager(
            observability_manager_.get());
    }

    if (!upstream_configs_.empty()) {

        // Circuit breaker — built alongside the pool. One host per
        // configured upstream (regardless of enabled), with one slice
        // per dispatcher so hot-path TryAcquire is lock-free. Attached
        // to UpstreamManager via a non-owning pointer so ProxyTransaction
        // can reach it on the hot path via upstream_manager_->
        // GetCircuitBreakerManager(). The manager is declared AFTER
        // upstream_manager_ on HttpServer (see header) so teardown runs
        // breaker-first, which matches the dangling-pointer safety rule
        // in UpstreamManager::breaker_manager_.
        try {
            circuit_breaker_manager_ =
                std::make_unique<CIRCUIT_BREAKER_NAMESPACE::CircuitBreakerManager>(
                    upstream_configs_, dispatchers.size(), dispatchers,
                    observability_manager_.get());
            upstream_manager_->AttachCircuitBreakerManager(
                circuit_breaker_manager_.get());

            // Wire CLOSED→OPEN transition callbacks for every slice of every
            // host — regardless of `enabled=false`. 
            // A disabled slice never fires transitions (TryAcquire short-
            // circuits to ADMITTED); wiring the callback costs nothing but
            // lets a live reload flip enable=false→true without re-wiring.
            //
            // The callback routes trip events to the corresponding
            // PoolPartition's DrainWaitQueueOnTrip so queued waiters fail
            // fast with CHECKOUT_CIRCUIT_OPEN instead of waiting out the
            // open window. Each slice gets a distinct callback that
            // captures its (service, dispatcher_index) pair — we can't use
            // SetTransitionCallbackOnAllSlices because that would install a
            // single callback across slices that need different partition
            // lookups.
            //
            // Safe to capture raw `UpstreamManager*`: CircuitBreakerManager
            // destructs BEFORE UpstreamManager, and slice callbacks only fire on dispatcher threads 
            // which are stopped before either manager is destroyed. So any live callback
            // invocation sees a valid UpstreamManager.
            UpstreamManager* um = upstream_manager_.get();
            // Manager pointer for the metric-emit branch of the composed
            // transition callback. Lifetime: in HttpServer's declaration
            // order observability_manager_ is declared LAST and destructs
            // FIRST in reverse order — circuit_breaker_manager_ outlives it.
            // Safe to capture as raw pointer because slice transition
            // callbacks fire on dispatcher threads only, and dispatchers
            // are joined in HttpServer::Stop() BEFORE ~HttpServer runs
            // (Stop runs KillAndShutdownObservability + net_server_.Stop()
            // joining every dispatcher; ~HttpServer's member destruction
            // happens after Stop returns). No callback can fire between
            // dispatcher join and ~ObservabilityManager.
            auto* obs_mgr = observability_manager_.get();
            for (const auto& u : upstream_configs_) {
                auto* host = circuit_breaker_manager_->GetHost(u.name);
                if (!host) continue;
                std::string service = u.name;
                for (size_t i = 0; i < host->partition_count(); ++i) {
                    auto* slice = host->GetSlice(i);
                    if (!slice) continue;
                    // Capture the slice pointer so the callback can read
                    // the LIVE `dry_run` flag on every fire — operators
                    // can toggle dry_run via SIGHUP, and the drain
                    // decision must reflect the current setting, not a
                    // snapshot from server startup. Slice lifetime is
                    // tied to the manager (declared after upstream
                    // manager → destructs first), so the raw pointer
                    // outlives every possible callback invocation.
                    auto* slice_ptr = slice;
                    slice->SetTransitionCallback(
                        [um, service, i, slice_ptr, obs_mgr](
                                CIRCUIT_BREAKER_NAMESPACE::State old_s,
                                CIRCUIT_BREAKER_NAMESPACE::State new_s,
                                const char* trigger) {
                            // Metric emit — runs FIRST so a future throw
                            // in the drain path doesn't lose the
                            // observation. Drops silently when obs is not
                            // wired (manager null) or the catalog field
                            // is unbound. The synthetic OPEN→OPEN edge
                            // (trigger=dry_run_disabled) is treated as a
                            // real transition for the transitions counter
                            // but is a no-op for the gauge (old == new).
                            if (obs_mgr != nullptr) {
                                const auto& cat = obs_mgr->catalog();
                                const char* old_label =
                                    CIRCUIT_BREAKER_NAMESPACE::StateName(old_s);
                                const char* new_label =
                                    CIRCUIT_BREAKER_NAMESPACE::StateName(new_s);
                                if (cat.reactor_circuit_breaker_state
                                        != nullptr && old_s != new_s) {
                                    cat.reactor_circuit_breaker_state->Add(
                                        -1.0,
                                        {{"service", service},
                                         {"state", old_label}});
                                    cat.reactor_circuit_breaker_state->Add(
                                        +1.0,
                                        {{"service", service},
                                         {"state", new_label}});
                                }
                                if (cat.reactor_circuit_breaker_transitions
                                        != nullptr) {
                                    cat.reactor_circuit_breaker_transitions->Add(
                                        1.0,
                                        {{"service", service},
                                         {"from", old_label},
                                         {"to", new_label},
                                         {"trigger",
                                          trigger != nullptr ? trigger
                                                             : "unknown"}});
                                }
                            }
                            // Three drain triggers, all entering OPEN:
                            //   CLOSED→OPEN  : fresh trip; queued non-
                            //     probe waiters need CHECKOUT_CIRCUIT_OPEN
                            //     instead of waiting out the full open
                            //     window.
                            //   HALF_OPEN→OPEN : probe cycle re-tripped;
                            //     probe admissions passed ConsultBreaker
                            //     before CheckoutAsync, so saturated
                            //     pools can leave them queued. Without
                            //     draining they eventually dispatch to a
                            //     known-bad upstream.
                            //   OPEN→OPEN with trigger="dry_run_disabled"
                            //     : synthetic signal from
                            //     CircuitBreakerSlice::Reload when
                            //     dry_run flips true→false on a slice
                            //     that's still OPEN. The earlier trip
                            //     skipped the drain (shadow mode); now
                            //     enforcement is back on, queued
                            //     waiters from that period must be
                            //     flushed before the pool services
                            //     them. Real transitions never use this
                            //     trigger string with old==new==OPEN,
                            //     so there's no overlap with normal
                            //     state-machine signals.
                            //     (The slice intentionally does NOT
                            //     fire this signal in HALF_OPEN — see
                            //     CircuitBreakerSlice::Reload for why
                            //     valid probes must not be flushed.)
                            const bool normal_trip =
                                new_s == CIRCUIT_BREAKER_NAMESPACE::State::OPEN &&
                                (old_s == CIRCUIT_BREAKER_NAMESPACE::State::CLOSED ||
                                 old_s == CIRCUIT_BREAKER_NAMESPACE::State::HALF_OPEN);
                            const bool dry_run_disable_drain =
                                old_s == CIRCUIT_BREAKER_NAMESPACE::State::OPEN &&
                                new_s == CIRCUIT_BREAKER_NAMESPACE::State::OPEN &&
                                trigger != nullptr &&
                                std::strcmp(trigger,
                                            "dry_run_disabled") == 0;
                            if (!normal_trip && !dry_run_disable_drain) {
                                return;
                            }
                            // Dry-run shadow-mode contract: the slice
                            // log-but-admits would-reject decisions, so
                            // the wait-queue drain — which would
                            // deliver hard 503s (CHECKOUT_CIRCUIT_OPEN
                            // → RESULT_CIRCUIT_OPEN) to queued
                            // waiters — must also be a no-op while
                            // dry_run is true. Note: when this fires
                            // via the dry_run_disabled trigger, the
                            // slice's config_.dry_run was already
                            // updated to false in Reload BEFORE the
                            // synthetic callback, so this guard
                            // correctly does NOT skip the drain in
                            // that case.
                            if (slice_ptr && slice_ptr->config().dry_run) {
                                logging::Get()->info(
                                    "[dry-run] circuit breaker would drain "
                                    "wait queue on trip — skipping (shadow "
                                    "mode) service={} partition={}",
                                    service, i);
                                return;
                            }
                            if (auto* part = um->GetPoolPartition(
                                    service, i)) {
                                part->DrainWaitQueueOnTrip();
                            }
                        });
                }
            }
        } catch (...) {
            logging::Get()->error(
                "Circuit breaker init failed, stopping server");
            net_server_.Stop();
            throw;
        }

        // Ensure the timer cadence is fast enough for upstream connect timeouts.
        // SetDeadline stores a ms-precision deadline, but TimerHandler only fires
        // at the timer scan interval. If any upstream timeout is shorter
        // than the current scan interval, narrow the interval so timeouts
        // fire on time.
        int min_upstream_sec = UpstreamManager::ComputeMinUpstreamCadenceSec(upstream_configs_);
        if (min_upstream_sec < std::numeric_limits<int>::max()) {
            int current_interval = net_server_.GetTimerInterval();
            if (min_upstream_sec < current_interval) {
                net_server_.SetTimerInterval(min_upstream_sec);
                logging::Get()->debug("Timer interval reduced to {}s for "
                                      "upstream timeouts", min_upstream_sec);
            }
        }
    }

    // AuthManager — build AFTER upstream_manager_ (issuers reference
    // upstream pool names; the manager must be live for Issuer::Start to
    // resolve them) and BEFORE proxy route registration (ProxyHandler
    // ctor captures a non-owning auth_manager_ pointer). Skipped when
    // auth.enabled=false — downstream code handles null gracefully.
    //
    // Middleware install ordering:
    //   `PrependMiddleware` pushes to FRONT. Rate-limit was prepended
    //   earlier at the top of MarkServerReady, producing [rate_limit, ...].
    //   Prepending auth NOW — i.e. SECOND — makes auth the new front:
    //   [auth, rate_limit, ...]. Per-user rate-limit keys (future phase)
    //   can then key on the validated `sub`.
    // Construct AuthManager UNCONDITIONALLY at boot, even when
    // auth_config_ is entirely empty (no issuers, no policies,
    // enabled=false). InvokeMiddleware gates on master_enabled_ (set
    // from auth_config_.enabled) and returns pass-through when false;
    // empty issuer/policy maps make that gate trivially skip, so the
    // runtime cost is a handful of atomic loads per request.
    //
    // Why always: the middleware is only installable during
    // MarkServerReady (router_ is not safe for concurrent mutation
    // post-Start). If we skipped construction when all auth fields
    // were default, a later SIGHUP that adds `auth.enabled=true`
    // couldn't retroactively wire the middleware — the flip would log
    // success but every route would stay unauthenticated until a full
    // restart. Always-construct makes `auth.enabled: false → true`
    // genuinely live-reloadable per the documented contract.
    //
    // Issuer add/remove is still topology-restart: `AuthManager::Reload`
    // rejects issuer-set deltas and warns "restart required." That's
    // unchanged — this fix only closes the "no AuthManager at boot"
    // silent-no-op gap.
    try {
        auth_manager_ = std::make_unique<AUTH_NAMESPACE::AuthManager>(
            auth_config_, upstream_manager_.get(), dispatchers,
            observability_manager_.get());
    } catch (const std::exception& e) {
        if (auth_config_.enabled) {
            logging::Get()->error(
                "AuthManager init failed: {} — stopping server",
                e.what());
            net_server_.Stop();
            throw;
        }
        logging::Get()->warn(
            "AuthManager (disabled) init failed: {} — auth stays off",
            e.what());
        auth_manager_.reset();
    }

    if (auth_manager_) {
        // Register inline proxy.auth policies + top-level auth.policies
        // BEFORE Start() — RegisterPolicy rejects post-Start calls.
        for (const auto& u : upstream_configs_) {
            if (!u.proxy.auth.enabled) continue;
            if (u.proxy.route_prefix.empty()) continue;
            // Normalize an empty inline-policy name to the synthesized
            // "inline:<upstream>" form BEFORE registration so the per-
            // policy incarnation map and /stats auth.per_policy[] bucket
            // key match what the reload path's CollectInlineAuthPolicies
            // produces. Without this, a startup-registered inline policy
            // with no `name` keys its bucket as "" and its incarnation
            // entry as "" too — then on the first reload, the same
            // policy reappears under "inline:<upstream>" and operators
            // see the bucket "rename" / counter reset.
            AUTH_NAMESPACE::AuthPolicy inline_policy = u.proxy.auth;
            if (inline_policy.name.empty()) {
                inline_policy.name = "inline:" + u.name;
            }
            auth_manager_->RegisterPolicy({u.proxy.route_prefix},
                                            std::move(inline_policy));
        }
        for (const auto& p : auth_config_.policies) {
            if (!p.enabled) continue;
            auth_manager_->RegisterPolicy(p.applies_to, p);
        }

        // Start discovery / static-fetch asynchronously; non-blocking.
        auth_manager_->Start();

        // Install the async-auth middleware FIRST so the async chain is
        // ordered before any future async middleware is prepended. The
        // sync-auth middleware is installed LAST so that "last prepend
        // runs first" places sync auth at the head of the sync chain
        // (sync auth → rate_limit). Net per-request order is:
        //   sync auth (JWT) → sync rate_limit → async auth (introspection)
        //   → DispatchHandler.
        // Both InvokeMiddleware and InvokeAsyncMiddleware check
        // master_enabled_ inline so installing at boot keeps
        // `auth.enabled: false → true` live-reloadable (a SIGHUP cannot
        // retroactively add middleware after MarkServerReady returns).
        //
        // Async-auth is skipped when no issuers are configured at boot:
        // issuer add is restart-required (AuthManager::Reload rejects
        // issuer-set deltas), so an empty issuer list means introspection
        // is impossible until restart. Skipping the install lets embedders
        // register their own async middleware without auth-conflict in
        // configurations that genuinely have no auth backend. When issuers
        // ARE configured, PrependAsyncMiddleware throws on a pre-existing
        // entry rather than silently bypassing introspection.
        if (!auth_config_.issuers.empty()) {
            router_.PrependAsyncMiddleware(
                AUTH_NAMESPACE::MakeAsyncMiddleware(auth_manager_.get()));
        }
        router_.PrependMiddleware(
            AUTH_NAMESPACE::MakeMiddleware(auth_manager_.get()));

        logging::Get()->info(
            "AuthManager installed enabled={} issuers={} policies={}",
            auth_config_.enabled, auth_config_.issuers.size(),
            auth_config_.policies.size());
    }

    // Process deferred Proxy() calls + auto-register proxy routes from
    // upstream configs. Any validation failure in either path throws
    // std::invalid_argument — we catch it, stop the already-running
    // dispatchers, and rethrow so the caller of HttpServer::Start()
    // sees the failure instead of the server starting in a partially
    // configured state where the expected proxy routes are missing.
    // Mirrors the upstream_manager_ init-failure pattern above.
    try {
        for (const auto& [pattern, name] : pending_proxy_routes_) {
            Proxy(pattern, name);
        }
        pending_proxy_routes_.clear();
        RegisterProxyRoutes();
    } catch (...) {
        logging::Get()->error(
            "Proxy route registration failed, stopping server");
        net_server_.Stop();
        throw;
    }

    // Compute the async-deferred safety cap from all upstream configs
    // referenced by successfully-registered proxy routes (both the
    // auto-registration path via RegisterProxyRoutes and the
    // programmatic HttpServer::Proxy() API). See RecomputeAsyncDeferredCap
    // for the sizing logic and opt-out sentinel.
    RecomputeAsyncDeferredCap();

    // OTLP push pipeline — boot-time hot-swap from NoopSpanProcessor to
    // BatchSpanProcessor + OtlpHttpExporter. The exporter is owned here
    // (not via auth's UpstreamHttpClient) so OTLP traffic doesn't share
    // auth's per-issuer cancel-token state.
    const bool otlp_traces_on =
        observability_manager_
        && observability_manager_->config().enabled
        && observability_manager_->config().traces.exporter
            == OBSERVABILITY_NAMESPACE::kExporterOtlpHttp;
    const bool otlp_metrics_on =
        observability_manager_
        && observability_manager_->config().enabled
        && observability_manager_->config().metrics.exporter
            == OBSERVABILITY_NAMESPACE::kExporterOtlpHttp;
    if (otlp_traces_on || otlp_metrics_on) {
        otlp_upstream_http_client_ =
            std::make_shared<AUTH_NAMESPACE::UpstreamHttpClient>(
                upstream_manager_.get(), dispatchers);
    }
    // Build a snapshot of pool-name -> configured-host so the OTLP
    // transport can populate Request.host_header from the upstream's
    // real hostname instead of letting it default to the pool alias.
    // The map is captured by value into the transport lambdas.
    std::map<std::string, std::string> otlp_pool_to_host;
    for (const auto& u : upstream_configs_) {
        otlp_pool_to_host[u.name] = u.host;
    }
    OBSERVABILITY_NAMESPACE::HostLookupFn otlp_host_lookup =
        [otlp_pool_to_host](const std::string& pool) -> std::string {
            auto it = otlp_pool_to_host.find(pool);
            return it == otlp_pool_to_host.end() ? std::string{} : it->second;
        };
    if (otlp_traces_on) {
        const auto& cfg = observability_manager_->config();
        OBSERVABILITY_NAMESPACE::OtlpHttpExporter::Options opts;
        opts.traces.upstream_pool_name = cfg.traces.otlp.upstream;
        opts.traces.headers            = cfg.traces.otlp.headers;
        opts.traces.timeout            = cfg.traces.otlp.timeout_ms;
        if (otlp_metrics_on) {
            opts.metrics.upstream_pool_name = cfg.metrics.otlp.upstream;
            opts.metrics.headers            = cfg.metrics.otlp.headers;
            opts.metrics.timeout            = cfg.metrics.otlp.timeout_ms;
        }

        otlp_exporter_ = OBSERVABILITY_NAMESPACE::OtlpHttpExporter::Create(
            std::move(opts),
            OBSERVABILITY_NAMESPACE::MakeOtlpTransport(
                    otlp_upstream_http_client_, otlp_host_lookup));

        OBSERVABILITY_NAMESPACE::BatchSpanProcessorOptions bsp_opts;
        bsp_opts.max_queue_size          = cfg.traces.batch.max_queue_size;
        bsp_opts.max_export_batch_size   = cfg.traces.batch.max_export_batch_size;
        bsp_opts.schedule_delay          = cfg.traces.batch.schedule_delay;
        bsp_opts.export_timeout          = cfg.traces.otlp.timeout_ms;
        bsp_opts.retries_max_attempts    = cfg.traces.batch.retries.max_attempts;
        bsp_opts.retries_initial_backoff = cfg.traces.batch.retries.initial_backoff;
        bsp_opts.retries_max_backoff     = cfg.traces.batch.retries.max_backoff;

        auto bsp = std::make_shared<
            OBSERVABILITY_NAMESPACE::BatchSpanProcessor>(
                otlp_exporter_, bsp_opts, observability_manager_.get());
        observability_manager_->SwapToBatchSpanProcessor(bsp);

        logging::Get()->info(
            "OTLP traces exporter wired (upstream={}, schedule_delay={}ms)",
            cfg.traces.otlp.upstream,
            static_cast<long long>(bsp_opts.schedule_delay.count()));
    }
    if (otlp_metrics_on) {
        const auto& cfg = observability_manager_->config();
        std::shared_ptr<OBSERVABILITY_NAMESPACE::OtlpHttpExporter> metrics_exporter;
        if (otlp_exporter_) {
            // Trace-side block already populated `opts.metrics` SignalOptions
            // for the exporter — reuse the same instance. The shared exporter
            // is the contract that ObservabilityManager::BeginShutdown's
            // coordinated-SignalShutdown path detects.
            metrics_exporter = otlp_exporter_;
        } else {
            OBSERVABILITY_NAMESPACE::OtlpHttpExporter::Options m_opts;
            m_opts.metrics.upstream_pool_name = cfg.metrics.otlp.upstream;
            m_opts.metrics.headers            = cfg.metrics.otlp.headers;
            m_opts.metrics.timeout            = cfg.metrics.otlp.timeout_ms;
            metrics_exporter = OBSERVABILITY_NAMESPACE::OtlpHttpExporter::Create(
                std::move(m_opts),
                OBSERVABILITY_NAMESPACE::MakeOtlpTransport(
                    otlp_upstream_http_client_, otlp_host_lookup));
            otlp_exporter_ = metrics_exporter;  // for lifetime ownership
        }

        OBSERVABILITY_NAMESPACE::MeterReaderOptions reader_opts;
        reader_opts.export_interval = cfg.metrics.reader.export_interval;
        reader_opts.export_timeout  = cfg.metrics.reader.export_timeout;

        auto reader = std::make_shared<OBSERVABILITY_NAMESPACE::PeriodicMetricReader>(
            observability_manager_->meter_provider(),
            metrics_exporter, reader_opts, observability_manager_.get());
        observability_manager_->RegisterMetricReader(std::move(reader));

        logging::Get()->info(
            "OTLP metrics exporter wired (upstream={}, export_interval={}ms{})",
            cfg.metrics.otlp.upstream,
            static_cast<long long>(reader_opts.export_interval.count()),
            otlp_traces_on ? ", shared with traces" : "");
    }

    // Observability middleware — installed LAST so PrependMiddleware's
    // "last prepend runs first" places it at the HEAD of the chain.
    // It must run BEFORE auth + rate-limit so middleware-rejection
    // paths can finalize through a populated snapshot. Skipped when
    // observability is not configured.
    if (observability_manager_) {
        router_.PrependMiddleware(
            OBSERVABILITY_NAMESPACE::MakeObservabilityMiddleware(
                observability_manager_));
        logging::Get()->info(
            "ObservabilityManager middleware installed");
    }

    start_time_ = std::chrono::steady_clock::now();
    server_ready_.store(true, std::memory_order_release);

    // Roll-back: the entry gate above can race a Stop that starts
    // AFTER our check but lands its server_ready_=false store BEFORE
    // ours. The acquire-load here pairs with Stop's release-store on
    // stopping_; if true, our true-store was the late writer and we
    // restore the correct end-state. Idempotent — Stop only ever
    // writes false to server_ready_, so a redundant false-store from
    // here is harmless.
    if (stopping_.load(std::memory_order_acquire)) {
        server_ready_.store(false, std::memory_order_release);
        logging::Get()->info(
            "MarkServerReady: stop landed mid-bootstrap; rolled back "
            "server_ready_ to false");
    }
}

void HttpServer::CompensateH2Streams(
    const std::shared_ptr<Http2ConnectionHandler>& h2) {
    if (!h2) return;
    int64_t unclosed = h2->LocalStreamCount();
    if (unclosed > 0) {
        active_h2_streams_.fetch_sub(unclosed, std::memory_order_relaxed);
    }
}

void HttpServer::RemoveConnection(std::shared_ptr<ConnectionHandler> conn) {
    std::shared_ptr<HttpConnectionHandler> http_conn;
    std::shared_ptr<Http2ConnectionHandler> h2_handler;
    bool was_h2 = false;
    bool was_tracked = false;
    {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        auto pd_it = pending_detection_.find(conn->fd());
        if (pd_it != pending_detection_.end() && pd_it->second.conn == conn) {
            pending_detection_.erase(pd_it);
            was_tracked = true;
        }
        auto h2_it = h2_connections_.find(conn->fd());
        if (h2_it != h2_connections_.end() && h2_it->second->GetConnection() == conn) {
            h2_handler = h2_it->second;
            h2_connections_.erase(h2_it);
            was_h2 = true;
            was_tracked = true;
        }
        if (!was_h2) {
            auto it = http_connections_.find(conn->fd());
            if (it != http_connections_.end() && it->second->GetConnection() == conn) {
                http_conn = it->second;
                http_connections_.erase(it);
                was_tracked = true;
            }
        }
    }
    if (was_tracked) {
        active_connections_.fetch_sub(1, std::memory_order_relaxed);
    }
    if (was_h2) {
        active_http2_connections_.fetch_sub(1, std::memory_order_relaxed);
        CompensateH2Streams(h2_handler);
        // Fire any pending per-stream abort hooks before releasing the
        // handler. When the h2 handler destructs, ~Http2Session calls
        // nghttp2_session_del which dispatches on_stream_close for each
        // stream — but OnStreamCloseCallback locks the weak Owner(),
        // which is null during destruction, so the server-level
        // SetStreamCloseCallback NEVER runs on the teardown path. Without
        // this explicit fire, a client-side disconnect with deferred
        // async streams would leak active_requests_ for any wedged
        // handler (matches the HTTP/1 TripAsyncAbortHook fix below).
        if (h2_handler) {
            h2_handler->FireAllStreamAbortHooks();
        }
        OnH2DrainComplete(conn.get());
        return;
    }
    if (http_conn) {
        // Decrement only if the upgrade_callback did not already do so.
        // The upgrade_callback fires on every WS upgrade attempt and
        // unconditionally decrements + sets LegacyH1StatsDecremented.
        // Three success/failure scenarios are all handled by this guard:
        //   - WS upgrade succeeded → upgraded_=true, flag=true     → skip
        //   - sync post-101 throw  → upgraded_=true, flag=true     → skip
        //   - async pre-101 throw  → upgraded_=false (rolled back), flag=true → skip
        //   - no WS upgrade ever   → upgraded_=false, flag=false   → decrement
        if (!http_conn->IsUpgraded() && !http_conn->LegacyH1StatsDecremented()) {
            active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
        }
        // If the downstream client dropped while an async request was
        // still deferred, the heartbeat timer dies with the connection
        // and the stored complete() closure is the only thing that
        // would have decremented active_requests_. A wedged handler
        // (stuck proxy upstream, bugged custom async route) would
        // therefore leak the counter permanently. Fire the abort hook
        // before releasing the handler — it is one-shot (internal
        // exchange on `completed`) so firing when the handler is
        // already racing complete() is safe.
        http_conn->TripAsyncAbortHook();
    }
    SafeNotifyWsClose(http_conn);
    OnWsDrainComplete(conn.get());
}

void HttpServer::WireNetServerCallbacks() {
    net_server_.SetNewConnectionCb(
        [this](std::shared_ptr<ConnectionHandler> conn) { HandleNewConnection(conn); });
    net_server_.SetCloseConnectionCb(
        [this](std::shared_ptr<ConnectionHandler> conn) { HandleCloseConnection(conn); });
    net_server_.SetErrorCb(
        [this](std::shared_ptr<ConnectionHandler> conn) { HandleErrorConnection(conn); });
    net_server_.SetOnMessageCb(
        [this](std::shared_ptr<ConnectionHandler> conn, std::string& msg) { HandleMessage(conn, msg); });

    // Resume deferred H2 output when transport buffer drains to zero.
    // HttpServer only does fd→handler lookup; scheduling is owned by
    // Http2ConnectionHandler::OnSendComplete().
    net_server_.SetSendCompletionCb(
        [this](std::shared_ptr<ConnectionHandler> conn) {
            std::shared_ptr<HttpConnectionHandler> http_conn;
            std::shared_ptr<Http2ConnectionHandler> h2_conn;
            {
                std::lock_guard<std::mutex> lck(conn_mtx_);
                auto h1_it = http_connections_.find(conn->fd());
                if (h1_it != http_connections_.end() &&
                    h1_it->second->GetConnection() == conn) {
                    http_conn = h1_it->second;
                }
                auto it = h2_connections_.find(conn->fd());
                if (it != h2_connections_.end() &&
                    it->second->GetConnection() == conn) {
                    h2_conn = it->second;
                }
            }
            if (http_conn) {
                http_conn->OnSendComplete();
            }
            if (h2_conn) {
                h2_conn->OnSendComplete();
            }
        });

    // Resume deferred H2 output at the low watermark (partial writes).
    net_server_.SetWriteProgressCb(
        [this](std::shared_ptr<ConnectionHandler> conn, size_t remaining) {
            std::shared_ptr<HttpConnectionHandler> http_conn;
            std::shared_ptr<Http2ConnectionHandler> h2_conn;
            {
                std::lock_guard<std::mutex> lck(conn_mtx_);
                auto h1_it = http_connections_.find(conn->fd());
                if (h1_it != http_connections_.end() &&
                    h1_it->second->GetConnection() == conn) {
                    http_conn = h1_it->second;
                }
                auto it = h2_connections_.find(conn->fd());
                if (it != h2_connections_.end() &&
                    it->second->GetConnection() == conn) {
                    h2_conn = it->second;
                }
            }
            if (http_conn) {
                http_conn->OnWriteProgress(remaining);
            }
            if (h2_conn) {
                h2_conn->OnWriteProgress(remaining);
            }
        });

    // Wire timer callback for upstream pool idle eviction.
    // Fires periodically on each dispatcher thread (via TimerHandler
    // and epoll_wait timeout) — calls EvictExpired on the partition
    // for that dispatcher's index.
    // Guard with server_ready_ to avoid racing with MarkServerReady()
    // which writes upstream_manager_ from the main thread. The acquire
    // load synchronizes with the release store in MarkServerReady().
    net_server_.SetTimerCb(
        [this](std::shared_ptr<Dispatcher> disp) {
            if (!server_ready_.load(std::memory_order_acquire)) return;

            if (upstream_manager_ && disp->dispatcher_index() >= 0) {
                upstream_manager_->EvictExpired(
                    static_cast<size_t>(disp->dispatcher_index()));
            }

            // Rate limit entry eviction (partitioned by dispatcher index)
            if (rate_limit_manager_ && disp->dispatcher_index() >= 0) {
                rate_limit_manager_->EvictExpired(
                    static_cast<size_t>(disp->dispatcher_index()),
                    static_cast<size_t>(resolved_worker_threads_));
            }
        });
}

// Normalize + validate a ServerConfig in place before any member
// depends on its fields. Runs via the initializer list so a throw
// unwinds before any other member is constructed (no half-initialized
// state). This is the single source of truth for config ingestion at
// the HttpServer boundary — both the (ServerConfig) ctor and the
// (ip, port) delegating ctor funnel through here.
//
// Returns a reference to the mutated config so call sites can chain
// `PrepareConfig(cfg).bind_host` in the initializer list.
static ServerConfig& PrepareConfig(ServerConfig& cfg) {
    ConfigLoader::Normalize(cfg);   // structural — brackets, trailing-dot sni
    ConfigLoader::Validate(cfg);    // semantic — grammar, ranges, cross-refs
    return cfg;
}

// Build a minimal ServerConfig from (ip, port) for the delegating ctor.
// Only bind_host / bind_port are set; everything else takes ServerConfig
// defaults. PrepareConfig (invoked by the config ctor) runs Normalize +
// Validate on the result.
static ServerConfig BuildMinimalBindConfig(const std::string& ip, int port) {
    ServerConfig cfg;
    cfg.bind_host = ip;
    if (port < 0 || port > 65535) {
        throw std::invalid_argument(
            "Invalid port: " + std::to_string(port) + " (must be 0-65535)");
    }
    cfg.bind_port = port;
    return cfg;
}

// Builds a minimal ServerConfig
// and forwards to the config ctor so both paths share Normalize +
// Validate exactly. Hostnames / bare IPv6 literals / bracketed IPv6
// literals all flow through the same pipeline.
HttpServer::HttpServer(const std::string& ip, int port)
    : HttpServer(BuildMinimalBindConfig(ip, port)) {}

HttpServer::HttpServer(ServerConfig config)
    : live_config_(PrepareConfig(config)),
      dns_resolver_(std::make_unique<NET_DNS_NAMESPACE::DnsResolver>(config.dns)),
      net_server_(ComputeTimerInterval(config.idle_timeout_sec,
                                       config.request_timeout_sec),
                  // Pass idle_timeout_sec directly — 0 means disabled.
                  // ConnectionHandler::IsTimeOut handles duration==0 by skipping idle check.
                  std::chrono::seconds(config.idle_timeout_sec),
                  config.worker_threads)
{
    // Ctor body is pure configuration wiring — no listen socket, no
    // DNS, no dispatchers. `Start()` owns the DNS batch, StartListening
    // on the resolved address, and dispatcher bootstrap. This lets a
    // SIGTERM arriving between ctor
    // completion and Start() produce a clean shutdown with no listener
    // open, and allows hostname bind to flow through the async
    // DnsResolver instead of synchronous getaddrinfo at ctor time.
    WireNetServerCallbacks();
    resolved_worker_threads_ = net_server_.GetWorkerCount();
    net_server_.SetReadyCallback([this]() { MarkServerReady(); });

    // Initialize logging from config
    logging::Init("reactor", logging::ParseLevel(config.log.level),
                  config.log.file, config.log.max_file_size, config.log.max_files);

    max_body_size_.store(config.max_body_size, std::memory_order_relaxed);
    max_header_size_.store(config.max_header_size, std::memory_order_relaxed);
    max_ws_message_size_.store(config.max_ws_message_size, std::memory_order_relaxed);
    request_timeout_sec_.store(config.request_timeout_sec, std::memory_order_relaxed);
    shutdown_drain_timeout_sec_.store(config.shutdown_drain_timeout_sec, std::memory_order_relaxed);
    net_server_.SetMaxConnections(config.max_connections);

    // Set input buffer cap on NetServer — applied BEFORE epoll registration
    // to eliminate the race where data arrives before the cap is set.
    net_server_.SetMaxInputSize(ComputeInputCap());

    // Initialize HTTP/2 enabled flag BEFORE the TLS section so that ALPN
    // protocol selection below uses the config value, not the member default.
    http2_enabled_ = config.http2.enabled;

    if (config.tls.enabled) {
        tls_ctx_ = std::make_shared<TlsContext>(config.tls.cert_file, config.tls.key_file);
        if (config.tls.min_version == "1.2") {
            // Default — already set in TlsContext constructor
        } else if (config.tls.min_version == "1.3") {
            tls_ctx_->SetMinProtocolVersion(TLS1_3_VERSION);
        } else {
            throw std::runtime_error(
                "Unsupported tls.min_version: '" + config.tls.min_version +
                "' (must be '1.2' or '1.3')");
        }

        // Register ALPN protocols for HTTP/2 negotiation
        if (http2_enabled_) {
            tls_ctx_->SetAlpnProtocols({"h2", "http/1.1"});
        } else {
            tls_ctx_->SetAlpnProtocols({"http/1.1"});
        }

        net_server_.SetTlsContext(tls_ctx_);
    }

    // Initialize HTTP/2 session settings from config
    h2_settings_.max_concurrent_streams = config.http2.max_concurrent_streams;
    h2_settings_.initial_window_size    = config.http2.initial_window_size;
    h2_settings_.max_frame_size         = config.http2.max_frame_size;
    h2_settings_.max_header_list_size   = config.http2.max_header_list_size;
    h2_settings_.enable_push            = config.http2.enable_push;

    // Snapshot streaming watermarks from config. Live-reload via Reload()
    // updates these atomics and walks live handlers to push the new values.
    h1_streaming_high_water_.store(
        config.http1.streaming.high_water_bytes, std::memory_order_relaxed);
    h1_streaming_low_water_.store(
        config.http1.streaming.low_water_bytes, std::memory_order_relaxed);
    h2_streaming_high_water_.store(
        config.http2.streaming.high_water_bytes, std::memory_order_relaxed);
    h2_streaming_low_water_.store(
        config.http2.streaming.low_water_bytes, std::memory_order_relaxed);
    h2_streaming_window_update_.store(
        config.http2.streaming.window_update_bytes, std::memory_order_relaxed);

    // Store upstream configurations for pool creation in Start()
    upstream_configs_ = config.upstreams;

    // Store rate limit config for MarkServerReady()
    rate_limit_config_ = config.rate_limit;

    // Store auth config for MarkServerReady (AuthManager is constructed
    // there, alongside UpstreamManager — the manager needs the pool
    // already wired so issuer `upstream` references resolve).
    auth_config_ = config.auth;
}

size_t HttpServer::ComputeInputCap() const {
    // Snapshot all three size-limit atomics locally before computing to
    // prevent mixed-generation buffer caps during concurrent Reload().
    size_t body_sz = max_body_size_.load(std::memory_order_relaxed);
    size_t hdr_sz = max_header_size_.load(std::memory_order_relaxed);
    size_t ws_sz = max_ws_message_size_.load(std::memory_order_relaxed);

    // Cap per-cycle input buffer allocation. When the cap is hit, the read
    // loop stops (data stays in kernel buffer) and schedules another read
    // after the parser processes what it has. No data is discarded.
    size_t http_cap = 0;
    if (hdr_sz > 0 && body_sz > 0) {
        size_t sum = hdr_sz + body_sz;
        if (sum >= hdr_sz) http_cap = sum;  // overflow guard
    } else if (hdr_sz > 0) {
        http_cap = hdr_sz;
    } else if (body_sz > 0) {
        http_cap = body_sz;
    }

    // Also bound by WS message size.
    if (ws_sz > 0) {
        if (http_cap == 0) return ws_sz;
        return std::min(http_cap, ws_sz);
    }
    return http_cap;
}

HttpServer::~HttpServer() {
    Stop();
}

// Route / middleware mutation is gated by RejectIfServerLive() so a
// call from SetReadyCallback or a worker thread after Start() can't
// race the dispatch path on the non-thread-safe RouteTrie / middleware
// chain. The gate trips as soon as Start() is called (startup_begun_)
// — NOT just once server_ready_ flips true — because MarkServerReady
// mutates router_ on the dispatcher thread during the window between
// those two events. Proxy() has the same guard — see the block near
// its top. MarkServerReady bypasses the check via
// tls_internal_registration_pass so its internal reprocessing of
// pending_proxy_routes_ and RegisterProxyRoutes still works.
bool HttpServer::RejectIfServerLive(const char* op,
                                     const std::string& path) const {
    if (tls_internal_registration_pass) return false;
    if (startup_begun_.load(std::memory_order_acquire) ||
        server_ready_.load(std::memory_order_acquire)) {
        logging::Get()->error(
            "{}: cannot register route/middleware after Start() has been "
            "called (path='{}'). RouteTrie is not safe for concurrent "
            "insert+lookup — register before Start().",
            op, path);
        return true;
    }
    return false;
}

// Route registration delegates
void HttpServer::Get(const std::string& path, HttpRouter::Handler handler)    { if (RejectIfServerLive("Get", path)) return; router_.Get(path, std::move(handler)); }
void HttpServer::Post(const std::string& path, HttpRouter::Handler handler)   { if (RejectIfServerLive("Post", path)) return; router_.Post(path, std::move(handler)); }
void HttpServer::Put(const std::string& path, HttpRouter::Handler handler)    { if (RejectIfServerLive("Put", path)) return; router_.Put(path, std::move(handler)); }
void HttpServer::Delete(const std::string& path, HttpRouter::Handler handler) { if (RejectIfServerLive("Delete", path)) return; router_.Delete(path, std::move(handler)); }
void HttpServer::Route(const std::string& method, const std::string& path, HttpRouter::Handler handler) { if (RejectIfServerLive("Route", path)) return; router_.Route(method, path, std::move(handler)); }
void HttpServer::WebSocket(const std::string& path, HttpRouter::WsUpgradeHandler handler) { if (RejectIfServerLive("WebSocket", path)) return; router_.WebSocket(path, std::move(handler)); }
void HttpServer::Use(HttpRouter::Middleware middleware) { if (RejectIfServerLive("Use", "<middleware>")) return; router_.Use(std::move(middleware)); }

void HttpServer::PrependAsyncMiddleware(HttpRouter::AsyncMiddleware middleware) { if (RejectIfServerLive("PrependAsyncMiddleware", "<async-middleware>")) return; router_.PrependAsyncMiddleware(std::move(middleware)); }

void HttpServer::GetAsync(const std::string& path, HttpRouter::AsyncHandler handler)    { if (RejectIfServerLive("GetAsync", path)) return; router_.RouteAsync("GET",    path, std::move(handler)); }
void HttpServer::PostAsync(const std::string& path, HttpRouter::AsyncHandler handler)   { if (RejectIfServerLive("PostAsync", path)) return; router_.RouteAsync("POST",   path, std::move(handler)); }
void HttpServer::PutAsync(const std::string& path, HttpRouter::AsyncHandler handler)    { if (RejectIfServerLive("PutAsync", path)) return; router_.RouteAsync("PUT",    path, std::move(handler)); }
void HttpServer::DeleteAsync(const std::string& path, HttpRouter::AsyncHandler handler) { if (RejectIfServerLive("DeleteAsync", path)) return; router_.RouteAsync("DELETE", path, std::move(handler)); }
void HttpServer::RouteAsync(const std::string& method, const std::string& path, HttpRouter::AsyncHandler handler) { if (RejectIfServerLive("RouteAsync", path)) return; router_.RouteAsync(method, path, std::move(handler)); }
void HttpServer::RouteAsync(const std::string& method, const std::string& path, HttpRouter::AsyncHandler handler, http::RouteOptions options) { if (RejectIfServerLive("RouteAsync", path)) return; router_.RouteAsync(method, path, std::move(handler), std::move(options)); }

void HttpServer::Proxy(const std::string& route_pattern,
                       const std::string& upstream_service_name) {
    // Gate external callers. MarkServerReady bypasses this via
    // tls_internal_registration_pass when replaying the pending list.
    // The check covers BOTH the deferred (!upstream_manager_) branch
    // — pending_proxy_routes_ is a plain vector and would race an
    // in-progress MarkServerReady — and the live-registration branch.
    if (!tls_internal_registration_pass &&
        (startup_begun_.load(std::memory_order_acquire) ||
         server_ready_.load(std::memory_order_acquire))) {
        logging::Get()->error(
            "Proxy: cannot register routes after Start() has been called "
            "(route_pattern='{}', upstream='{}'). Call Proxy() before "
            "Start().",
            route_pattern, upstream_service_name);
        return;
    }
    // Reject empty route patterns — calling .back() on an empty string is UB,
    // and an empty pattern is never a valid route.
    //
    // Validation throws std::invalid_argument (rather than logging and
    // returning) so embedders calling this API directly can see the
    // failure instead of finding a missing route at traffic time. The
    // HttpServer(ServerConfig) constructor already runs
    // ConfigLoader::Validate() on upstream_configs_, so the per-upstream
    // checks below are defense-in-depth for that path. They still need
    // to throw on the runtime Proxy() API path, where the route_pattern
    // argument is freshly supplied by the caller and has not gone
    // through any prior validation.
    if (route_pattern.empty()) {
        throw std::invalid_argument(
            "Proxy: route_pattern must not be empty (upstream '" +
            upstream_service_name + "')");
    }
    // Validate the route pattern early — same rules as config_loader
    // applies to JSON-loaded routes. Without this, invalid patterns
    // (duplicate params, catch-all not last, etc.) only fail inside
    // RouteAsync after handler/method bookkeeping has been partially
    // applied.
    try {
        auto segments = ROUTE_TRIE::ParsePattern(route_pattern);
        ROUTE_TRIE::ValidatePattern(route_pattern, segments);
    } catch (const std::invalid_argument& e) {
        throw std::invalid_argument(
            "Proxy: invalid route_pattern '" + route_pattern + "': " + e.what());
    }

    // Validate that the upstream service exists in config (can check eagerly)
    const UpstreamConfig* found = nullptr;
    for (const auto& u : upstream_configs_) {
        if (u.name == upstream_service_name) {
            found = &u;
            break;
        }
    }
    if (!found) {
        throw std::invalid_argument(
            "Proxy: upstream service '" + upstream_service_name +
            "' not configured");
    }

    // Validate proxy config eagerly — fail fast for code-registered routes
    // that bypass config_loader validation. Normally ConfigLoader::Validate
    // already rejects these at HttpServer construction time, but we repeat
    // the check here so the Proxy() API cannot silently register a route
    // against a mis-validated upstream (defense-in-depth) — and so an
    // embedder gets an immediate exception if they somehow populate
    // upstream_configs_ outside the normal constructor path.
    if (found->proxy.response_timeout_ms != 0 &&
        found->proxy.response_timeout_ms < 1000) {
        throw std::invalid_argument(
            "Proxy: upstream '" + upstream_service_name +
            "' has invalid response_timeout_ms=" +
            std::to_string(found->proxy.response_timeout_ms) +
            " (must be 0 or >= 1000)");
    }
    if (found->proxy.retry.max_retries < 0 ||
        found->proxy.retry.max_retries > 10) {
        throw std::invalid_argument(
            "Proxy: upstream '" + upstream_service_name +
            "' has invalid max_retries=" +
            std::to_string(found->proxy.retry.max_retries) +
            " (must be 0-10)");
    }
    // Validate methods — reject unknowns and duplicates (same as config_loader).
    // Without this, duplicates crash RouteAsync and unknowns bypass validation.
    {
        static const std::unordered_set<std::string> valid_methods = {
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"
        };
        std::unordered_set<std::string> seen;
        for (const auto& m : found->proxy.methods) {
            if (valid_methods.find(m) == valid_methods.end()) {
                throw std::invalid_argument(
                    "Proxy: upstream '" + upstream_service_name +
                    "' has invalid method '" + m + "'");
            }
            if (!seen.insert(m).second) {
                throw std::invalid_argument(
                    "Proxy: upstream '" + upstream_service_name +
                    "' has duplicate method '" + m + "'");
            }
        }
    }

    if (!upstream_manager_) {
        // Pre-Start: defer registration. pending_proxy_routes_ mutation
        // is safe here because the startup gate above ensures we are
        // either before Start() (single-threaded user code) or inside
        // MarkServerReady's internal pass (dispatcher thread, exclusive
        // owner of pending_proxy_routes_).
        pending_proxy_routes_.emplace_back(route_pattern, upstream_service_name);
        logging::Get()->debug("Proxy: deferred registration {} -> {} "
                              "(upstream manager not yet initialized)",
                              route_pattern, upstream_service_name);
        return;
    }

    // Detect whether the pattern already contains a catch-all segment.
    // RouteTrie only treats '*' as special at segment start (immediately
    // after '/'), so mid-segment '*' like /file*name is literal. Also
    // skip non-origin-form patterns entirely (e.g. "*" for OPTIONS *):
    // those are exact static routes, not catch-all patterns.
    bool has_catch_all = false;
    if (!route_pattern.empty() && route_pattern.front() == '/') {
        for (size_t i = 0; i < route_pattern.size(); ++i) {
            if (route_pattern[i] == '*' &&
                (i == 0 || route_pattern[i - 1] == '/')) {
                has_catch_all = true;
                break;
            }
        }
    }

    // Build the effective config_prefix with a NAMED catch-all. Handles:
    //  - no catch-all            → appends "/*<generated>"
    //  - unnamed catch-all "/*"  → rewrites to "/*<generated>" so
    //                              ProxyHandler's strip_prefix can find it
    //  - already-named "*name"   → unchanged
    //  - non-origin-form "*"     → unchanged (exact static route)
    std::string config_prefix = EnsureNamedCatchAll(route_pattern);

    // Normalize the route for dedup: strip all param and catch-all names
    // so semantically identical routes with different names produce the
    // same key. E.g., /api/:id/*rest and /api/:user/*tail both → /api/:/*.
    std::string dedup_prefix = NormalizeRouteForDedup(config_prefix);
    std::string handler_key = upstream_service_name + "\t" + dedup_prefix;

    ProxyConfig handler_config = found->proxy;
    handler_config.route_prefix = config_prefix;
    auto handler = std::make_shared<ProxyHandler>(
        upstream_service_name,
        handler_config,
        found->tls.enabled,
        found->host,
        found->port,
        found->tls.sni_hostname,
        upstream_manager_.get(),
        auth_manager_.get());

    // Determine methods to register. HEAD is included so the proxy sends
    // HEAD upstream (not GET via fallback, which downloads the full body).
    // Explicit sync Head() handlers are not shadowed because GetAsyncHandler
    // checks sync HEAD routes before async HEAD matches.
    static const std::vector<std::string> DEFAULT_PROXY_METHODS =
        {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"};
    const bool methods_from_defaults = found->proxy.methods.empty();
    const auto& methods = methods_from_defaults
        ? DEFAULT_PROXY_METHODS : found->proxy.methods;

    // Method-level conflict check BEFORE storing the handler.
    // Partial overlaps are tolerated: skip conflicting methods (with a
    // warn log) and register the rest. Callers expect non-conflicting
    // methods to remain reachable instead of losing the entire route.
    auto& registered = proxy_route_methods_[dedup_prefix];
    std::vector<std::string> accepted_methods;
    accepted_methods.reserve(methods.size());
    for (const auto& m : methods) {
        if (registered.count(m)) {
            logging::Get()->warn("Proxy: method {} on path '{}' already "
                                 "registered by proxy, skipping "
                                 "(upstream '{}')",
                                 m, dedup_prefix, upstream_service_name);
            continue;
        }
        accepted_methods.push_back(m);
    }
    if (accepted_methods.empty()) {
        logging::Get()->error("Proxy: no methods available for path '{}' "
                              "(all conflicted, upstream '{}')",
                              dedup_prefix, upstream_service_name);
        return;
    }

    // Build the list of patterns to register. Both auto-generated and
    // explicit catch-all routes need a companion exact-prefix registration
    // so bare paths (e.g., /api/v1 without trailing slash) don't 404. The
    // catch-all variant is always config_prefix (the NAMED form) so
    // ProxyHandler's catch_all_param_ matches the trie's registered name.
    //
    // Track the "derived companion" separately: only in the has_catch_all
    // case, the exact-prefix companion is derived from the user's
    // catch-all pattern (the user wrote /api/*rest and we implicitly
    // also register /api). This pattern gets an extra sync-conflict
    // check below, so a pre-existing sync handler on the bare prefix
    // isn't silently hijacked by the async companion.
    std::vector<std::string> patterns_to_register;
    std::string derived_companion;  // non-empty only for has_catch_all with a derived companion
    if (!has_catch_all) {
        patterns_to_register.push_back(route_pattern);    // exact prefix (user-specified)
        // Skip the catch-all variant when EnsureNamedCatchAll produced
        // the same string as route_pattern (e.g., non-origin-form "*"
        // for OPTIONS *, which is an exact static route — not a
        // rewritable catch-all). Pushing both would attempt a duplicate
        // RouteAsync insert after partial mutation, since the pre-check
        // only consults routes already in the router.
        if (config_prefix != route_pattern) {
            patterns_to_register.push_back(config_prefix);  // auto catch-all
        }
    } else {
        // Explicit catch-all (possibly rewritten from unnamed to named).
        // Extract the prefix before the catch-all segment.
        auto star_pos = config_prefix.rfind('*');
        if (star_pos != std::string::npos) {
            std::string exact_prefix = config_prefix.substr(0, star_pos);
            while (exact_prefix.size() > 1 && exact_prefix.back() == '/') {
                exact_prefix.pop_back();
            }
            if (!exact_prefix.empty()) {
                derived_companion = exact_prefix;
                patterns_to_register.push_back(exact_prefix);
            }
        }
        patterns_to_register.push_back(config_prefix);    // named catch-all
    }

    // PRE-CHECK PER METHOD: build a per-method list of patterns where
    // registration is allowed, considering BOTH async and sync conflicts.
    //
    // Async conflict on any pattern → drop the method ENTIRELY (from all
    // patterns). Two async routes on semantically equivalent patterns
    // cannot coexist in the same trie.
    //
    // Sync conflict on the DERIVED companion pattern → drop just that
    // (method, pattern) pair, not the whole method. The companion is
    // implicit (user wrote /api/*rest; /api is derived). If the user
    // already has a sync handler serving the bare prefix, the companion
    // would silently hijack it via async-over-sync precedence — so we
    // skip the companion registration for that method and let the sync
    // handler keep serving bare-prefix requests. Non-companion patterns
    // aren't touched by the sync check (they're the user's explicit
    // Proxy target and they accepted the implications).
    //
    // Atomic in the sense that the set of (method, pattern) pairs that
    // will actually register is fully conflict-free BEFORE any
    // RouteAsync call mutates the router.
    std::vector<MethodRegistration> to_register;
    to_register.reserve(accepted_methods.size());
    // PRE-CHECK PER (METHOD, PATTERN): filter individual collisions
    // rather than dropping the whole method on the first conflict.
    // Without this, a proxy on /api/*rest whose bare-prefix companion
    // /api collides with an existing async GET /api would drop GET
    // entirely — even though the catch-all /api/*rest would still
    // coexist in the trie and serve /api/foo.
    for (const auto& method : accepted_methods) {
        MethodRegistration mr;
        mr.method = method;
        mr.patterns.reserve(patterns_to_register.size());
        for (const auto& pattern : patterns_to_register) {
            // Async conflict: the pre-check subsumes the trie's
            // own throw condition for this specific pattern, so
            // skipping just this pattern is safe.
            if (router_.HasAsyncRouteConflict(method, pattern)) {
                logging::Get()->warn(
                    "Proxy: async route '{} {}' already registered on the "
                    "router, skipping pattern for upstream '{}'",
                    method, pattern, upstream_service_name);
                continue;
            }
            // Bare-prefix companions are always registered regardless
            // of sync conflict. The runtime yield in
            // HttpRouter::GetAsyncHandler consults proxy_companion_patterns_
            // and defers to a matching sync route per-request, which
            // correctly handles both disjoint regexes (companion serves
            // its own subset) and overlapping regexes (sync wins on the
            // overlap).
            mr.patterns.push_back(pattern);
        }
        if (!mr.patterns.empty()) {
            to_register.push_back(std::move(mr));
        }
    }
    if (to_register.empty()) {
        logging::Get()->error(
            "Proxy: no (method, pattern) pairs available after live-"
            "router conflict check for upstream '{}' pattern '{}'",
            upstream_service_name, route_pattern);
        return;
    }

    // Rebuild accepted_methods from to_register (stable order) so the
    // HEAD-flag computation and bookkeeping below see the final set.
    accepted_methods.clear();
    accepted_methods.reserve(to_register.size());
    for (const auto& mr : to_register) {
        accepted_methods.push_back(mr.method);
    }

    // Now that the final method set is known, compute HEAD-related flags.
    // block_head_fallback: user explicitly included GET but omitted HEAD,
    // so HEAD→GET fallback on this pattern would leak the method filter.
    // head_from_defaults: HEAD was added by default_methods (not the
    // user's explicit list) — mark the pattern so an explicit sync
    // Head() handler on the same path wins, per the HEAD precedence fix.
    bool proxy_has_get = std::find(accepted_methods.begin(),
                                    accepted_methods.end(), "GET")
                         != accepted_methods.end();
    bool proxy_has_head = std::find(accepted_methods.begin(),
                                     accepted_methods.end(), "HEAD")
                          != accepted_methods.end();
    bool block_head_fallback = proxy_has_get && !proxy_has_head;
    bool head_from_defaults = methods_from_defaults && proxy_has_head;

    // Collect the union of patterns actually registered, so pattern-level
    // per-pattern flags (DisableHeadFallback / MarkProxyDefaultHead) can
    // be applied consistently regardless of which individual (method,
    // pattern) pairs survived the sync-conflict filter above.
    std::unordered_set<std::string> registered_patterns;
    for (const auto& mr : to_register) {
        for (const auto& p : mr.patterns) {
            registered_patterns.insert(p);
        }
    }

    // Build a per-pattern "has GET" set so HEAD pairing is computed
    // per-pattern, not per-registration. The per-(method,pattern)
    // async conflict filter can drop GET on the companion pattern
    // (because an earlier async GET on the same pattern exists) while
    // keeping GET on the catch-all, so the global `proxy_has_get` flag
    // is TRUE overall but NOT for the skipped pattern. Marking every
    // surviving HEAD pattern as paired=proxy_has_get would
    // incorrectly keep the proxy HEAD on the companion even though
    // the real GET owner is the user's earlier async route.
    std::unordered_set<std::string> patterns_with_get;
    for (const auto& mr : to_register) {
        if (mr.method == "GET") {
            for (const auto& pattern : mr.patterns) {
                patterns_with_get.insert(pattern);
            }
        }
    }

    // Perform the actual registration per-method per-pattern. Any
    // exception here is unexpected (e.g., std::bad_alloc) and is
    // propagated; the common "duplicate/conflicting pattern" case was
    // caught by the per-method pre-check above. The companion marker
    // is set PER (method, pattern) here so unrelated async routes
    // registered later on the same pattern with a different method
    // don't inherit the yield-to-sync behavior.
    for (const auto& mr : to_register) {
        for (const auto& pattern : mr.patterns) {
            // Capture handler by shared_ptr so the lambda shares
            // ownership — later overwrites of proxy_handlers_[handler_key]
            // don't destroy this handler while this route is still live.
            // RouteProxyAsync (NOT RouteAsync) so ResolveRouteMatch can
            // demux this entry as RouteKind::Proxy at step (2).
            // Pass explicit RouteOptions so the inbound dispatcher
            // activates the streaming body-source path when the upstream
            // config requests it. Mirrors the config-auto-register branch
            // — both manual Proxy() and config_loader-driven proxy routes
            // must honor UpstreamConfig::request_mode identically.
            router_.RouteProxyAsync(mr.method, pattern,
                [handler](HttpRequest& request,
                          HTTP_CALLBACKS_NAMESPACE::InterimResponseSender /*send_interim*/,
                          HTTP_CALLBACKS_NAMESPACE::ResourcePusher        /*push_resource*/,
                          HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender stream_sender,
                          HTTP_CALLBACKS_NAMESPACE::AsyncCompletionCallback complete) {
                    handler->Handle(request, std::move(stream_sender),
                                    std::move(complete));
                },
                http::RouteOptions{
                    found->request_mode,
                    GRPC_NAMESPACE::RouteProtocolFromConfigString(
                        found->proxy.protocol),
                    found->proxy.grpc_web.enabled});
            // Mark the derived bare-prefix companion only for the
            // methods this proxy actually registers on it. A method
            // not in the proxy's method list should NOT yield — a
            // later first-class async route on the same pattern with
            // a different method is unrelated to this companion.
            if (!derived_companion.empty() && pattern == derived_companion) {
                router_.MarkProxyCompanion(mr.method, pattern);
            }
        }
    }
    for (const auto& pattern : registered_patterns) {
        if (block_head_fallback) {
            router_.DisableHeadFallback(pattern);
        }
        if (head_from_defaults) {
            // paired_with_get is PER-PATTERN: true iff the SAME proxy
            // registration also installed GET on THIS pattern. The
            // per-method conflict filter may have kept GET on some
            // patterns (catch-all) while dropping it on others
            // (companion conflicting with a pre-existing user route),
            // so using a global flag would incorrectly mark the
            // companion's HEAD as paired. The HEAD precedence logic
            // then routes HEAD through the real GET owner instead of
            // sticking on this proxy.
            bool pattern_paired_with_get =
                patterns_with_get.count(pattern) > 0;
            router_.MarkProxyDefaultHead(pattern, pattern_paired_with_get);
        }
        logging::Get()->info("Proxy route registered: {} -> {} ({}:{})",
                             pattern, upstream_service_name,
                             found->host, found->port);
    }

    // All routes registered successfully — commit bookkeeping. The
    // handler shared_ptr is captured by the lambdas above (keeping it
    // alive even if proxy_handlers_ is later overwritten), so this is
    // just for future Proxy() lookups and conflict detection.
    proxy_handlers_[handler_key] = handler;
    for (const auto& m : accepted_methods) {
        registered.insert(m);
    }
    // Track the upstream name so the async-deferred safety cap
    // computed in MarkServerReady folds it in (otherwise manual
    // proxies with response_timeout_ms=0 would still inherit the
    // 3600s default — see RecomputeAsyncDeferredCap).
    proxy_referenced_upstreams_.insert(upstream_service_name);
}

void HttpServer::RecomputeAsyncDeferredCap() {
    // Compute the async-deferred safety cap from all upstream configs
    // referenced by successfully-registered proxy routes.
    //
    // The cap is a last-resort abort timer for deferred async
    // responses that never call complete() (e.g., a proxy talking to
    // a genuinely wedged upstream with response_timeout_ms configured,
    // or a custom RouteAsync handler with a bug). To avoid overriding
    // operator-configured timeouts, the cap is sized to be strictly
    // larger than the longest configured proxy.response_timeout_ms.
    //
    // Upstreams with proxy.response_timeout_ms == 0 (operator opted out
    // of a per-request deadline for that upstream) are SKIPPED in the
    // max — not used to globally disable the cap. The async safety cap
    // exists precisely to catch stuck handlers that slip past per-request
    // timeouts, so letting a single upstream's opt-out remove it for
    // every unrelated proxy route and custom async handler on this
    // server would be a footgun — a wedged handler would then hang
    // forever with no last-resort abort. Zero-timeout upstreams are
    // still bounded by the resulting global cap (at least the default
    // floor), but that is a very loose safety net, not a per-request
    // deadline.
    //
    // Default floor: 3600s (1 hour). Generous enough for most custom
    // async handlers and most realistic proxy response timeouts; the
    // computation below raises it when a proxy config demands more.
    //
    // Iterates proxy_referenced_upstreams_ rather than upstream_configs_
    // directly, so programmatic HttpServer::Proxy() calls are included
    // even when the upstream's JSON proxy.route_prefix is empty.
    static constexpr int DEFAULT_MIN_CAP_SEC = 3600;
    static constexpr int BUFFER_SEC = 60;
    int computed_sec = DEFAULT_MIN_CAP_SEC;
    for (const auto& name : proxy_referenced_upstreams_) {
        const UpstreamConfig* found = nullptr;
        for (const auto& u : upstream_configs_) {
            if (u.name == name) {
                found = &u;
                break;
            }
        }
        if (!found) continue;  // Should not happen — defensive
        if (found->proxy.response_timeout_ms == 0) {
            // This upstream is opted out of per-request deadlines.
            // We neither raise NOR disable the global cap here —
            // ProxyHandler::Handle sets a PER-REQUEST override
            // (HttpRequest::async_cap_sec_override = 0) so that THIS
            // proxy's requests run unbounded while unrelated routes on
            // the same server still get the global safety net. See
            // HttpRequest::async_cap_sec_override and the per-request
            // override read in HttpConnectionHandler's deferred
            // heartbeat / Http2Session::ResetExpiredStreams.
            continue;
        }
        // 64-bit ceil division + saturating add to keep the cap
        // monotonic in the input and safe against operator typos
        // near INT_MAX (ConfigLoader::Validate does not currently
        // cap this field).
        int base_sec = CeilMsToSec(found->proxy.response_timeout_ms);
        int sec;
        if (base_sec > std::numeric_limits<int>::max() - BUFFER_SEC) {
            sec = std::numeric_limits<int>::max();
        } else {
            sec = base_sec + BUFFER_SEC;
        }
        computed_sec = std::max(computed_sec, sec);
    }
    int new_cap = computed_sec;
    max_async_deferred_sec_.store(new_cap, std::memory_order_relaxed);
    logging::Get()->debug("HttpServer async deferred safety cap: {}s "
                          "(referenced upstreams={})",
                          new_cap, proxy_referenced_upstreams_.size());
}

void HttpServer::RegisterProxyRoutes() {
    if (!upstream_manager_) {
        return;
    }

    for (const auto& upstream : upstream_configs_) {
        if (upstream.proxy.route_prefix.empty()) {
            continue;  // No proxy config for this upstream
        }

        // Validate proxy config — same checks as ConfigLoader::Validate.
        // For JSON-loaded configs this is a no-op second pass (Validate
        // already rejected anything invalid at HttpServer construction).
        // For programmatic configs the HttpServer(ServerConfig) constructor
        // also runs ConfigLoader::Validate via ValidateConfig(), so this
        // block is defense-in-depth. If a mismatch ever develops between
        // the validator and the registration code, THROW rather than
        // silently log-and-skip — starting the server without the
        // expected proxy routes is a much harder failure to diagnose
        // than an exception at Start() time. MarkServerReady wraps this
        // call in a try/catch that stops the server and rethrows so the
        // caller of HttpServer::Start() sees the failure.
        try {
            auto segments = ROUTE_TRIE::ParsePattern(upstream.proxy.route_prefix);
            ROUTE_TRIE::ValidatePattern(upstream.proxy.route_prefix, segments);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(
                "RegisterProxyRoutes: upstream '" + upstream.name +
                "' has invalid route_prefix '" + upstream.proxy.route_prefix +
                "': " + e.what());
        }
        if (upstream.proxy.response_timeout_ms != 0 &&
            upstream.proxy.response_timeout_ms < 1000) {
            throw std::invalid_argument(
                "RegisterProxyRoutes: upstream '" + upstream.name +
                "' has invalid response_timeout_ms=" +
                std::to_string(upstream.proxy.response_timeout_ms) +
                " (must be 0 or >= 1000)");
        }
        if (upstream.proxy.retry.max_retries < 0 ||
            upstream.proxy.retry.max_retries > 10) {
            throw std::invalid_argument(
                "RegisterProxyRoutes: upstream '" + upstream.name +
                "' has invalid max_retries=" +
                std::to_string(upstream.proxy.retry.max_retries) +
                " (must be 0-10)");
        }
        {
            static const std::unordered_set<std::string> valid_methods = {
                "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD",
                "OPTIONS", "TRACE"
            };
            std::unordered_set<std::string> seen;
            for (const auto& m : upstream.proxy.methods) {
                if (valid_methods.find(m) == valid_methods.end()) {
                    throw std::invalid_argument(
                        "RegisterProxyRoutes: upstream '" + upstream.name +
                        "' has invalid method '" + m + "'");
                }
                if (!seen.insert(m).second) {
                    throw std::invalid_argument(
                        "RegisterProxyRoutes: upstream '" + upstream.name +
                        "' has duplicate method '" + m + "'");
                }
            }
        }

        // Check if the route_prefix already has a catch-all segment.
        // Same segment-start rule as RouteTrie (only after '/'). Skip
        // non-origin-form patterns entirely — "*" for OPTIONS * is an
        // exact static route, not a catch-all.
        std::string route_pattern = upstream.proxy.route_prefix;
        bool has_catch_all = false;
        if (!route_pattern.empty() && route_pattern.front() == '/') {
            for (size_t i = 0; i < route_pattern.size(); ++i) {
                if (route_pattern[i] == '*' &&
                    (i == 0 || route_pattern[i - 1] == '/')) {
                    has_catch_all = true;
                    break;
                }
            }
        }

        // Build effective route_prefix with a NAMED catch-all. Handles
        // no-catch-all, unnamed catch-all, and already-named cases.
        // See EnsureNamedCatchAll for details on why unnamed catch-alls
        // must be rewritten for strip_prefix to work correctly.
        std::string config_prefix = EnsureNamedCatchAll(route_pattern);

        // Same normalized dedup as Proxy()
        std::string dedup_prefix = NormalizeRouteForDedup(config_prefix);
        std::string handler_key = upstream.name + "\t" + dedup_prefix;

        // Create ProxyHandler with the full catch-all-aware route_prefix.
        // shared_ptr so route lambdas can capture shared ownership and
        // survive a later overwrite of proxy_handlers_[handler_key].
        ProxyConfig handler_config = upstream.proxy;
        handler_config.route_prefix = config_prefix;
        auto handler = std::make_shared<ProxyHandler>(
            upstream.name,
            handler_config,
            upstream.tls.enabled,
            upstream.host,
            upstream.port,
            upstream.tls.sni_hostname,
            upstream_manager_.get(),
            auth_manager_.get());

        // Same HEAD policy as Proxy() — HEAD included for correct upstream semantics
        static const std::vector<std::string> DEFAULT_PROXY_METHODS =
            {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"};
        const bool methods_from_defaults = upstream.proxy.methods.empty();
        const auto& methods = methods_from_defaults
            ? DEFAULT_PROXY_METHODS : upstream.proxy.methods;

        // Method-level conflict check BEFORE storing (same as Proxy()).
        // Partial overlaps are tolerated: skip conflicting methods and
        // register the rest.
        auto& registered = proxy_route_methods_[dedup_prefix];
        std::vector<std::string> accepted_methods;
        accepted_methods.reserve(methods.size());
        for (const auto& m : methods) {
            if (registered.count(m)) {
                logging::Get()->warn("RegisterProxyRoutes: method {} on '{}' "
                                     "already registered by proxy, skipping "
                                     "(upstream '{}')",
                                     m, dedup_prefix, upstream.name);
                continue;
            }
            accepted_methods.push_back(m);
        }
        if (accepted_methods.empty()) {
            logging::Get()->error("RegisterProxyRoutes: no methods available "
                                  "for path '{}' (all conflicted, upstream '{}')",
                                  dedup_prefix, upstream.name);
            continue;
        }

        // Build the list of patterns to register. Same layout as Proxy().
        // Track `derived_companion` separately (see HttpServer::Proxy for
        // the rationale — the derived bare-prefix companion gets an
        // extra sync-conflict check so it doesn't silently hijack a
        // pre-existing sync handler).
        std::vector<std::string> patterns_to_register;
        std::string derived_companion;
        if (!has_catch_all) {
            // Register the exact prefix to handle requests without a
            // trailing path (e.g., /api/users). Not a "derived"
            // companion — the user wrote this pattern directly.
            patterns_to_register.push_back(upstream.proxy.route_prefix);
        } else {
            // Explicit catch-all (possibly rewritten from unnamed to named):
            // register exact-prefix companion so bare paths (e.g., /api/v1)
            // don't 404. Extract from config_prefix to account for the
            // unnamed→named rewrite done by EnsureNamedCatchAll.
            auto sp = config_prefix.rfind('*');
            if (sp != std::string::npos) {
                std::string exact_prefix = config_prefix.substr(0, sp);
                while (exact_prefix.size() > 1 && exact_prefix.back() == '/') {
                    exact_prefix.pop_back();
                }
                if (!exact_prefix.empty()) {
                    derived_companion = exact_prefix;
                    patterns_to_register.push_back(exact_prefix);
                }
            }
        }
        // Register the catch-all variant (auto-generated or user-provided,
        // always with named catch-all after EnsureNamedCatchAll).
        // Skip when it duplicates the exact-prefix we already pushed
        // (non-origin-form like "*" where EnsureNamedCatchAll returns
        // the input unchanged) — otherwise RouteAsync would throw a
        // duplicate-route exception on the second insert.
        if (patterns_to_register.empty() ||
            patterns_to_register.back() != config_prefix) {
            patterns_to_register.push_back(config_prefix);
        }

        // PRE-CHECK PER (METHOD, PATTERN): build a per-method list of
        // patterns, filtering out individual collisions rather than
        // dropping the entire method on the first conflict. Previously
        // an async conflict on ANY pattern (e.g. an existing async GET
        // /api overlapping with the bare-prefix companion of a proxy
        // on /api/*rest) dropped GET for the whole proxy — even though
        // the catch-all /api/*rest would still coexist in the trie.
        // The sync-companion branch below already does this per-pattern;
        // async is now symmetric. See HttpServer::Proxy for the
        // same fix applied to the programmatic path.
        std::vector<MethodRegistration> to_register;
        to_register.reserve(accepted_methods.size());
        for (const auto& method : accepted_methods) {
            MethodRegistration mr;
            mr.method = method;
            mr.patterns.reserve(patterns_to_register.size());
            for (const auto& pattern : patterns_to_register) {
                // Async conflict: the pre-check subsumes the trie's
                // own throw condition for this specific pattern, so
                // skipping just this pattern is safe (the remaining
                // patterns in this method cannot trigger a mid-loop
                // RouteAsync throw).
                if (router_.HasAsyncRouteConflict(method, pattern)) {
                    logging::Get()->warn(
                        "RegisterProxyRoutes: async route '{} {}' already "
                        "registered on the router, skipping pattern for "
                        "upstream '{}'",
                        method, pattern, upstream.name);
                    continue;
                }
                // Bare-prefix companions are always registered
                // regardless of sync conflict — runtime yield in
                // HttpRouter::GetAsyncHandler defers to a matching
                // sync route per-request. See HttpServer::Proxy for
                // the full rationale.
                mr.patterns.push_back(pattern);
            }
            if (!mr.patterns.empty()) {
                to_register.push_back(std::move(mr));
            }
        }
        if (to_register.empty()) {
            logging::Get()->error(
                "RegisterProxyRoutes: no (method, pattern) pairs "
                "available after live-router conflict check for "
                "upstream '{}'",
                upstream.name);
            continue;
        }

        // Rebuild accepted_methods (stable order) from to_register.
        accepted_methods.clear();
        accepted_methods.reserve(to_register.size());
        for (const auto& mr : to_register) {
            accepted_methods.push_back(mr.method);
        }

        // Now that the final method set is known, compute HEAD flags.
        // See HttpServer::Proxy for the detailed rationale.
        bool proxy_has_get = std::find(accepted_methods.begin(),
                                        accepted_methods.end(), "GET")
                             != accepted_methods.end();
        bool proxy_has_head = std::find(accepted_methods.begin(),
                                         accepted_methods.end(), "HEAD")
                              != accepted_methods.end();
        bool block_head_fallback = proxy_has_get && !proxy_has_head;
        bool head_from_defaults = methods_from_defaults && proxy_has_head;

        // Collect the union of patterns actually registered so per-pattern
        // flags apply consistently regardless of which (method, pattern)
        // pairs survived the sync-conflict filter.
        std::unordered_set<std::string> registered_patterns;
        for (const auto& mr : to_register) {
            for (const auto& p : mr.patterns) {
                registered_patterns.insert(p);
            }
        }

        // Build per-pattern "has GET" set. See HttpServer::Proxy for
        // the full rationale — the per-method conflict filter can
        // drop GET on some patterns while keeping it on others, so a
        // global proxy_has_get flag misattributes pairing.
        std::unordered_set<std::string> patterns_with_get;
        for (const auto& mr : to_register) {
            if (mr.method == "GET") {
                for (const auto& pattern : mr.patterns) {
                    patterns_with_get.insert(pattern);
                }
            }
        }

        // Perform the actual registration per-method per-pattern. The
        // companion marker is set PER (method, pattern) here so an
        // unrelated async route registered later on the same pattern
        // with a different method doesn't inherit the yield-to-sync
        // behavior. See HttpServer::Proxy for the same rationale.
        for (const auto& mr : to_register) {
            for (const auto& pattern : mr.patterns) {
                // Capture handler by shared_ptr so the lambda shares
                // ownership and survives any later overwrite.
                // RouteProxyAsync (NOT RouteAsync) so ResolveRouteMatch
                // can demux this entry as RouteKind::Proxy at step (2).
                // Pass explicit RouteOptions so the inbound dispatcher
                // activates the streaming body-source path when the
                // upstream config requests it.
                router_.RouteProxyAsync(mr.method, pattern,
                    [handler](HttpRequest& request,
                              HTTP_CALLBACKS_NAMESPACE::InterimResponseSender /*send_interim*/,
                              HTTP_CALLBACKS_NAMESPACE::ResourcePusher        /*push_resource*/,
                              HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender stream_sender,
                              HTTP_CALLBACKS_NAMESPACE::AsyncCompletionCallback complete) {
                        handler->Handle(request, std::move(stream_sender),
                                        std::move(complete));
                    },
                    http::RouteOptions{
                        upstream.request_mode,
                        GRPC_NAMESPACE::RouteProtocolFromConfigString(
                            upstream.proxy.protocol),
                        upstream.proxy.grpc_web.enabled});
                if (!derived_companion.empty() && pattern == derived_companion) {
                    router_.MarkProxyCompanion(mr.method, pattern);
                }
            }
        }
        for (const auto& pattern : registered_patterns) {
            if (block_head_fallback) {
                router_.DisableHeadFallback(pattern);
            }
            if (head_from_defaults) {
                // paired_with_get is PER-PATTERN — true iff the SAME
                // proxy registration also installed GET on THIS exact
                // pattern. See HttpServer::Proxy for the rationale;
                // same bug exists here if we used a registration-wide
                // proxy_has_get flag.
                bool pattern_paired_with_get =
                    patterns_with_get.count(pattern) > 0;
                router_.MarkProxyDefaultHead(pattern, pattern_paired_with_get);
            }
            logging::Get()->info("Proxy route registered: {} -> {} ({}:{})",
                                 pattern, upstream.name,
                                 upstream.host, upstream.port);
        }

        // All routes registered successfully — commit bookkeeping.
        proxy_handlers_[handler_key] = handler;
        for (const auto& m : accepted_methods) {
            registered.insert(m);
        }
        // Track the upstream so the async-deferred safety cap
        // considers its response_timeout_ms — same rationale as
        // the programmatic Proxy() path.
        proxy_referenced_upstreams_.insert(upstream.name);
    }
}

void HttpServer::Start() {
    logging::Get()->info("HttpServer starting");
    // Close the registration window AS SOON AS Start() is called, not
    // when server_ready_ flips true later. RouteTrie is not thread-safe
    // for concurrent insert + lookup, and MarkServerReady runs on the
    // dispatcher thread while user code may still be on the caller
    // thread. Without this flag, a late Post() on the caller thread
    // could race with MarkServerReady's RegisterProxyRoutes inserts.
    startup_begun_.store(true, std::memory_order_release);

    // Pre-DNS shutdown gate. If Stop() landed BEFORE Start() entered
    // here (e.g. signal during the startup_begun_ window), we must not
    // spawn resolver threads or block on dns.overall_timeout_ms — the
    // existing post-DNS gate would only fire after a slow/wedged
    // resolver had already consumed up to the overall timeout. Release-
    // acquire semantics: pairs with Stop's release-store on `stopping_`.
    // Literal-only configs short-circuit DnsResolver without threads,
    // so this gate primarily protects hostname-bearing configurations
    // where the resolver could meaningfully block.
    if (stopping_.load(std::memory_order_acquire)) {
        logging::Get()->info(
            "Startup aborted before DNS resolution (stop requested); "
            "no resolver threads spawned, no listen socket opened");
        return;
    }

    // DNS resolution (off the reactor; no threads running). Batch
    // contains one entry per configured upstream plus a `bind` entry
    // for bind_host. For literal hosts (IP addresses) DnsResolver
    // short-circuits without spawning worker threads, so
    // literal-only deployments pay zero DNS cost here.
    //
    // The `tag` field distinguishes bind from upstream in the result
    // pass below. Upstream tags are prefixed "upstream:<name>".
    std::vector<NET_DNS_NAMESPACE::ResolveRequest> batch;
    {
        NET_DNS_NAMESPACE::ResolveRequest bind_req;
        bind_req.host    = live_config_.bind_host;
        bind_req.port    = live_config_.bind_port;
        bind_req.family  = live_config_.dns.lookup_family;
        bind_req.timeout = std::chrono::milliseconds(
            live_config_.dns.resolve_timeout_ms);
        bind_req.tag     = "bind";
        batch.push_back(std::move(bind_req));
    }
    for (const auto& u : live_config_.upstreams) {
        NET_DNS_NAMESPACE::ResolveRequest r;
        r.host    = u.host;
        r.port    = u.port;
        r.family  = live_config_.dns.lookup_family;
        r.timeout = std::chrono::milliseconds(
            live_config_.dns.resolve_timeout_ms);
        r.tag     = "upstream:" + u.name;
        batch.push_back(std::move(r));
    }

    // INVARIANT — NO MUTEX held across this call. ResolveMany blocks
    // for up to `dns.overall_timeout_ms` on slow/wedged DNS; if any
    // lock were held here that observability getters or Stop's barrier
    // also acquired, /stats and shutdown would block for the full DNS
    // budget. Start() is the only caller today and runs lock-free.
    // Step-11's hostname-aware reload MUST follow the same discipline:
    // compute the new endpoint OUTSIDE any lock, then atomic-store the
    // resolved_endpoint_ pointer atomically. Reload-vs-Reload
    // serialization, if needed, must use a freshly-named mutex with
    // strict invariants (NO blocking I/O, NOT acquired by Stop, NOT
    // acquired by observability getters) — see the deleted `reload_mtx_`
    // docstring in http_server.h for the rationale.
    auto results = dns_resolver_->ResolveMany(
        std::move(batch),
        std::chrono::milliseconds(live_config_.dns.overall_timeout_ms));

    // Bind resolution failure is fatal — the server cannot start without
    // a valid bind address. Upstream failures are fatal too (the operator
    // explicitly configured the upstream; silently starting with a dead
    // pool would produce confusing runtime errors). Step 11's reload path
    // applies stale_on_error; startup is always strict.
    for (const auto& r : results) {
        if (r.error) {
            throw std::runtime_error(
                "DNS resolution failed for " + r.tag + " (" + r.host + "): " +
                r.error_message);
        }
    }

    // TWO-PHASE COMMIT for resolved state. Populate LOCALS here; the members `bind_resolved_` /
    // `upstream_resolved_` are assigned only after both shutdown gates
    // pass. On any gate-triggered abort, the locals drop on scope exit
    // and the members stay default-constructed, so GetBindResolved() /
    // MarkServerReady see an empty map / absent bind — the server
    // behaves as if Start() had never committed.
    InetAddr bind_resolved_addr;
    std::optional<NET_DNS_NAMESPACE::ResolvedEndpoint> local_bind;
    NET_DNS_NAMESPACE::ResolvedMap local_upstream;
    for (auto& r : results) {
        if (r.tag == "bind") {
            bind_resolved_addr = r.addr;
            local_bind = r;
        } else if (r.tag.rfind("upstream:", 0) == 0) {
            local_upstream.emplace(
                r.tag.substr(std::string("upstream:").size()),
                std::make_shared<const NET_DNS_NAMESPACE::ResolvedEndpoint>(r));
        }
    }

    // If Stop() landed while ResolveMany was blocking (can block for up to
    // dns.overall_timeout_ms), abort cleanly here BEFORE opening any
    // listen socket. Release-acquire semantics: pairs with Stop's
    // release-store on `stopping_`.
    if (stopping_.load(std::memory_order_acquire)) {
        logging::Get()->info(
            "Startup aborted after DNS resolution (stop requested); "
            "no listen socket opened");
        return;
    }

    net_server_.StartListening(bind_resolved_addr);

    // When bind_port was 0 at resolve time, ResolvedEndpoint.port == 0. The kernel
    // assigned a real port inside bind(2). Sync the LOCAL copy so
    // /stats.bind (populated below at the commit point) reports the
    // actual listening port. `InetAddr::SetPort` writes sin_port /
    // sin6_port in place; the already-valid addr/family bytes from
    // getaddrinfo are preserved.
    if (local_bind) {
        const uint16_t bound_port =
            static_cast<uint16_t>(net_server_.GetBoundPort());
        local_bind->addr.SetPort(bound_port);
        local_bind->port = bound_port;
    }

    if (stopping_.load(std::memory_order_acquire)) {
        logging::Get()->info(
            "Startup aborted after listen socket opened (stop requested); "
            "closing listener via NetServer state-2 tolerance");
        net_server_.Stop();
        return;
    }

    bind_resolved_     = std::move(local_bind);
    upstream_resolved_ = std::move(local_upstream);

    net_server_.Start();
}

void HttpServer::SetReadyCallback(std::function<void()> cb) {
    net_server_.SetReadyCallback([this, user_cb = std::move(cb)]() {
        MarkServerReady();
        if (user_cb) user_cb();
    });
}

int HttpServer::GetBoundPort() const {
    return net_server_.GetBoundPort();
}

ServerConfig HttpServer::GetLiveConfigSnapshot() const {
    // `reload_mtx_` is mutable so `const` callers can lock.
    // Takes a full copy under the mutex so the caller sees a coherent
    // snapshot even while a Reload is mutating the live state.
    std::lock_guard<std::mutex> lock(reload_mtx_);
    return live_config_;
}

std::optional<NET_DNS_NAMESPACE::ResolvedEndpoint>
HttpServer::GetBindResolved() const {
    // No lock: `bind_resolved_` is assigned once in Start() before
    // server_ready_ flips true. Readers that care about the "startup
    // complete" contract check IsReady() first; readers that just want
    // "has Start() reached the commit point" take the std::optional
    // check as the answer (absent = not yet / aborted).
    return bind_resolved_;
}

void HttpServer::ScheduleStopAfterCurrentResponse() {
    bool expected = false;
    if (!stop_scheduled_.compare_exchange_strong(
            expected, true,
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return;
    }
    // Route through NetServer's accessor; Stop() runs on conn_dispatcher_'s
    // thread (NOT a socket dispatcher) so the drain barrier engages cleanly.
    // `[this]` is safe: NetServer is a member of HttpServer, joined before
    // ~HttpServer returns.
    //
    // On enqueue-failure the CAS stays latched — both failure modes (null
    // pre-MarkServerReady, was_stopped() post-Stop) imply Stop() is either
    // unneeded or already ran. Keeping the latch is correct: subsequent
    // calls correctly no-op rather than re-attempting a queue that won't
    // accept the task. NetServer's warn-log is the audit trail.
    (void)net_server_.EnQueueOnConnDispatcher([this]() { Stop(); });
}

void HttpServer::Stop() {
    // First executable line: publish shutdown intent with release
    // ordering. Start()/Reload() poll this at phase boundaries with
    // acquire ordering so they can abort cleanly even while wedged in
    // DNS.
    //
    // Stop's pre-drain accept-close path stays lock-free. The post-drain
    // teardown barrier acquires `reload_mtx_` so a Stop observed mid-
    // reload waits for the reload body to complete before tearing the
    // server down. Setting `stopping_` here as line one preserves the
    // design invariant that shutdown intent is visible BEFORE any
    // accept-close, drain, or barrier work runs — Reload polls this
    // atomic at every phase boundary so a Stop landing mid-DNS still
    // aborts the reload cleanly.
    stopping_.store(true, std::memory_order_release);

    logging::Get()->info("HttpServer stopping");

    // Prevent Reload() from mutating dead state after Stop().
    server_ready_.store(false, std::memory_order_release);
    // Mark shutdown started — used by GetStats() to keep reporting uptime
    // during the drain phase (server_ready_ is already false at this point).
    // The release barrier publishes the already-written start_time_.
    shutting_down_started_.store(true, std::memory_order_release);

    // Stop accepting FIRST — prevents new connections from being accepted
    // between the WS snapshot and the H2 drain snapshot. Without this, a WS
    // accepted in the gap would miss the 1001 "Going Away" close frame.
    net_server_.StopAccepting();

    // Publish auth shutdown intent EARLY (before the protocol drain) so
    // background OIDC/JWKS retry timers and middleware-triggered kid-miss
    // refreshes observe stopping_ and stop kicking new UpstreamHttpClient
    // checkouts during the drain window. RequestStop() only sets the
    // atomic — per-issuer teardown (which serialises against in-flight
    // Reload via AuthManager::reload_mtx_) is deferred to the post-barrier
    // Stop() call. AuthManager::Reload also acquire-loads stopping_ at
    // entry, so a Reload thread that observes the publish bails before
    // re-arming discovery.
    if (auth_manager_) {
        auth_manager_->RequestStop();
    }

    // NOTE: upstream_manager_->InitiateShutdown() is NOT called here.
    // It is deferred to pre_stop_drain_cb (after H2/WS/H1 protocol drain)
    // so that proxy handlers dispatched during the drain window can still
    // call CheckoutAsync() successfully. Calling InitiateShutdown too early
    // would reject checkouts from already-accepted requests that only reach
    // their upstream call late in the drain phase.
    //
    // HTTP/1 proxy handlers with no buffered client response at the time of
    // the close sweep are protected by opting in via
    // HttpConnectionHandler::SetShutdownExempt(true). The scan below (after
    // the WS/H2 draining set is assembled) adds those connections to
    // draining_conn_ptrs, exempting them from the CloseAfterWrite sweep until
    // the handler sets the flag back to false (typically right before the
    // final SendResponse).

    // Collect WS connections while holding the lock, then send close frames
    // AFTER releasing. Sending under the lock would deadlock: a failed inline
    // write in DoSendRaw → CallCloseCb → HandleCloseConnection → conn_mtx_.
    std::vector<std::pair<std::shared_ptr<HttpConnectionHandler>,
                          std::shared_ptr<ConnectionHandler>>> ws_conns;
    std::set<ConnectionHandler*> ws_draining;
    {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        for (auto& pair : http_connections_) {
            auto* ws = pair.second->GetWebSocket();
            if (!ws) continue;
            auto conn = pair.second->GetConnection();
            if (ws->IsOpen()) {
                // Active WS — will send close frame below
                ws_conns.emplace_back(pair.second, conn);
                if (conn) ws_draining.insert(conn.get());
            } else if (ws->IsClosing()) {
                // Already in close handshake (sent close, waiting for reply).
                // Must exempt from the generic close sweep so the peer has
                // time to reply before the transport is torn down.
                if (conn) ws_draining.insert(conn.get());
            }
        }
        // Install ws_draining_ INSIDE conn_mtx_ so IsClosing() entries are
        // published atomically with the snapshot. Without this, a peer that
        // finishes the close handshake between lock release and ws_draining_
        // installation would be missed by OnWsDrainComplete (sees empty set),
        // causing shutdown to wait the full 6s timeout on a stale entry.
        if (!ws_draining.empty()) {
            std::lock_guard<std::mutex> dlck(drain_mtx_);
            ws_draining_ = ws_draining;
        }
    }
    // Send 1001 Going Away close frames outside the lock.
    for (auto& [http_conn, conn] : ws_conns) {
        auto* ws = http_conn->GetWebSocket();
        if (ws && ws->IsOpen()) {
            try {
                ws->SendClose(1001, "Going Away");
            }
            catch (...) {}
        }
    }

    // Rescan: catch keep-alive connections that upgraded to WS between the
    // initial snapshot and now. These late upgrades missed the 1001 close
    // frame above. The window is small but real under concurrent traffic.
    {
        std::vector<std::pair<std::shared_ptr<HttpConnectionHandler>,
                              std::shared_ptr<ConnectionHandler>>> late_ws;
        {
            std::lock_guard<std::mutex> lck(conn_mtx_);
            for (auto& pair : http_connections_) {
                auto* ws = pair.second->GetWebSocket();
                if (!ws) continue;
                // Catch both IsOpen (will send close) and IsClosing (already
                // in close handshake — needs drain tracking like the initial
                // snapshot's IsClosing path).
                if (!ws->IsOpen() && !ws->IsClosing()) continue;
                auto conn = pair.second->GetConnection();
                if (!conn || ws_draining.count(conn.get())) continue;
                late_ws.emplace_back(pair.second, conn);
            }
        }
        // Pre-populate drain tracking before sending close frames (same
        // pattern as the initial snapshot — prevents fast-close races).
        {
            std::lock_guard<std::mutex> dlck(drain_mtx_);
            for (auto& [http_conn, conn] : late_ws) {
                if (conn) {
                    ws_draining.insert(conn.get());
                    ws_draining_.insert(conn.get());
                }
            }
        }
        for (auto& [http_conn, conn] : late_ws) {
            auto* ws = http_conn->GetWebSocket();
            if (ws && ws->IsOpen()) {
                try {
                    ws->SendClose(1001, "Going Away");
                } catch (...) {}
            }
        }
    }

    // Graceful HTTP/2 shutdown: request GOAWAY + drain on the dispatcher thread.
    // Collect H2 connections under conn_mtx_ first, then release before
    // acquiring drain_mtx_ to avoid nested lock ordering (conn_mtx_ → drain_mtx_).
    using H2Pair = std::pair<std::shared_ptr<Http2ConnectionHandler>,
                             std::shared_ptr<ConnectionHandler>>;
    std::vector<H2Pair> h2_snapshot;
    {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        h2_snapshot.reserve(h2_connections_.size());
        for (auto& [fd, h2_conn] : h2_connections_) {
            auto conn = h2_conn->GetConnection();
            if (!conn) continue;
            h2_snapshot.emplace_back(h2_conn, std::move(conn));
        }
    }

    std::set<ConnectionHandler*> draining_conn_ptrs;
    for (auto& [h2_conn, conn] : h2_snapshot) {
        // Skip connections that closed between snapshot and now
        if (conn->IsClosing()) continue;
        ConnectionHandler* conn_ptr = conn.get();

        // Install drain-complete callback on the dispatcher thread to avoid
        // racing with NotifyDrainComplete (which reads drain_complete_cb_
        // on the dispatcher thread). std::function is not safe for concurrent
        // read/write, so both must happen on the same thread.
        {
            auto h2 = h2_conn;  // copy shared_ptr for the lambda
            conn->RunOnDispatcher([h2, this, conn_ptr]() {
                h2->SetDrainCompleteCallback([this, conn_ptr]() {
                    OnH2DrainComplete(conn_ptr);
                });
            });
        }

        // Strong refs — kept alive through drain.
        // Install callback + push atomically under drain_mtx_ to prevent
        // the race where HandleCloseConnection runs OnH2DrainComplete
        // between callback install and push (finding nothing to remove).
        {
            std::lock_guard<std::mutex> dlck(drain_mtx_);
            h2_draining_.push_back({h2_conn, conn});
        }
        draining_conn_ptrs.insert(conn_ptr);

        // Enqueue GOAWAY + drain check on dispatcher thread
        h2_conn->RequestShutdown();

        // Re-check: if the connection closed during setup, remove the stale
        // entry now. HandleCloseConnection may have already tried and missed.
        if (conn->IsClosing()) {
            OnH2DrainComplete(conn_ptr);
        }
    }

    // Merge WS draining set into H2 draining set — both are exempt from
    // the generic close sweep in NetServer::Stop().
    draining_conn_ptrs.insert(ws_draining.begin(), ws_draining.end());

    // HTTP/1 async handlers (proxy / deferred responses) mark their transport
    // exempt via ConnectionHandler::SetShutdownExempt, which NetServer's
    // sweep live-checks per iteration. A pre-sweep snapshot here would be
    // UNSAFE: a request that enters its async handler after the snapshot
    // but before the sweep would be dropped by CloseAfterWrite on an empty
    // output buffer. The live check closes that race.

    // Note: pending_detection_ connections are NOT exempted from the close
    // sweep here. If one becomes H2 late, DetectAndRouteProtocol's late
    // drain path clears the pre-armed CloseAfterWrite and sets shutdown-
    // exempt to block the stale lambda, then hands the connection to the
    // H2 drain mechanism. Exempting all pending connections upfront would
    // leave unclassified/HTTP/1 sockets open with no drain tracking.

    if (!draining_conn_ptrs.empty()) {
        net_server_.SetDrainingConns(std::move(draining_conn_ptrs));
    }

    // H1 drain timeout: gives in-flight HTTP/1 responses time to flush
    // under backpressure before StopEventLoop kills the event loops.
    static constexpr int H1_DRAIN_TIMEOUT_SEC = 2;
    static constexpr int PUMP_INTERVAL_MS = 200;

    if (!net_server_.IsOnDispatcherThread()) {
        bool has_ws = !ws_draining.empty();
        net_server_.SetPreStopDrainCallback([this, has_ws]() {
            WaitForH2Drain();
            if (has_ws) {
                net_server_.SetTimerInterval(1);
                std::unique_lock<std::mutex> lck(drain_mtx_);
                drain_cv_.wait_until(lck,
                    std::chrono::steady_clock::now() +
                        std::chrono::seconds(6),
                    [this]() { return ws_draining_.empty(); });
                // Force-close WS connections that didn't complete handshake.
                // Without this, they stay exempt from the close sweep and
                // only close on shared_ptr destruction, skipping OnClose callbacks.
                if (!ws_draining_.empty()) {
                    logging::Get()->warn("WS drain timeout, force-closing {} "
                                         "remaining connections",
                                         ws_draining_.size());
                    auto remaining = std::move(ws_draining_);
                    ws_draining_.clear();
                    lck.unlock();
                    for (auto* conn_ptr : remaining) {
                        // Look up the connection in http_connections_ to get
                        // the shared_ptr needed for SafeNotifyWsClose + ForceClose.
                        std::shared_ptr<HttpConnectionHandler> http_conn;
                        std::shared_ptr<ConnectionHandler> conn;
                        {
                            std::lock_guard<std::mutex> clck(conn_mtx_);
                            for (auto& [fd, hc] : http_connections_) {
                                auto c = hc->GetConnection();
                                if (c && c.get() == conn_ptr) {
                                    http_conn = hc;
                                    conn = c;
                                    break;
                                }
                            }
                        }
                        SafeNotifyWsClose(http_conn);
                        if (conn) conn->ForceClose();
                    }
                }
            }
            // Wait for HTTP/1 output buffers to drain (max 2s).
            // Without this, large/slow responses are truncated when
            // StopEventLoop kills the event loops.
            {
                auto h1_deadline = std::chrono::steady_clock::now() +
                                   std::chrono::seconds(H1_DRAIN_TIMEOUT_SEC);
                while (std::chrono::steady_clock::now() < h1_deadline) {
                    if (!HasPendingH1Output()) break;
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
            }
            // Re-check for late H2 sessions added by DetectAndRouteProtocol
            // during the WS/H1 drain phases above. Without this, a slow
            // h2c connection classified after WaitForH2Drain returned would
            // never get its streams drained.
            {
                std::unique_lock<std::mutex> lck(drain_mtx_);
                if (!h2_draining_.empty()) {
                    lck.unlock();
                    WaitForH2Drain();
                }
            }
            const auto drain_budget = std::chrono::seconds(
                shutdown_drain_timeout_sec_.load(std::memory_order_relaxed));
            // Single shutdown deadline anchors steps 1/2/3 (observability
            // flush, upstream drain, kill+shutdown) and the post-upstream
            // H1 flush below. The earlier H1/H2/WS protocol drains have
            // their own independent timeouts (H1_DRAIN_TIMEOUT_SEC, H2
            // GOAWAY drain, WS close) and are NOT folded into this
            // budget — operator-configured shutdown_drain_timeout_sec
            // is the cap for this section, not for total Stop() wall.
            const auto shutdown_deadline =
                std::chrono::steady_clock::now() + drain_budget;
            auto budget_left = [shutdown_deadline]() {
                auto now = std::chrono::steady_clock::now();
                if (now >= shutdown_deadline) {
                    return std::chrono::milliseconds{0};
                }
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                    shutdown_deadline - now);
            };

            // Step 1 — observability flush BEFORE upstream pool
            // shutdown. The BatchSpanProcessor's final flush (when the
            // OTLP push pipeline is wired) routes through
            // UpstreamHttpClient against the same pools that
            // InitiateShutdown is about to take down; running flush
            // first keeps those checkouts valid. Today's
            // NoopSpanProcessor wiring makes flush a no-op, but we wait
            // for natural finalize drain so proxy in-flight that
            // completes during the upcoming upstream drain doesn't
            // race the kill loop.
            const bool flushed = FlushObservabilityForShutdown(budget_left());
            // Step 2 — upstream shutdown. Initiate AFTER protocol drain
            // so proxy handlers dispatched during the drain can still
            // check out. In-flight proxy requests that complete during
            // this window finalize via the normal path against still-
            // live snapshots.
            if (upstream_manager_) {
                upstream_manager_->InitiateShutdown(
                    shutdown_drain_timeout_sec_.load(
                        std::memory_order_relaxed));
                upstream_manager_->WaitForDrain(budget_left());
            }
            // Step 3 — kill survivors + BeginShutdown AFTER upstream
            // drain so any proxy in-flight that finalized during step 2
            // reached Span::End before the kill sweep.
            KillAndShutdownObservability(budget_left(), flushed);
            // Post-upstream H1 flush window: an async (exempt) HTTP/1
            // handler whose completion fires during the upstream drain
            // (or that takes longer than the first H1 drain loop) only
            // starts writing its client response after the earlier H1
            // drain has finished. Bounded by the same shutdown deadline
            // as everything else.
            {
                auto h1_deadline =
                    std::chrono::steady_clock::now() + budget_left();
                while (std::chrono::steady_clock::now() < h1_deadline) {
                    if (!HasPendingH1Output()) break;
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
            }
        });
    } else {
        // On a dispatcher thread: poll with task pump between waits.
        logging::Get()->warn("HttpServer::Stop() called from dispatcher thread — "
                             "using abbreviated drain");
        bool has_ws = !ws_draining.empty();
        net_server_.SetTimerInterval(1);
        net_server_.SetPreStopDrainCallback([this, has_ws]() {
            // H2 drain: poll with task pump instead of blocking wait.
            {
                auto deadline = std::chrono::steady_clock::now() +
                                std::chrono::seconds(
                                    shutdown_drain_timeout_sec_.load(
                                        std::memory_order_relaxed));
                while (std::chrono::steady_clock::now() < deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    std::unique_lock<std::mutex> lck(drain_mtx_);
                    if (h2_draining_.empty()) break;
                    drain_cv_.wait_for(lck,
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
            }
            // Force-close H2 connections that didn't complete drain.
            {
                std::unique_lock<std::mutex> lck(drain_mtx_);
                if (!h2_draining_.empty()) {
                    logging::Get()->warn(
                        "Dispatcher-thread H2 drain timeout, "
                        "force-closing {} remaining connections",
                        h2_draining_.size());
                    auto remaining = std::move(h2_draining_);
                    h2_draining_.clear();
                    lck.unlock();
                    for (auto& d : remaining) {
                        if (d.conn) d.conn->ForceClose();
                    }
                }
            }
            // WS drain: poll for close completion.
            if (has_ws) {
                auto ws_deadline = std::chrono::steady_clock::now() +
                                   std::chrono::seconds(6);
                while (std::chrono::steady_clock::now() < ws_deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    std::unique_lock<std::mutex> lck(drain_mtx_);
                    if (ws_draining_.empty()) break;
                    drain_cv_.wait_for(lck,
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
                // Force-close remaining WS connections (same as off-thread path).
                std::unique_lock<std::mutex> lck(drain_mtx_);
                if (!ws_draining_.empty()) {
                    logging::Get()->warn(
                        "Dispatcher-thread WS drain timeout, "
                        "force-closing {} remaining connections",
                        ws_draining_.size());
                    auto remaining = std::move(ws_draining_);
                    ws_draining_.clear();
                    lck.unlock();
                    for (auto* conn_ptr : remaining) {
                        std::shared_ptr<HttpConnectionHandler> http_conn;
                        std::shared_ptr<ConnectionHandler> conn;
                        {
                            std::lock_guard<std::mutex> clck(conn_mtx_);
                            for (auto& [fd, hc] : http_connections_) {
                                auto c = hc->GetConnection();
                                if (c && c.get() == conn_ptr) {
                                    http_conn = hc;
                                    conn = c;
                                    break;
                                }
                            }
                        }
                        SafeNotifyWsClose(http_conn);
                        if (conn) conn->ForceClose();
                    }
                }
            }
            // HTTP/1 drain with task pump.
            {
                auto h1_deadline = std::chrono::steady_clock::now() +
                                   std::chrono::seconds(H1_DRAIN_TIMEOUT_SEC);
                while (std::chrono::steady_clock::now() < h1_deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    if (!HasPendingH1Output()) break;
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
            }
            // Re-check for late H2 sessions (same as off-thread path).
            // Must release drain_mtx_ before ProcessSelfDispatcherTasks:
            // H2 drain callbacks call OnH2DrainComplete which takes drain_mtx_.
            {
                auto deadline = std::chrono::steady_clock::now() +
                                std::chrono::seconds(
                                    shutdown_drain_timeout_sec_.load(
                                        std::memory_order_relaxed));
                bool has_late = false;
                { std::lock_guard<std::mutex> lck(drain_mtx_); has_late = !h2_draining_.empty(); }
                while (has_late && std::chrono::steady_clock::now() < deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    std::unique_lock<std::mutex> lck(drain_mtx_);
                    if (h2_draining_.empty()) break;
                    drain_cv_.wait_for(lck, std::chrono::milliseconds(PUMP_INTERVAL_MS));
                    has_late = !h2_draining_.empty();
                }
                // Force-close remaining late H2 sessions.
                std::unique_lock<std::mutex> lck(drain_mtx_);
                if (!h2_draining_.empty()) {
                    logging::Get()->warn(
                        "Late H2 drain timeout, force-closing {} remaining",
                        h2_draining_.size());
                    auto remaining = std::move(h2_draining_);
                    h2_draining_.clear();
                    lck.unlock();
                    for (auto& d : remaining) {
                        if (d.conn) d.conn->ForceClose();
                    }
                }
            }
            const auto drain_budget_sec = std::chrono::seconds(
                shutdown_drain_timeout_sec_.load(std::memory_order_relaxed));
            // Single shutdown deadline — same hard-cap contract as the
            // off-thread path above.
            const auto dt_shutdown_deadline =
                std::chrono::steady_clock::now() + drain_budget_sec;
            auto dt_budget_left = [dt_shutdown_deadline]() {
                auto now = std::chrono::steady_clock::now();
                if (now >= dt_shutdown_deadline) {
                    return std::chrono::milliseconds{0};
                }
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                    dt_shutdown_deadline - now);
            };
            // Step 1 — observability flush BEFORE upstream pool
            // shutdown — see the off-thread path above for rationale.
            const bool flushed = FlushObservabilityForShutdown(
                dt_budget_left());
            // Step 2 — upstream drain — initiate AFTER protocol drains
            // so late proxy handlers can still check out. Then poll
            // with task pump until leases return, and force-close
            // stragglers.
            if (upstream_manager_) {
                upstream_manager_->InitiateShutdown(
                    shutdown_drain_timeout_sec_.load(
                        std::memory_order_relaxed));
                static constexpr int UP_PUMP_MS = 200;
                auto up_deadline =
                    std::chrono::steady_clock::now() + dt_budget_left();
                while (std::chrono::steady_clock::now() < up_deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    if (upstream_manager_->AllDrained()) break;
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(UP_PUMP_MS));
                }
                upstream_manager_->ForceCloseRemaining();
            }
            // Step 3 — kill survivors + BeginShutdown AFTER upstream
            // drain so any proxy in-flight that finalized during step 2
            // reached Span::End before the kill sweep.
            KillAndShutdownObservability(dt_budget_left(), flushed);
            // Post-upstream H1 flush window — bounded by the same
            // shutdown deadline as everything else.
            {
                auto h1_deadline =
                    std::chrono::steady_clock::now() + dt_budget_left();
                while (std::chrono::steady_clock::now() < h1_deadline) {
                    net_server_.ProcessSelfDispatcherTasks();
                    if (!HasPendingH1Output()) break;
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(PUMP_INTERVAL_MS));
                }
            }
        });
    }

    // Upstream shutdown is handled inside pre_stop_drain_cb (below),
    // which runs AFTER H2 stream drain, WS close handshake, and H1 flush.
    // This ensures in-flight proxy requests from all protocol paths complete
    // before upstream checkouts are rejected.

    net_server_.Stop();

    // Post-drain teardown barrier. Blocks until any in-progress Reload
    // releases reload_mtx_, ensuring teardown (connection map clear,
    // proxy_handlers_ clear) cannot race with a Reload that is still in
    // its apply phase. stopping_=true is already visible to Reload's
    // acquire-load gates, so this lock just waits for the
    // gate-check-then-return path.
    { std::lock_guard<std::mutex> lck(reload_mtx_); }

    // Cancel in-flight auth discovery / JWKS fetches AFTER the barrier so
    // it cannot race with a Reload's auth ApplyReload. Each Issuer bumps
    // its generation token so late-arriving completions drop cleanly.
    // Idempotent — ~AuthManager → Stop() runs again at destruction.
    if (auth_manager_) {
        auth_manager_->Stop();
    }

    // Do NOT reset upstream_manager_ here. In the stop-from-handler case,
    // the calling handler is still on the stack and may hold an UpstreamLease
    // that destructs when the handler unwinds. upstream_manager_ must outlive
    // all handler stack frames. It is destroyed naturally by ~HttpServer()
    // after Stop() returns and all stack frames have unwound.

    {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        http_connections_.clear();
        h2_connections_.clear();
        pending_detection_.clear();
    }
    // Clear proxy handlers after upstream shutdown. ProxyHandlers hold raw
    // UpstreamManager* pointers, but upstream_manager_ is still alive here
    // (destroyed in ~HttpServer). Clearing here prevents any stale route
    // callback from reaching a proxy handler after Stop().
    proxy_handlers_.clear();
    proxy_route_methods_.clear();

    // Clear one-shot drain state (Stop may be called from destructor too)
    {
        std::lock_guard<std::mutex> dlck(drain_mtx_);
        h2_draining_.clear();
        ws_draining_.clear();
    }
    // Clear shutdown flag so GetStats() stops reporting uptime.
    // Without this, uptime keeps increasing after Stop() completes.
    shutting_down_started_.store(false, std::memory_order_release);
}

void HttpServer::OnH2DrainComplete(ConnectionHandler* conn_ptr) {
    // Called from dispatcher thread when an H2 connection finishes draining.
    std::lock_guard<std::mutex> lck(drain_mtx_);
    h2_draining_.erase(
        std::remove_if(h2_draining_.begin(), h2_draining_.end(),
            [conn_ptr](const DrainingH2Conn& d) {
                return d.conn.get() == conn_ptr;
            }),
        h2_draining_.end());
    if (h2_draining_.empty()) {
        drain_cv_.notify_one();
    }
}

void HttpServer::OnWsDrainComplete(ConnectionHandler* conn_ptr) {
    std::lock_guard<std::mutex> lck(drain_mtx_);
    if (ws_draining_.erase(conn_ptr) > 0 && ws_draining_.empty()) {
        drain_cv_.notify_one();
    }
}

void HttpServer::WaitForH2Drain() {
    std::unique_lock<std::mutex> lck(drain_mtx_);
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::seconds(
                        shutdown_drain_timeout_sec_.load(std::memory_order_relaxed));
    drain_cv_.wait_until(lck, deadline, [this]() {
        return h2_draining_.empty();
    });

    if (!h2_draining_.empty()) {
        logging::Get()->warn("H2 drain timeout, force-closing remaining connections");
        // Timeout: force-close remaining. Move to local to avoid holding
        // drain_mtx_ during ForceClose (prevents lock coupling with late callbacks).
        auto remaining = std::move(h2_draining_);
        h2_draining_.clear();
        lck.unlock();
        for (auto& d : remaining) {
            if (d.conn) d.conn->ForceClose();
        }
    }
}

bool HttpServer::WaitForAllAsyncDrain(
        std::chrono::milliseconds timeout) {
    const auto drain_started_at = std::chrono::steady_clock::now();
    const auto budget_ms = timeout;
    // Predicate gates each counter on its owning manager being non-
    // null. Null managers contribute zero, so the predicate short-
    // circuits true when nothing is in flight.
    //
    // The observability check covers THREE counters:
    //   - inflight_finalizations_  : registered, not-yet-finalized.
    //   - finalizers_in_progress_  : a finalize won the CAS and is
    //                                still inside OnFinalizeWinner.
    //                                Decremented AFTER inflight is
    //                                decremented, so the window where
    //                                inflight==0 but finalizer hasn't
    //                                returned must also be drained.
    //   - kill_marshals_in_flight_ : KillOutstandingSnapshots
    //                                bumped this counter under
    //                                finalizers_done_mtx_ for every
    //                                snapshot that marshalled to its
    //                                owning_dispatcher via
    //                                EnQueueDelayed; the closure's RAII
    //                                guard decrements under the same
    //                                mutex when the kill body returns.
    //                                The drain barrier waits for every
    //                                marshaled closure to complete.
    auto* upm = upstream_manager_.get();
    auto* obs = observability_manager_.get();
    auto predicate = [upm, obs]() {
        return (upm == nullptr
                || (upm->active_leases() == 0
                    && upm->inflight_transactions() == 0))
            && (obs == nullptr
                || (obs->inflight_finalizations() == 0
                    && obs->finalizers_in_progress() == 0
                    && obs->kill_marshals_in_flight() == 0));
    };

    if (predicate()) return true;

    auto deadline = std::chrono::steady_clock::now() + timeout;

    if (obs) {
        // The observability cv signals on every finalize-decrement.
        // Re-check the upstream half on each wake — that side has no
        // cv of its own.
        std::unique_lock<std::mutex> lck(obs->finalizers_done_mtx());
        while (!predicate()) {
            if (std::chrono::steady_clock::now() >= deadline) break;
            obs->finalizers_done_cv().wait_for(
                lck, std::chrono::milliseconds(50));
        }
    } else if (upm) {
        // No observability manager — periodically re-check the
        // predicate, with a wakeup hook on the upstream drain cv as
        // an opportunistic short-circuit. PoolPartition's
        // MaybeSignalDrain only fires on the LAST decrement to zero
        // (gated on shutting_down_ && outstanding_conns <= 0), and
        // DecInflightTransactions is a silent atomic — so the cv is
        // not a reliable per-event wake. The 50 ms timer is what
        // actually drives progress; the cv occasionally lets us
        // short-circuit on the final zero-crossing.
        std::unique_lock<std::mutex> lck(upm->drain_mtx());
        while (!predicate()) {
            if (std::chrono::steady_clock::now() >= deadline) break;
            upm->drain_cv().wait_for(lck, std::chrono::milliseconds(50));
        }
    }

    bool drained = predicate();
    if (!drained) {
        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - drain_started_at);
        logging::Get()->warn(
            "WaitForAllAsyncDrain timeout — "
            "budget_ms={} elapsed_ms={} active_leases={} "
            "inflight_transactions={} inflight_finalizations={} "
            "finalizers_in_progress={} kill_marshals_in_flight={}",
            budget_ms.count(), elapsed_ms.count(),
            upm ? upm->active_leases() : 0,
            upm ? upm->inflight_transactions() : 0,
            obs ? obs->inflight_finalizations() : 0,
            obs ? obs->finalizers_in_progress() : 0,
            obs ? obs->kill_marshals_in_flight() : 0);
    }
    return drained;
}

bool HttpServer::FlushObservabilityForShutdown(
        std::chrono::milliseconds budget) {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    auto remaining = [deadline]() {
        const auto now = std::chrono::steady_clock::now();
        return now >= deadline ? std::chrono::milliseconds{0}
            : std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
    };

    // Drain in-flight requests first so their FinalizeIfSnapshot calls
    // populate the processor queues BEFORE FlushAll runs.
    const bool drained = WaitForAllAsyncDrain(remaining());
    if (observability_manager_) {
        observability_manager_->FlushAll(remaining());
    }
    return drained;
}

void HttpServer::KillAndShutdownObservability(
        std::chrono::milliseconds budget,
        bool drained_in_flush_phase) {
    if (!observability_manager_) return;
    // Anchor on a single deadline so the function's total wall <= budget.
    // The original split passed `budget` to BOTH the finalizer-drain
    // wait_until AND BeginShutdown's JoinWorkers, allowing 2x budget
    // worst case. Compute remaining-after-each-step instead.
    const auto deadline =
        std::chrono::steady_clock::now() + budget;
    auto remaining = [deadline]() {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return std::chrono::milliseconds{0};
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - now);
    };
    if (!drained_in_flush_phase) {
        // KillOutstandingSnapshots is synchronous CAS work; the grace
        // parameter is currently unused (see method docstring). Skip
        // when step 1 already drained — the registry is empty.
        observability_manager_->KillOutstandingSnapshots(remaining());
    }
    // Always wait for finalizers_in_progress_ to drain before
    // BeginShutdown, even when step 1 returned drained=true. Step 2's
    // upstream-pool drain runs between step 1 and here, and proxy
    // transactions that complete during step 2 trigger fresh
    // FinalizeFromSnapshot calls. Those finalizers may be mid-
    // OnFinalizeWinner when this function is entered; if BeginShutdown
    // signals the processor before they reach Span::End, OnEnd sees
    // shutting_down_ and drops the completed span as post-shutdown
    // overflow. Today's NoopSpanProcessor masks the loss; the moment
    // BatchSpanProcessor wires in, this becomes user-visible data
    // loss.
    //
    // ALSO wait for kill_marshals_in_flight to drain. KillOutstandingSnapshots
    // enqueues cross-dispatcher kill bodies via EnQueueDelayed(0ms) and
    // returns immediately; the closures publish the matching -1s for
    // http.server.active_requests / http.client.active_requests and bump
    // reactor.otel.snapshots_killed_on_timeout from inside the queued task.
    // Without this gate, BeginShutdown can run before those closures
    // execute → the final PMR export ships stale or positive gauges.
    auto* obs = observability_manager_.get();
    {
        std::unique_lock<std::mutex> lck(obs->finalizers_done_mtx());
        obs->finalizers_done_cv().wait_until(lck, deadline, [obs]() {
            return obs->finalizers_in_progress() == 0 &&
                   obs->kill_marshals_in_flight() == 0;
        });
    }
    observability_manager_->BeginShutdown(remaining());
    // Disarm subsystems that hold a raw ObservabilityManager* but whose
    // workers cannot be joined before ~ObservabilityManager. Detached
    // pthreads inside blocking getaddrinfo (DnsResolver) are the canonical
    // case — they can return arbitrarily later and dereference the manager
    // via `state_->obs_manager` from their completion path. Nulling the
    // atomic now (manager still alive) makes those completions see null
    // and skip emit (`EmitResolveOutcomeWithManager` null-guards). Workers
    // that complete during this small window still observe the live manager
    // and emit normally — race-free either way.
    if (dns_resolver_) {
        dns_resolver_->SetObservabilityManager(nullptr);
    }
}

void HttpServer::SetupHandlers(std::shared_ptr<HttpConnectionHandler> http_conn) {
    // Apply request size limits (snapshot from atomics — cached per-connection)
    http_conn->SetMaxBodySize(max_body_size_.load(std::memory_order_relaxed));
    http_conn->SetMaxHeaderSize(max_header_size_.load(std::memory_order_relaxed));
    http_conn->SetMaxWsMessageSize(max_ws_message_size_.load(std::memory_order_relaxed));
    http_conn->SetRequestTimeout(request_timeout_sec_.load(std::memory_order_relaxed));
    http_conn->SetMaxAsyncDeferredSec(
        max_async_deferred_sec_.load(std::memory_order_relaxed));
    // Inbound H1 streaming-request watermarks. Live-reloadable via the
    // Reload() handler-walk; setter applies to subsequent streaming
    // requests on this connection.
    http_conn->SetStreamingWatermarks(
        h1_streaming_high_water_.load(std::memory_order_relaxed),
        h1_streaming_low_water_.load(std::memory_order_relaxed));

    // Count every completed HTTP parse — dispatched, rejected (400/413/etc), or
    // upgraded. Fires from HandleCompleteRequest before dispatch or rejection.
    http_conn->SetRequestCountCallback([this]() {
        total_requests_.fetch_add(1, std::memory_order_relaxed);
    });

    // Set request handler: dispatch through router.
    http_conn->SetRequestCallback(
        [this](std::shared_ptr<HttpConnectionHandler> self,
               HttpRequest& request,
               HttpResponse& response) {
            active_requests_->fetch_add(1, std::memory_order_relaxed);
            RequestGuard guard{active_requests_};

            // Classifier-reject short-circuit MUST fire here, BEFORE
            // GetAsyncHandler / RunMiddleware. The async-proxy and
            // middleware-reject branches below return early without ever
            // reaching the sync-route HandleClassifierReject site; a
            // request whose classifier wrote grpc_reject_kind_ (non-POST
            // on a gRPC route, malformed grpc-timeout, sub-ms timeout)
            // would otherwise contact the upstream or run middleware on
            // structurally invalid input. FinalizeIfSnapshot owns both
            // gRPC wraps (MaybeSynthesizeGrpcRejectFromHttpStatus
            // + RewriteTrailersOnlyForGrpcWeb) for H1 paths
            // — see the wrap-ownership asymmetry note above the H2
            // submit lambda. H2 carries through Http2Session's existing
            // HandleClassifierReject check at its own dispatch sites.
            if (GRPC_NAMESPACE::HandleClassifierReject(request, response)) {
                FinalizeIfSnapshot(request, response,
                                    /*error_type=*/"grpc_classifier_reject");
                return;
            }

            // Async routes take precedence over sync routes for the same
            // path. The framework dispatches async handlers as follows:
            //   1. Run middleware (auth, CORS, rate limiting). If it
            //      rejects, fall through to the sync send path with the
            //      rejection response — NEVER invoke the async handler.
            //   2. Otherwise, call BeginAsyncResponse to save request
            //      context + block the parser + mark shutdown-exempt, mark
            //      the response deferred (so HandleCompleteRequest skips
            //      auto-send), and invoke the user handler with a
            //      protocol-agnostic completion callback.
            //   3. The user invokes complete(final_response); the captured
            //      weak_ptr re-locks the handler and CompleteAsyncResponse
            //      performs normalization, sends the bytes, and either
            //      closes or resumes parsing pipelined data.
            bool async_head_fallback = false;
            auto async_handler = router_.GetAsyncHandler(
                request, &async_head_fallback);
            if (async_handler) {
                bool mw_ok = router_.RunMiddleware(request, response);
                if (!mw_ok) {
                    HttpRouter::FillDefaultRejectionResponse(response);
                    if (!server_ready_.load(std::memory_order_acquire)) {
                        response.Header("Connection", "close");
                    }
                    // Finalize before returning to the auto-send path —
                    // otherwise the snapshot's strong ref drops below
                    // and inflight_finalizations_ stays elevated.
                    FinalizeIfSnapshot(request, response,
                                        /*error_type=*/"rejected_by_middleware");
                    return;  // Sync send path below runs auto-send
                }

                // Run async middleware (e.g. OAuth introspection) BEFORE the
                // async handler so proxy routes registered via RouteAsync
                // are protected. The async-handler state machine below is
                // tightly coupled to the dispatch frame and can't host a
                // suspend/resume trampoline without a substantial refactor;
                // here we only support the SYNCHRONOUS-completion path.
                // Cache-hit / negative-hit / sync-DENY all pass through
                // immediately — only a cache miss that would actually fire
                // a network POST gets rejected with 503 + Retry-After. The
                // operator sees a clean failure (and a one-shot increment
                // of the introspection_undetermined counter) instead of a
                // silent auth bypass. Subsequent requests that hit the
                // populated cache succeed normally.
                {
                    std::shared_ptr<HttpRouter::AsyncPendingState> mw_state;
                    bool mw_sync_complete = router_.RunAsyncMiddleware(
                        request, response, mw_state);
                    if (!mw_sync_complete) {
                        // FIXME: tier-2 follow-up — wire the async-handler
                        // dispatch through the same ArmResume trampoline
                        // sync routes use, so cache-miss requests resume
                        // into the user handler instead of being 503'd.
                        //
                        // Cache-warmup-friendly fallback: do NOT TripCancel
                        // the in-flight introspection POST. Letting it
                        // complete populates the IntrospectionCache so the
                        // next request for the same token gets a hit. The
                        // mw_state's resume_cb was never armed, so when
                        // Complete fires it just stores the payload in
                        // result_slot_ and returns; the state's shared_ptr
                        // ref count drops with the closure and the slot is
                        // destroyed unused. Counter-pollution in payload's
                        // finalizer is a non-issue because the finalizer
                        // never runs.
                        response = HttpResponse();
                        response.Status(HttpStatus::SERVICE_UNAVAILABLE)
                                .Header("Retry-After", "1")
                                .Header("Cache-Control", "no-store")
                                .Text("authentication unavailable on async route — retry");
                        // The warmup 503 is auth-attributable ONLY when
                        // auth installed the async middleware. The async
                        // chain is hard-capped at 1 entry (router throws
                        // on N>1), and auth installs only when issuers are
                        // configured at boot — see the install gate above:
                        //   if (!auth_config_.issuers.empty()) ...
                        // Issuer-set deltas are restart-required, so this
                        // gate is stable across the process lifetime and
                        // mirrors the install decision exactly. If issuers
                        // are empty, the suspending middleware was an
                        // embedder's; emitting X-Auth-* headers or bumping
                        // total_undetermined_ would be misattribution and
                        // could leak debug headers on a non-auth response.
                        // Per-policy attribution for auth-owned warmup is
                        // intentionally not threaded through (BumpPerPolicy
                        // early-outs on the empty issuer/policy pair, so
                        // total_undetermined_ moves but no bucket is
                        // mis-bucketed) — wiring the matched policy
                        // through AsyncPendingState for a one-shot cache
                        // warmup path is over-engineering for the value.
                        if (auth_manager_ &&
                            !auth_config_.issuers.empty()) {
                            auth_manager_->RecordVerdict(
                                response, AUTH_NAMESPACE::VerifyOutcome::UNDETERMINED,
                                /*issuer=*/std::string{},
                                /*policy=*/std::string{},
                                AUTH_NAMESPACE::AuthCache::None);
                        }
                        if (!server_ready_.load(std::memory_order_acquire)) {
                            response.Header("Connection", "close");
                        }
                        FinalizeIfSnapshot(request, response,
                                            /*error_type=*/"async_route_warmup_unavailable");
                        return;
                    }
                    if (mw_state &&
                        mw_state->sync_result() ==
                            HttpRouter::AsyncMiddlewareResult::DENY) {
                        // Sync DENY path — response was populated by the
                        // middleware (401 / 403 / 503 builder).
                        if (!server_ready_.load(std::memory_order_acquire)) {
                            response.Header("Connection", "close");
                        }
                        FinalizeIfSnapshot(request, response,
                                            /*error_type=*/"rejected_by_async_middleware");
                        return;
                    }
                }

                // BeginAsyncResponse must see the ORIGINAL request so
                // deferred_was_head_ captures the real client method —
                // CompleteAsyncResponse uses it to strip the body at send
                // time (RFC 7231 §4.3.2), mirroring the sync HEAD path.
                response.Defer();
                self->BeginAsyncResponse(request);

                // Capture middleware-stamped headers (CORS, trace IDs,
                // cookies) so the completion callback can merge them into
                // the user's final response. Rejected requests already keep
                // these headers (the sync send path serializes `response`),
                // but successful async completions build a new HttpResponse
                // from scratch and would lose them without this capture.
                auto mw_headers = response.GetHeaders();

                std::weak_ptr<HttpConnectionHandler> weak_self = self;
                auto active_counter = active_requests_;
                auto response_claimed =
                    std::make_shared<std::atomic<bool>>(false);
                auto streaming_started =
                    std::make_shared<std::atomic<bool>>(false);
                auto bookkeeping_done =
                    std::make_shared<std::atomic<bool>>(false);
                auto cancelled = std::make_shared<std::atomic<bool>>(false);
                // Capture observability snapshot + method by value so the
                // async completion lambda can finalize even after the
                // request slot has been Reset() for the next pipelined
                // request. snap may be null when observability is disabled.
                auto obs_snap_local = request.obs_snapshot;
                const bool was_head_local = (request.method == "HEAD");
                // gRPC + gRPC-Web classifier flags captured by value so
                // the gRPC + gRPC-Web wraps fire at submit time even
                // though the live request goes out of scope across the
                // async boundary. The dispatcher-side wrap site needs
                // is_grpc_web_ / is_grpc_web_text_ / grpc_web_suffix_
                // to convert handler-returned Trailers-Only responses
                // into the in-stream trailer-frame wire shape.
                const bool req_is_grpc_local      = request.is_grpc_;
                const bool req_is_grpc_web_local  = request.is_grpc_web_;
                const bool req_is_grpc_web_text_local = request.is_grpc_web_text_;
                const std::string req_grpc_web_suffix_local =
                    request.grpc_web_suffix_;
                // Allocate a cancel slot for handler-installed cleanup
                // (e.g., ProxyHandler registers tx->Cancel() here).
                // Fired by the async abort hook below. Populated BEFORE
                // invoking async_handler so the handler can install its
                // cancel callback inline.
                auto cancel_slot =
                    std::make_shared<std::function<void()>>();
                request.async_cancel_slot = cancel_slot;
                HttpRouter::AsyncCompletionCallback complete =
                    [weak_self, active_counter,
                     mw_headers, response_claimed, bookkeeping_done,
                     cancelled, obs_snap_local, was_head_local,
                     req_is_grpc_local, req_is_grpc_web_local,
                     req_is_grpc_web_text_local,
                     req_grpc_web_suffix_local](HttpResponse final_resp) {
                        if (response_claimed->exchange(
                                true, std::memory_order_acq_rel)) {
                            return;
                        }
                        HttpResponse merged = MergeAsyncResponseHeaders(
                            final_resp, mw_headers);
                        auto s = weak_self.lock();
                        if (!s) {
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                            return;
                        }
                        auto conn = s->GetConnection();
                        if (!conn) {
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                            return;
                        }
                        auto shared_resp = std::make_shared<HttpResponse>(
                            std::move(merged));
                        conn->RunOnDispatcher(
                            [s, shared_resp, active_counter,
                             bookkeeping_done, cancelled,
                             obs_snap_local, was_head_local,
                             req_is_grpc_local, req_is_grpc_web_local,
                             req_is_grpc_web_text_local,
                             req_grpc_web_suffix_local]() {
                            if (cancelled->load(std::memory_order_acquire)) return;
                            // gRPC + gRPC-Web wraps. The async-handler
                            // path doesn't carry a live HttpRequest into
                            // the dispatcher closure; we use the per-
                            // request gRPC flags captured at dispatch
                            // time to drive a synthetic request the
                            // wraps consult for is_grpc_ / is_grpc_web_.
                            // Idempotent — short-circuits when the
                            // handler didn't return a Trailers-Only or
                            // when the request wasn't gRPC / gRPC-Web.
                            HttpRequest synthetic_req;
                            synthetic_req.is_grpc_          = req_is_grpc_local;
                            synthetic_req.is_grpc_web_      = req_is_grpc_web_local;
                            synthetic_req.is_grpc_web_text_ = req_is_grpc_web_text_local;
                            synthetic_req.grpc_web_suffix_  = req_grpc_web_suffix_local;
                            // Populate snapshot so gRPC wrap paths that
                            // write grpc_response_status_ fire correctly.
                            synthetic_req.obs_snapshot = obs_snap_local;
                            GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(
                                synthetic_req, *shared_resp);
                            GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(
                                synthetic_req, *shared_resp);
                            // Finalize the snapshot BEFORE handing the
                            // response to CompleteAsyncResponse: that
                            // call (a) move-consumes the response, so a
                            // post-call read returns moved-from data
                            // (body size 0, etc.), and (b) synchronously
                            // replays deferred_pending_buf_, which can
                            // start the next pipelined request before
                            // the finalizer would otherwise run.
                            if (obs_snap_local) {
                                auto mgr = obs_snap_local->manager.lock();
                                if (mgr) {
                                    const uint64_t wire_size =
                                        ObsWireBodySize(*shared_resp, was_head_local);
                                    mgr->FinalizeFromSnapshot(
                                        *obs_snap_local,
                                        shared_resp->GetStatusCode(),
                                        wire_size,
                                        /*error_type=*/std::string{});
                                }
                            }
                            s->CompleteAsyncResponse(std::move(*shared_resp));
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                        });
                    };

                auto finalize_request =
                    [active_counter, bookkeeping_done,
                     obs_snap_local, was_head_local](
                        int status_code, uint64_t bytes_sent,
                        std::string error_type) {
                    // Observability finalize for the H1 streaming path.
                    // End() reports (status, total_bytes, "") and Abort()
                    // reports (status_or_0, bytes_so_far, reason). HEAD
                    // requests strip the body on the wire, so wire body
                    // size is 0 regardless of bytes_sent.
                    if (obs_snap_local) {
                        auto mgr = obs_snap_local->manager.lock();
                        if (mgr) {
                            const uint64_t wire_body =
                                was_head_local ? 0u : bytes_sent;
                            mgr->FinalizeFromSnapshot(
                                *obs_snap_local, status_code, wire_body,
                                std::move(error_type));
                        }
                    }
                    if (!bookkeeping_done->exchange(
                            true, std::memory_order_acq_rel)) {
                        active_counter->fetch_sub(
                            1, std::memory_order_relaxed);
                    }
                };

                // Don't release the guard until the handler returns
                // successfully. If the handler throws, the guard fires
                // during stack unwinding and decrements active_requests_.
                // The inner catch clears deferred state before rethrowing
                // so the outer catch in HandleCompleteRequest can send a
                // 500 and close normally (CloseAfterWrite won't be blocked
                // by shutdown_exempt_, and OnRawData won't buffer into
                // the deferred stash).
                // Real H1 send_interim: captures weak_ptr to the handler
                // AND the per-request `completed` flag. Off-thread callers
                // may freely invoke — SendInterimResponse itself hops to
                // the dispatcher internally if not already there.
                //
                // The `completed` capture closes a pipelining race: on a
                // keep-alive connection, CompleteAsyncResponse for request
                // A synchronously parses any pipelined bytes and can
                // invoke BeginAsyncResponse for request B, which RESETS
                // final_response_sent_ to false. Without per-request
                // scoping, a stale send_interim lambda queued for request
                // A would then see final_response_sent_=false (reset by
                // B) and emit a 103 into B's response window.
                //
                // `completed` is flipped to true synchronously inside
                // complete() before the CompleteAsyncResponse lambda is
                // enqueued, so checking it in the hopped send_interim
                // path correctly identifies "complete has been called
                // for my request" — whether or not the lambda has run.
                std::weak_ptr<HttpConnectionHandler> weak_h1_self = self;
                auto send_interim =
                    [weak_h1_self, response_claimed](
                        int status_code,
                        const std::vector<std::pair<std::string, std::string>>& hdrs) {
                    if (response_claimed->load(std::memory_order_acquire)) {
                        // Request A's complete() has already been called.
                        // Drop synchronously — no hop needed.
                        return;
                    }
                    auto h = weak_h1_self.lock();
                    if (!h) return;
                    auto conn = h->GetConnection();
                    if (!conn) return;
                    // Off-dispatcher hop MUST be request-scoped. Without
                    // re-checking `completed` on the dispatcher side, the
                    // connection-wide `final_response_sent_` flag that
                    // SendInterimResponse consults is not sufficient:
                    // CompleteAsyncResponse for request A can resume
                    // parsing pipelined bytes and synchronously invoke
                    // BeginAsyncResponse for request B, which resets
                    // final_response_sent_ to false. A hop lambda queued
                    // by request A's send_interim would then pass the
                    // dispatcher-side check and emit a 103 into request
                    // B's response window.
                    //
                    // The request-scoped `completed` flag is captured by
                    // THIS closure (one-per-request) and never reset, so
                    // re-checking it inside the hop lambda reliably gates
                    // late emissions even across pipelined keep-alive.
                    // Trade-off: a legitimate pre-complete 103 that was
                    // issued just before complete() on the worker thread
                    // MAY be dropped if the dispatcher picks up the hop
                    // after complete flipped the flag — which is
                    // acceptable vs. the alternative of a stale 103
                    // corrupting request B's response window.
                    if (!conn->IsOnDispatcherThread()) {
                        std::weak_ptr<HttpConnectionHandler> weak = h;
                        auto hdrs_copy = hdrs;
                        conn->RunOnDispatcher(
                            [weak, response_claimed, status_code,
                             hdrs_copy = std::move(hdrs_copy)]() {
                            if (response_claimed->load(
                                    std::memory_order_acquire)) return;
                            if (auto self2 = weak.lock()) {
                                self2->SendInterimResponse(status_code, hdrs_copy);
                            }
                        });
                        return;
                    }
                    // Already on dispatcher — call directly. Internal
                    // hop inside SendInterimResponse will short-circuit
                    // on IsOnDispatcherThread() == true.
                    h->SendInterimResponse(status_code, hdrs);
                };
                auto push_resource =
                    [](const std::string&, const std::string&, const std::string&,
                       const std::string&, const HttpResponse&) -> int32_t {
                    logging::Get()->debug("push_resource no-op (H1)");
                    return -1;
                };
                auto claim_streaming =
                    [response_claimed, streaming_started]() -> bool {
                    bool expected = false;
                    if (!response_claimed->compare_exchange_strong(
                            expected, true, std::memory_order_acq_rel)) {
                        return false;
                    }
                    streaming_started->store(
                        true, std::memory_order_release);
                    return true;
                };
                auto raw_stream_sender = self->CreateStreamingResponseSender(
                    claim_streaming, finalize_request);
                auto stream_sender = HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender(
                    std::make_shared<MiddlewareMergingStreamSenderImpl>(
                        std::move(raw_stream_sender), mw_headers));
                try {
                    if (async_head_fallback) {
                        HttpRequest get_req = request;
                        get_req.method = "GET";
                        async_handler(get_req, send_interim, push_resource,
                                      stream_sender, std::move(complete));
                        // Propagate request-scoped overrides the handler
                        // may have written to the clone back to the
                        // live request object. Only fields handlers are
                        // allowed to mutate (via `mutable` qualifier)
                        // need this: async_cap_sec_override is an int
                        // with value-semantics, so a clone diverges
                        // silently; async_cancel_slot is a shared_ptr
                        // that already points to shared storage across
                        // copies so the assignment through *slot is
                        // observed by both. Without this copy-back,
                        // ProxyHandler's response_timeout_ms=0 opt-out
                        // (which sets async_cap_sec_override=0 to
                        // disable the global safety cap for that
                        // request) is lost on HEAD→GET fallback, and
                        // long-lived proxied HEAD requests get
                        // prematurely 504'd by the async heartbeat.
                        request.async_cap_sec_override =
                            get_req.async_cap_sec_override;
                    } else {
                        async_handler(request, send_interim, push_resource,
                                      stream_sender, std::move(complete));
                    }
                } catch (...) {
                    if (streaming_started->load(std::memory_order_acquire)) {
                        cancelled->store(true, std::memory_order_release);
                        if (cancel_slot && *cancel_slot) {
                            auto local = std::move(*cancel_slot);
                            *cancel_slot = nullptr;
                            try { local(); }
                            catch (const std::exception& e) {
                                logging::Get()->error(
                                    "Async cancel slot threw during streaming "
                                    "handler exception cleanup: {}",
                                    e.what());
                            }
                        }
                        stream_sender.Abort(
                            HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::AbortReason::UPSTREAM_ERROR);
                        // Fallback finalize: Abort fires the inner
                        // finalize_request_ in the normal case (claim
                        // succeeded), but if claim_response was already
                        // false the inner path early-returns without
                        // finalizing. The CAS + bookkeeping_done guard
                        // keep this path idempotent when Abort already
                        // finalized.
                        finalize_request(0, 0, "handler_threw");
                        guard.release();
                        return;
                    }
                    response_claimed->store(true, std::memory_order_release);
                    cancelled->store(true, std::memory_order_release);
                    // Fire the handler-installed cancel slot if it was
                    // populated before the throw. ProxyHandler and other
                    // custom async handlers store an abort hook there
                    // (e.g. tx->Cancel()) BEFORE starting background
                    // work — without firing it here, an exception thrown
                    // AFTER background work has been kicked off would
                    // leak that work (upstream pool capacity, timers,
                    // etc.) since the safety-cap abort hook below is
                    // only installed on the non-throw path. Move-and-
                    // clear pattern matches the abort hook to make
                    // double-fire impossible if a later code path also
                    // tries to cancel.
                    if (cancel_slot && *cancel_slot) {
                        auto local = std::move(*cancel_slot);
                        *cancel_slot = nullptr;
                        try { local(); }
                        catch (const std::exception& e) {
                            logging::Get()->error(
                                "Async cancel slot threw during handler "
                                "exception cleanup: {}", e.what());
                        }
                    }
                    self->CancelAsyncResponse();
                    throw;  // outer catch sends 500 + closes
                }
                // Handler returned without throwing — it owns the
                // completion callback and is responsible for invoking it.
                // Install a safety-cap abort hook so the deferred
                // heartbeat (which may fire 504 on a stuck handler) can
                // short-circuit the stored complete closure and release
                // the active_requests bookkeeping exactly once. Uses the
                // same one-shot `completed` atomic as the complete
                // closure so abort + complete races decrement at most
                // once. Also fires the handler-installed cancel_slot
                // (e.g. ProxyHandler's tx->Cancel()) so upstream work
                // can release pool capacity instead of running to
                // completion against a disconnected client.
                self->SetAsyncAbortHook(
                    [bookkeeping_done, cancelled, active_counter,
                     cancel_slot, obs_snap_local]() {
                        if (!bookkeeping_done->exchange(
                                true, std::memory_order_acq_rel)) {
                            cancelled->store(true, std::memory_order_release);
                            active_counter->fetch_sub(
                                1, std::memory_order_relaxed);
                            // Fire handler cancel (if any) — one-shot.
                            // Move out first so a throwing cancel hook
                            // cannot be re-entered and the captures are
                            // released even on failure.
                            if (cancel_slot && *cancel_slot) {
                                auto local = std::move(*cancel_slot);
                                *cancel_slot = nullptr;
                                try { local(); }
                                catch (const std::exception& e) {
                                    logging::Get()->error(
                                        "Async cancel hook threw: {}",
                                        e.what());
                                }
                            }
                            // Finalize the observability snapshot so
                            // inflight_finalizations_ drains and the
                            // SERVER span lands with error.type set.
                            // No status code is on the wire (complete()
                            // never fired); 0 indicates "no response".
                            // The CAS gate inside FinalizeFromSnapshot
                            // makes this safe even if a late complete()
                            // path also tries to finalize.
                            if (obs_snap_local) {
                                if (auto mgr =
                                        obs_snap_local->manager.lock()) {
                                    mgr->FinalizeFromSnapshot(
                                        *obs_snap_local,
                                        /*status_code=*/0,
                                        /*wire_body_size=*/0,
                                        /*error_type=*/"client_disconnect");
                                }
                            }
                        }
                    });
                // Disarm the guard so the callback (or the abort hook)
                // handles the decrement.
                guard.release();
                return;
            }

            // Phased dispatch: sync middleware → async middleware →
            // handler. RequestGuard stays armed through every path
            // except the async-middleware suspend branch, which releases
            // it after ArmResume so TripCancel/DecrementOnce can share
            // ownership of the active_requests_ decrement.

            if (!router_.RunMiddleware(request, response)) {
                HttpRouter::FillDefaultRejectionResponse(response);
                if (!server_ready_.load(std::memory_order_acquire)) {
                    response.Header("Connection", "close");
                }
                FinalizeIfSnapshot(request, response,
                                    /*error_type=*/"rejected_by_middleware");
                return;
            }

            std::shared_ptr<HttpRouter::AsyncPendingState> state;
            if (!router_.RunAsyncMiddleware(request, response, state)) {
                // Suspend: flip Defer, capture deep copies (the
                // connection's request slot is reused by the parser),
                // wire cancel/resume, ArmResume, release guard.
                response.Defer();
                self->BeginAsyncResponse(request);

                auto req_copy  = std::make_shared<HttpRequest>(request);
                auto resp_copy = std::make_shared<HttpResponse>(std::move(response));
                std::weak_ptr<HttpConnectionHandler> h1_weak = self;
                auto active_counter_local = active_requests_;
                // Snapshot from the request_copy so the abort hook can
                // finalize the SERVER span if the suspend window is
                // torn down before the resume callback runs (client
                // disconnect, async safety cap, etc.). Without this,
                // the registered snapshot leaks inflight_finalizations_
                // until shutdown kill / timeout.
                auto suspend_obs_snap = req_copy->obs_snapshot;

                self->SetAsyncAbortHook(
                    [state, suspend_obs_snap]() {
                    state->TripCancel();
                    if (suspend_obs_snap) {
                        if (auto mgr = suspend_obs_snap->manager.lock()) {
                            mgr->FinalizeFromSnapshot(
                                *suspend_obs_snap,
                                /*status_code=*/0,
                                /*wire_body_size=*/0,
                                /*error_type=*/"client_disconnect");
                        }
                    }
                });

                // Capture state by VALUE — RunOnDispatcher enqueues for
                // a future tick. `this` (HttpServer) outlives the
                // connection: RemoveConnection trips the abort hook
                // before the resume can run. Protocol-specific bits go
                // into the three callables below; the common scaffolding
                // is in MakeAsyncResumeCallback.
                auto pre_dispatch =
                    [](HttpConnectionHandler& h) -> bool {
                    return h.IsAsyncResponsePending();
                };
                auto tweak_response =
                    [this](HttpResponse& r, bool threw) {
                    // H1 sets Connection: close on either the catch path
                    // (always) or the success path during shutdown (so a
                    // keep-alive client is told the socket won't be reused).
                    if (threw ||
                        !server_ready_.load(std::memory_order_acquire)) {
                        r.Header("Connection", "close");
                    }
                };
                auto submit =
                    [](HttpConnectionHandler& h, HttpRequest& req,
                       HttpResponse& r, std::string error_type) {
                    // H1 ordering: FinalizeIfSnapshot BEFORE
                    // CompleteAsyncResponse. CompleteAsyncResponse
                    // move-consumes the response AND replays
                    // deferred_pending_buf_, which can synchronously
                    // start the next pipelined request — so request A's
                    // finalize must land before request B's snapshot is
                    // installed by BeginAsyncResponse.
                    HttpServer::FinalizeIfSnapshot(req, r,
                                                    std::move(error_type));
                    r.ClearDeferred();
                    h.CompleteAsyncResponse(std::move(r));
                };
                auto resume_cb = MakeAsyncResumeCallback(
                    router_, h1_weak, req_copy, resp_copy, state,
                    std::move(pre_dispatch),
                    std::move(tweak_response),
                    std::move(submit));

                state->ArmResume(std::move(resume_cb), active_counter_local);
                guard.release();
                return;
            }

            // Sync fast-path. Guard stays armed through scope exit.
            // `state` is null when no async middleware was registered
            // (implicit PASS); only inspect sync_result when state exists.
            if (state && state->sync_result() ==
                    HttpRouter::AsyncMiddlewareResult::DENY) {
                if (!server_ready_.load(std::memory_order_acquire)) {
                    response.Header("Connection", "close");
                }
                FinalizeIfSnapshot(request, response,
                                    /*error_type=*/"rejected_by_async_middleware");
                return;
            }

            // No-op on H1 today: ClassifyRequest only runs in the H2
            // session (gRPC requires HTTP/2; H1 classification is
            // reserved for the gRPC-Web bridge). HandleClassifierReject's
            // own `!grpc_reject_kind_` early-return makes this safe to
            // call defensively, and the inline branch matches the H2
            // sites so future maintainers don't see asymmetry.
            if (GRPC_NAMESPACE::HandleClassifierReject(request, response)) {
                FinalizeIfSnapshot(request, response, "grpc_classifier_reject");
                return;
            }
            // Capture middleware-stamped X-Auth-* debug headers before
            // dispatch — restored after the handler returns to survive
            // any handler that wholesale-replaces the response object.
            const auto auth_hdrs = CaptureDebugAuthHeaders(response);
            if (!router_.DispatchHandler(request, response)) {
                response.Status(HttpStatus::NOT_FOUND).Text("Not Found");
            }
            RestoreDebugAuthHeaders(response, auth_hdrs);
            // gRPC final-emission wrap: convert any 4xx/5xx middleware
            // reject (or 404) into Trailers-Only on gRPC routes. No-op
            // for non-gRPC requests / 2xx responses.
            GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(request, response);
            // During shutdown, signal the client to close the connection.
            // Without this, a keep-alive response looks persistent but
            // the server closes the socket anyway (protocol violation).
            // The handler's resp_close check recognizes this header and
            // calls CloseConnection() after sending the response.
            if (!server_ready_.load(std::memory_order_acquire)) {
                response.Header("Connection", "close");
            }
            // H1 sync-path observability finalize. The CAS gate on the
            // snapshot ensures exactly-once dispatch even if a future
            // error path also calls finalize.
            FinalizeIfSnapshot(request, response, /*error_type=*/std::string{});
        }
    );

    // Middleware runner for WebSocket upgrades (auth, CORS, rate limiting)
    http_conn->SetMiddlewareCallback(
        [this](HttpRequest& request, HttpResponse& response) -> bool {
            return router_.RunMiddleware(request, response);
        }
    );

    // Bridge WS-upgrade dispatch into the async chain.
    http_conn->SetAsyncMiddlewareCallback(
        [this](HttpRequest& request, HttpResponse& response,
               std::shared_ptr<AsyncPendingState>& out_state) -> bool {
            return router_.RunAsyncMiddleware(request, response, out_state);
        }
    );

    // Route checker: determines if a WebSocket route exists and populates
    // request.params so middleware can read route parameters (e.g., /ws/:room).
    // Called BEFORE middleware in the upgrade flow.
    // Note: no shutdown gate here — returning false would produce a 404 for a
    // valid WS route. The shutdown_check_callback (after handshake validation,
    // before 101) handles shutdown rejection with a proper 503.
    http_conn->SetRouteCheckCallback(
        [this](HttpRequest& request) -> bool {
            auto handler = router_.GetWebSocketHandler(request);
            return handler != nullptr;
        }
    );

    // Shutdown check: late gate for WS upgrades that slipped past the early
    // route_check (which runs before middleware/handshake/101).
    http_conn->SetShutdownCheckCallback([this]() -> bool {
        return !server_ready_.load(std::memory_order_acquire);
    });

    // Upgrade handler: wires WS callbacks (called exactly once, after ws_conn_ created)
    http_conn->SetUpgradeCallback(
        [this](std::shared_ptr<HttpConnectionHandler> self,
               HttpRequest& request) {
            // Idempotent no-op when called twice: AttemptWebSocketUpgrade
            // and ContinueWsUpgradeAfterAuth already call HandOffToWebSocket
            // BEFORE invoking this callback (so a /metrics scrape racing
            // the handoff sees a transient under-count of
            // sum(http.connections.active{protocol=*}) rather than an
            // over-count). HandOffToWebSocket nulls http_protocol_label_;
            // this second call short-circuits.
            if (auto c = self->GetConnection()) {
                c->HandOffToWebSocket();
            }
            // Decrement the legacy /stats counter BEFORE invoking
            // ws_handler. Mark the connection so RemoveConnection's
            // guard (!IsUpgraded() && !LegacyH1StatsDecremented()) skips
            // its own fetch_sub regardless of which catch path runs:
            //   - sync post-101 throw  → upgraded_ stays true → skip
            //   - async pre-101 throw  → upgraded_=false BUT flag=true → skip
            //   - happy path           → upgraded_ stays true → skip
            // Without the flag the async-resume catch (which resets
            // upgraded_=false) double-decrements; deferring the fetch_sub
            // until after ws_handler leaves the sync-throw path leaking
            // +1 (catch keeps upgraded_=true so the removal-time
            // fetch_sub is skipped). Pair them.
            active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
            self->MarkLegacyH1StatsDecremented();
            // total_requests_ already counted by request_count_callback.
            auto ws_handler = router_.GetWebSocketHandler(request);
            if (ws_handler && self->GetWebSocket()) {
                self->GetWebSocket()->SetParams(request.params);
                ws_handler(*self->GetWebSocket());
            }
        }
    );

    http_conn->SetResolveRouteOptionsCallback(
        [this](const std::string& method, const std::string& path) {
            return router_.ResolveOptionsAtHeaders(method, path);
        }
    );
}

void HttpServer::SafeNotifyWsClose(const std::shared_ptr<HttpConnectionHandler>& http_conn) {
    if (!http_conn) return;
    auto* ws = http_conn->GetWebSocket();
    if (ws) {
        try { ws->NotifyTransportClose(); }
        catch (const std::exception& e) {
            logging::Get()->error("Exception in WS close handler: {}", e.what());
        }
    }
}

void HttpServer::HandleNewConnection(std::shared_ptr<ConnectionHandler> conn) {
    // Record the accept-time Counter bump BEFORE the fast-close early-exit.
    // The connection has been accepted by the kernel (NetServer::
    // HandleNewConnection just returned from accept()), so the monotonic
    // `reactor.net.connections.accepted` Counter must reflect it regardless
    // of whether the peer races us to close. The previous ordering — early-
    // exit first, attach second — silently dropped the +1 in the window
    // where the socket worker dispatcher fired CallCloseCb between
    // RegisterCallbacks (epoll_ctl_add) and this callback. This Counter has
    // no symmetric -1, so emitting it before the guard is safe.
    conn->RecordAcceptedConnection(observability_manager_.get());

    // Guard: if the connection already closed (fast disconnect between
    // RegisterCallbacks enabling epoll and new_conn_callback running here),
    // skip the protocol-detection setup AND the active-gauge publish below.
    // Inserting a handler for a closed connection would leave stale state in
    // http_connections_ (potentially under fd -1 after ReleaseFd); publishing
    // `reactor.net.connections.active` for a connection that never enters
    // http_connections_ would leave the +1 balanced only by ~ConnectionHandler,
    // which the timer-map reap can defer if the queued AddConnection races
    // ahead of the close-path RemoveTimerConnectionIfMatch — surfacing a
    // phantom active connection on /metrics until the idle scan reclaims it.
    if (conn->IsClosing()) {
        logging::Get()->debug("New connection already closing fd={}, skipping", conn->fd());
        return;
    }

    // Wire transport-level + protocol observability for the surviving
    // connection. Idempotent; the matching `reactor.net.connections.active`
    // -1 fires from ~ConnectionHandler gated on `net_active_incremented_`.
    conn->AttachTransportObservability(observability_manager_.get());

    // NOTE: total_accepted_ and active_connections_ are NOT incremented here.
    // They are incremented at map-insertion points (pending_detection_ in this
    // method, http_connections_ in the http2_disabled path, or h2_connections_/
    // http_connections_ in DetectAndRouteProtocol). This ties counters to map
    // membership, which is always symmetric with the was_tracked decrement in
    // HandleCloseConnection/HandleErrorConnection. This eliminates the accept/
    // data race where HandleMessage and HandleCloseConnection run before this
    // method — the counter is incremented by whoever inserts into the map first.

    if (http2_enabled_) {
        // Guard against accept/data race: if HandleMessage already ran and
        // created a handler for THIS connection, skip everything below.
        std::shared_ptr<HttpConnectionHandler> stale_h1;
        std::shared_ptr<Http2ConnectionHandler> stale_h2;
        bool evicted_pd = false;
        bool new_conn_tracked = false;
        {
            std::lock_guard<std::mutex> lck(conn_mtx_);
            // Recheck under lock — peer may have disconnected between the
            // pre-lock check and lock acquisition.
            if (conn->IsClosing()) return;
            auto h2_it = h2_connections_.find(conn->fd());
            if (h2_it != h2_connections_.end()) {
                if (h2_it->second->GetConnection() == conn) {
                    return;  // Already initialized by HandleMessage
                }
                // Stale handler from fd reuse — save for stream compensation,
                // then evict.
                logging::Get()->debug("Evicted stale H2 handler fd={}", conn->fd());
                stale_h2 = h2_it->second;
                h2_connections_.erase(h2_it);
            }
            auto h1_it = http_connections_.find(conn->fd());
            if (h1_it != http_connections_.end()) {
                if (h1_it->second->GetConnection() == conn) {
                    return;  // Already initialized by HandleMessage
                }
                // Stale handler from fd reuse — save for WS close, then evict
                logging::Get()->debug("Evicted stale handler fd={}", conn->fd());
                stale_h1 = std::move(h1_it->second);
                http_connections_.erase(h1_it);
            }
            // Track in pending_detection_ for counter symmetry: if the
            // connection closes before HandleMessage runs (no map entry yet),
            // HandleCloseConnection needs to find it here to decrement.
            // Track in pending_detection_ and count the connection.
            // Counter is tied to map membership — symmetric with was_tracked
            // decrement in HandleCloseConnection/HandleErrorConnection.
            auto pd_it = pending_detection_.find(conn->fd());
            if (pd_it != pending_detection_.end()) {
                if (pd_it->second.conn != conn) {
                    // Stale entry — replace with current conn tracking.
                    // Compensating decrement for old entry handled below.
                    pd_it->second = {conn, ""};
                    evicted_pd = true;
                    new_conn_tracked = true;
                }
                // else: same conn already tracked (partial preface + race
                // with HandleMessage) — already counted, keep data
            } else {
                pending_detection_[conn->fd()] = {conn, ""};
                new_conn_tracked = true;
            }
            // Increment inside the lock — RemoveConnection holds the same lock
            // when decrementing, so the counter is always >= 0.
            if (new_conn_tracked) {
                total_accepted_.fetch_add(1, std::memory_order_relaxed);
                active_connections_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        // Compensating decrements for evicted stale entries — their close
        // callbacks can no longer find the map entries we just removed.
        if (stale_h2) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
            active_http2_connections_.fetch_sub(1, std::memory_order_relaxed);
            CompensateH2Streams(stale_h2);
            // Notify drain set so WaitForH2Drain doesn't block on this dead entry
            OnH2DrainComplete(stale_h2->GetConnection().get());
        }
        if (stale_h1) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
            // Match RemoveConnection's combined guard so a stale-eviction
            // racing async-resume rollback (upgraded_=false but
            // legacy_h1_decremented_=true) doesn't double-decrement.
            // The upgrade_callback's fetch_sub already balanced the counter.
            if (!stale_h1->IsUpgraded() &&
                !stale_h1->LegacyH1StatsDecremented()) {
                active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
            }
        }
        if (evicted_pd && !stale_h2 && !stale_h1) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
        }
        // Notify stale WS handler outside the lock.
        SafeNotifyWsClose(stale_h1);
        if (stale_h1) {
            auto c = stale_h1->GetConnection();
            if (c) OnWsDrainComplete(c.get());
        }
    } else {
        // HTTP/2 disabled — always create HTTP/1.x handler immediately.
        std::shared_ptr<HttpConnectionHandler> old_handler;
        bool already_initialized = false;
        {
            std::lock_guard<std::mutex> lck(conn_mtx_);
            // Guard: if connection already closed (accept/close race),
            // skip insert to avoid leaking a stale handler + counters.
            if (conn->IsClosing()) return;
            auto it = http_connections_.find(conn->fd());
            if (it != http_connections_.end()) {
                if (it->second->GetConnection() == conn) {
                    already_initialized = true;
                } else {
                    old_handler = it->second;
                    auto http_conn = std::make_shared<HttpConnectionHandler>(conn);
                    SetupHandlers(http_conn);
                    http_connections_[conn->fd()] = http_conn;
                    total_accepted_.fetch_add(1, std::memory_order_relaxed);
                    active_connections_.fetch_add(1, std::memory_order_relaxed);
                    active_http1_connections_.fetch_add(1, std::memory_order_relaxed);
                }
            } else {
                auto http_conn = std::make_shared<HttpConnectionHandler>(conn);
                SetupHandlers(http_conn);
                http_connections_[conn->fd()] = http_conn;
                total_accepted_.fetch_add(1, std::memory_order_relaxed);
                active_connections_.fetch_add(1, std::memory_order_relaxed);
                active_http1_connections_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        // Compensating decrement for evicted stale handler (fd reuse)
        if (old_handler) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
            if (!old_handler->IsUpgraded()) {
                active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
            }
        }
        SafeNotifyWsClose(old_handler);
        if (old_handler) {
            auto c = old_handler->GetConnection();
            if (c) OnWsDrainComplete(c.get());
        }
        if (already_initialized) return;
    }

    // Arm a connection-level deadline for the TLS handshake + protocol detection
    // window. Load from atomic at use time — not cached per-connection.
    int req_timeout = request_timeout_sec_.load(std::memory_order_relaxed);
    if (req_timeout > 0) {
        conn->SetDeadline(std::chrono::steady_clock::now() +
                          std::chrono::seconds(req_timeout));
    }

    logging::Get()->debug("New HTTP connection fd={} from {}:{}",
                          conn->fd(), conn->ip_addr(), conn->port());
}

void HttpServer::HandleCloseConnection(std::shared_ptr<ConnectionHandler> conn) {
    logging::Get()->debug("HTTP connection closed fd={}", conn->fd());
    RemoveConnection(conn);
}

void HttpServer::HandleErrorConnection(std::shared_ptr<ConnectionHandler> conn) {
    logging::Get()->error("HTTP connection error fd={}", conn->fd());
    RemoveConnection(conn);
}

void HttpServer::HandleMessage(std::shared_ptr<ConnectionHandler> conn, std::string& message) {
    // Single lock: look up both H2 and HTTP/1.x maps.
    // Copy shared_ptrs under the lock, then call OnRawData outside it:
    // OnRawData can trigger callbacks that acquire conn_mtx_ — deadlock.
    std::shared_ptr<Http2ConnectionHandler> h2_conn;
    std::shared_ptr<Http2ConnectionHandler> evicted_stale_h2;
    std::shared_ptr<HttpConnectionHandler> http_conn;
    {
        std::lock_guard<std::mutex> lck(conn_mtx_);

        // Check HTTP/2 connections
        auto h2_it = h2_connections_.find(conn->fd());
        if (h2_it != h2_connections_.end()) {
            if (h2_it->second->GetConnection() == conn) {
                h2_conn = h2_it->second;
            } else {
                // fd reused — save for stream compensation, then evict
                evicted_stale_h2 = h2_it->second;
                h2_connections_.erase(h2_it);
            }
        }

        // Check HTTP/1.x connections (only if not H2)
        if (!h2_conn) {
            auto it = http_connections_.find(conn->fd());
            if (it != http_connections_.end()) {
                http_conn = it->second;
            }
        }
    }
    // Compensating decrement for evicted stale H2 entry
    if (evicted_stale_h2) {
        active_connections_.fetch_sub(1, std::memory_order_relaxed);
        active_http2_connections_.fetch_sub(1, std::memory_order_relaxed);
        CompensateH2Streams(evicted_stale_h2);
        OnH2DrainComplete(evicted_stale_h2->GetConnection().get());
    }

    if (h2_conn) {
        h2_conn->OnRawData(conn, message);
        return;
    }

    if (http_conn) {
        // Guard against fd-reuse: if the handler wraps a stale connection,
        // notify the old WS handler and replace with a fresh one.
        if (http_conn->GetConnection() != conn) {
            bool was_upgraded = http_conn->IsUpgraded();
            // Capture LegacyH1StatsDecremented before http_conn is reset
            // so the combined guard below mirrors RemoveConnection's
            // exactly. Without this, an async-resume rollback that left
            // upgraded_=false but legacy_h1_decremented_=true (the
            // upgrade_callback already did the fetch_sub) would
            // re-decrement here → counter goes negative.
            bool was_legacy_h1_decremented =
                http_conn->LegacyH1StatsDecremented();
            SafeNotifyWsClose(http_conn);
            {
                auto c = http_conn->GetConnection();
                if (c) OnWsDrainComplete(c.get());
            }
            http_conn = nullptr;
            bool evicted_stale_h1 = false;
            {
                std::lock_guard<std::mutex> lck(conn_mtx_);
                auto it = http_connections_.find(conn->fd());
                if (it != http_connections_.end() &&
                    it->second->GetConnection() != conn) {
                    http_connections_.erase(it);
                    evicted_stale_h1 = true;
                }
            }
            if (evicted_stale_h1) {
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                if (!was_upgraded && !was_legacy_h1_decremented) {
                    active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
                }
            }
            // Fall through to DetectAndRouteProtocol below
        } else {
            http_conn->OnRawData(conn, message);
            return;
        }
    }

    // No handler exists yet (or stale fd-reuse removed above) — detect protocol and create one.
    // Prepend any buffered partial-preface bytes accumulated from a prior call.
    // Verify connection identity to guard against fd-reuse races.
    // Check if pending_detection_ has a tracking entry for this connection.
    // If found with matching identity, counters were already incremented
    // by HandleNewConnection. If not found, this is the accept/data race
    // path (HandleMessage ran before HandleNewConnection) — DetectAndRoute
    // must handle the counter increment.
    // Consume buffered data from pending_detection_ but DON'T determine
    // already_counted here — HandleNewConnection can race between our lock
    // release and DetectAndRouteProtocol's lock acquisition, re-inserting
    // the entry. DetectAndRouteProtocol's recheck under its own lock is
    // the authoritative source for already_counted.
    bool already_counted = false;
    {
        bool evicted_stale_pd = false;
        std::lock_guard<std::mutex> lck(conn_mtx_);
        auto pd_it = pending_detection_.find(conn->fd());
        if (pd_it != pending_detection_.end()) {
            if (pd_it->second.conn == conn) {
                // Consume buffered data, erase, and mark counted.
                // DetectAndRouteProtocol rechecks under its own lock —
                // if HandleNewConnection re-inserts between here and there,
                // the recheck correctly handles the new entry.
                pd_it->second.data += message;
                message = std::move(pd_it->second.data);
                already_counted = true;
            } else {
                evicted_stale_pd = true;
            }
            pending_detection_.erase(pd_it);
        }
        if (evicted_stale_pd) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
        }
    }
    DetectAndRouteProtocol(conn, message, already_counted);
}

bool HttpServer::DetectAndRouteProtocol(
    std::shared_ptr<ConnectionHandler> conn, std::string& message,
    bool already_counted) {

    ProtocolDetector::Protocol proto = ProtocolDetector::Protocol::HTTP1;

    if (http2_enabled_) {
        if (conn->HasTls()) {
            // TLS: HTTP/2 MUST be negotiated via ALPN (RFC 9113 Section 3.2).
            // No preface sniffing — empty ALPN means HTTP/1.x.
            std::string alpn = conn->GetAlpnProtocol();
            if (!alpn.empty()) {
                proto = ProtocolDetector::DetectFromAlpn(alpn);
            }
            // else: no ALPN negotiated → stays HTTP1
        } else {
            // Cleartext: check for HTTP/2 client preface (h2c prior knowledge)
            proto = ProtocolDetector::DetectFromData(message.data(), message.size());
            if (proto == ProtocolDetector::Protocol::UNKNOWN) {
                // Not enough data to classify — buffer and wait for more bytes.
                std::lock_guard<std::mutex> lck(conn_mtx_);
                // Don't re-insert a closing connection — HandleMessage erased
                // the pending_detection_ entry before calling us, so
                // RemoveConnection can't find it. Re-inserting would leak
                // the entry + counter permanently.
                if (conn->IsClosing()) {
                    if (already_counted) {
                        active_connections_.fetch_sub(1, std::memory_order_relaxed);
                    }
                    return true;
                }
                auto& pd = pending_detection_[conn->fd()];
                if (pd.conn == conn) {
                    pd.data += message;
                } else {
                    pd = {conn, message};
                    if (!already_counted) {
                        total_accepted_.fetch_add(1, std::memory_order_relaxed);
                        active_connections_.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                return true;
            }
        }
    }

    if (proto == ProtocolDetector::Protocol::HTTP2) {
        // If already closing, don't increment new counters. But if this
        // connection was already counted (pending_detection_ entry consumed by
        // HandleMessage), we must undo that count since we won't publish a
        // map entry for RemoveConnection to find.
        if (conn->IsClosing()) {
            logging::Get()->debug("H2 detection skipped, conn already closing fd={}", conn->fd());
            if (already_counted) {
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
            }
            return true;
        }
        logging::Get()->debug("Protocol detected: HTTP/2 fd={}", conn->fd());
        Http2Session::Settings settings_snapshot;
        std::shared_ptr<Http2ConnectionHandler> h2_conn;
        {
            std::lock_guard<std::mutex> lck(conn_mtx_);
            if (conn->IsClosing()) {
                if (already_counted) {
                    active_connections_.fetch_sub(1, std::memory_order_relaxed);
                }
                return true;
            }
            // Re-check: HandleNewConnection may have re-inserted a tracking
            // entry between HandleMessage's consumption and this lock. Always
            // check (not just when !already_counted) because the race can
            // produce a duplicate entry even when we already consumed one.
            {
                auto pd_it = pending_detection_.find(conn->fd());
                if (pd_it != pending_detection_.end() && pd_it->second.conn == conn) {
                    if (!already_counted) {
                        already_counted = true;
                    }
                    // Consume any buffered data from the re-inserted entry
                    if (!pd_it->second.data.empty()) {
                        message = pd_it->second.data + message;
                    }
                    pending_detection_.erase(pd_it);
                    // DON'T increment again — HandleNewConnection already did
                }
            }
            auto h2_existing = h2_connections_.find(conn->fd());
            if (h2_existing != h2_connections_.end() &&
                h2_existing->second->GetConnection() == conn) {
                // HandleNewConnection already set up via a parallel path — skip
                return true;
            }
            if (!already_counted) {
                total_accepted_.fetch_add(1, std::memory_order_relaxed);
                active_connections_.fetch_add(1, std::memory_order_relaxed);
            }
            active_http2_connections_.fetch_add(1, std::memory_order_relaxed);
            settings_snapshot = h2_settings_;
            h2_conn = std::make_shared<Http2ConnectionHandler>(conn, settings_snapshot);
            SetupH2Handlers(h2_conn);
            h2_connections_[conn->fd()] = h2_conn;
        }
        // Late H2 detection during shutdown: clear any pre-armed close flag
        // BEFORE Initialize — Initialize sends the server preface and may
        // dispatch/send the buffered request, whose DoSendRaw/CallWriteCb
        // would honor the stale close_after_write_ and ForceClose on the
        // first empty-buffer moment, truncating the request this drain path
        // is trying to preserve.
        if (!server_ready_.load(std::memory_order_acquire)) {
            conn->ClearCloseAfterWrite();
            conn->SetShutdownExempt(true);
        }
        h2_conn->Initialize(message);
        // Late H2 detection during shutdown: full drain bookkeeping so
        // WaitForH2Drain() tracks this session and NetServer::Stop() exempts
        // it from the generic close sweep. RequestShutdown sends GOAWAY AFTER
        // Initialize processes buffered data — requests already in the packet
        // are honored (drained), not refused.
        if (!server_ready_.load(std::memory_order_acquire)) {
            ConnectionHandler* conn_ptr = conn.get();
            std::weak_ptr<ConnectionHandler> conn_weak = conn;
            h2_conn->SetDrainCompleteCallback([this, conn_ptr, conn_weak]() {
                // Clear exemption before NotifyDrainComplete's CloseAfterWrite
                // fires — it was only needed to block the stale pre-armed lambda.
                if (auto c = conn_weak.lock()) {
                    c->SetShutdownExempt(false);
                }
                OnH2DrainComplete(conn_ptr);
            });
            {
                std::lock_guard<std::mutex> dlck(drain_mtx_);
                h2_draining_.push_back({h2_conn, conn});
            }
            net_server_.AddDrainingConn(conn_ptr);
            h2_conn->RequestShutdown();
            // Re-check: connection may have closed during setup
            if (conn->IsClosing()) {
                OnH2DrainComplete(conn_ptr);
            }
        }
        return true;
    }

    // HTTP/1.x — create handler (existing path)
    if (conn->IsClosing()) {
        logging::Get()->debug("H1 detection skipped, conn already closing fd={}", conn->fd());
        if (already_counted) {
            active_connections_.fetch_sub(1, std::memory_order_relaxed);
        }
        return true;
    }
    logging::Get()->debug("Protocol detected: HTTP/1.x fd={}", conn->fd());
    auto http_conn = std::make_shared<HttpConnectionHandler>(conn);
    SetupHandlers(http_conn);
    std::shared_ptr<HttpConnectionHandler> stale_existing;
    {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        if (conn->IsClosing()) {
            if (already_counted) {
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
            }
            return true;
        }
        // Always recheck — HandleNewConnection can race and re-insert
        {
            auto pd_it = pending_detection_.find(conn->fd());
            if (pd_it != pending_detection_.end() && pd_it->second.conn == conn) {
                if (!already_counted) already_counted = true;
                pending_detection_.erase(pd_it);
            }
        }
        auto h1_existing = http_connections_.find(conn->fd());
        if (h1_existing != http_connections_.end() &&
            h1_existing->second->GetConnection() == conn) {
            // Already published by HandleNewConnection — save to forward
            // bytes after lock release.
            http_conn = h1_existing->second;
        } else {
            // Normal path: create new handler
            if (!already_counted) {
                total_accepted_.fetch_add(1, std::memory_order_relaxed);
                active_connections_.fetch_add(1, std::memory_order_relaxed);
            }
            active_http1_connections_.fetch_add(1, std::memory_order_relaxed);
            // Fd-reuse: stale handler for a different connection
            if (h1_existing != http_connections_.end() &&
                h1_existing->second->GetConnection() != conn) {
                stale_existing = h1_existing->second;
                active_connections_.fetch_sub(1, std::memory_order_relaxed);
                if (!stale_existing->IsUpgraded()) {
                    active_http1_connections_.fetch_sub(1, std::memory_order_relaxed);
                }
            }
            http_connections_[conn->fd()] = http_conn;
        }
    }
    SafeNotifyWsClose(stale_existing);
    if (stale_existing) {
        auto c = stale_existing->GetConnection();
        if (c) OnWsDrainComplete(c.get());
    }
    http_conn->OnRawData(conn, message);
    return true;
}

void HttpServer::SetupH2Handlers(std::shared_ptr<Http2ConnectionHandler> h2_conn) {
    h2_conn->SetMaxBodySize(max_body_size_.load(std::memory_order_relaxed));
    // Note: NOT calling SetMaxHeaderSize here. HTTP/2 header limits come from
    // h2_settings_.max_header_list_size (Http2Config, default 64KB), which is
    // already baked into the session settings and advertised via SETTINGS frame.
    h2_conn->SetRequestTimeout(request_timeout_sec_.load(std::memory_order_relaxed));
    h2_conn->SetMaxAsyncDeferredSec(
        max_async_deferred_sec_.load(std::memory_order_relaxed));
    // Inbound H2 streaming-request watermarks come from Http2Config::streaming.
    // Snapshotted at construction time; reload propagation runs through the
    // same setter via HttpServer::Reload's H2 handler-walk path.
    h2_conn->SetStreamingWatermarks(
        h2_streaming_high_water_.load(std::memory_order_relaxed),
        h2_streaming_low_water_.load(std::memory_order_relaxed),
        h2_streaming_window_update_.load(std::memory_order_relaxed));

    // Set request callback: dispatch through HttpRouter (same as HTTP/1.x).
    // total_requests_ is counted in stream_open_callback (below), which fires
    // Count every dispatched H2 request — including those rejected by
    // content-length checks in DispatchStreamRequest. Matches HTTP/1's
    // request_count_callback which fires at HandleCompleteRequest entry.
    h2_conn->SetRequestCountCallback([this]() {
        total_requests_.fetch_add(1, std::memory_order_relaxed);
    });

    h2_conn->SetRequestCallback(
        [this](std::shared_ptr<Http2ConnectionHandler> self,
               int32_t stream_id,
               HttpRequest& request,
               HttpResponse& response) {
            active_requests_->fetch_add(1, std::memory_order_relaxed);
            RequestGuard guard{active_requests_};

            // Async route dispatch — mirrors the HTTP/1 path. Middleware
            // runs first (auth, CORS, rate limiting) and can reject before
            // we invoke the async handler. On success we mark the response
            // deferred (Http2Session::OnRequest returns early on IsDeferred)
            // and hand the user a completion callback that captures
            // stream_id + a weak_ptr to the H2 connection handler. H2's
            // graceful-shutdown drain already waits on open streams, so
            // the async operation is naturally protected during shutdown
            // without needing shutdown_exempt_ bookkeeping.
            bool async_head_fallback = false;
            auto async_handler = router_.GetAsyncHandler(
                request, &async_head_fallback);
            if (async_handler) {
                if (!router_.RunMiddleware(request, response)) {
                    HttpRouter::FillDefaultRejectionResponse(response);
                    FinalizeIfSnapshot(request, response,
                                        /*error_type=*/"rejected_by_middleware");
                    return;
                }

                // See H1 path above for the rationale on this sync-only
                // gate. Cache hits / negative hits / sync-DENY all work;
                // a cache miss that would actually fire a network POST
                // gets a clean 503 + Retry-After instead of a silent auth
                // bypass. Subsequent requests that hit the populated cache
                // succeed normally.
                {
                    // FIXME: tier-2 follow-up — see H1 path above for
                    // the same gap. Cache-miss requests are 503'd; the
                    // in-flight POST is allowed to complete so the
                    // cache populates for subsequent requests.
                    std::shared_ptr<HttpRouter::AsyncPendingState> mw_state;
                    bool mw_sync_complete = router_.RunAsyncMiddleware(
                        request, response, mw_state);
                    if (!mw_sync_complete) {
                        response = HttpResponse();
                        response.Status(HttpStatus::SERVICE_UNAVAILABLE)
                                .Header("Retry-After", "1")
                                .Header("Cache-Control", "no-store")
                                .Text("authentication unavailable on async route — retry");
                        // Same observability route as the H1 warmup-503
                        // path — gate on the install condition so a
                        // non-auth embedder's async middleware does not
                        // get attributed as an auth verdict (see the H1
                        // site comment for the full rationale).
                        if (auth_manager_ &&
                            !auth_config_.issuers.empty()) {
                            auth_manager_->RecordVerdict(
                                response, AUTH_NAMESPACE::VerifyOutcome::UNDETERMINED,
                                /*issuer=*/std::string{},
                                /*policy=*/std::string{},
                                AUTH_NAMESPACE::AuthCache::None);
                        }
                        FinalizeIfSnapshot(request, response,
                                            /*error_type=*/"async_route_warmup_unavailable");
                        return;
                    }
                    if (mw_state &&
                        mw_state->sync_result() ==
                            HttpRouter::AsyncMiddlewareResult::DENY) {
                        FinalizeIfSnapshot(request, response,
                                            /*error_type=*/"rejected_by_async_middleware");
                        return;
                    }
                }

                response.Defer();

                auto mw_headers = response.GetHeaders();
                std::weak_ptr<Http2ConnectionHandler> weak_self = self;
                auto active_counter = active_requests_;
                auto response_claimed =
                    std::make_shared<std::atomic<bool>>(false);
                auto streaming_started =
                    std::make_shared<std::atomic<bool>>(false);
                auto bookkeeping_done =
                    std::make_shared<std::atomic<bool>>(false);
                auto cancelled = std::make_shared<std::atomic<bool>>(false);
                // Capture observability snapshot + method (for HEAD
                // detection) by value — see H1 async path above for the
                // full rationale; same pattern.
                auto obs_snap_local = request.obs_snapshot;
                const bool was_head_local = (request.method == "HEAD");
                // gRPC + gRPC-Web classifier flags captured by value so
                // the gRPC + gRPC-Web wraps fire at submit time even
                // though the live request goes out of scope across the
                // async boundary. The dispatcher-side wrap site needs
                // is_grpc_web_ / is_grpc_web_text_ / grpc_web_suffix_
                // to convert handler-returned Trailers-Only responses
                // into the in-stream trailer-frame wire shape.
                const bool req_is_grpc_local      = request.is_grpc_;
                const bool req_is_grpc_web_local  = request.is_grpc_web_;
                const bool req_is_grpc_web_text_local = request.is_grpc_web_text_;
                const std::string req_grpc_web_suffix_local =
                    request.grpc_web_suffix_;
                // Handler-installed cancel slot — mirrors HTTP/1.
                // Populated before async_handler runs; fired by the
                // per-stream abort hook on client-side abort (stream
                // RST, close callback, or the async safety cap).
                auto cancel_slot =
                    std::make_shared<std::function<void()>>();
                request.async_cancel_slot = cancel_slot;
                HttpRouter::AsyncCompletionCallback complete =
                    [weak_self, stream_id, active_counter,
                     mw_headers, response_claimed, bookkeeping_done,
                     cancelled, obs_snap_local, was_head_local,
                     req_is_grpc_local, req_is_grpc_web_local,
                     req_is_grpc_web_text_local,
                     req_grpc_web_suffix_local](HttpResponse final_resp) {
                        if (response_claimed->exchange(
                                true, std::memory_order_acq_rel)) {
                            return;
                        }
                        HttpResponse merged = MergeAsyncResponseHeaders(
                            final_resp, mw_headers);
                        auto s = weak_self.lock();
                        if (!s) {
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                            return;
                        }
                        auto conn = s->GetConnection();
                        if (!conn) {
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                            return;
                        }
                        auto shared_resp = std::make_shared<HttpResponse>(
                            std::move(merged));
                        conn->RunOnDispatcher(
                            [s, stream_id, shared_resp, active_counter,
                             bookkeeping_done, cancelled,
                             obs_snap_local, was_head_local,
                             req_is_grpc_local, req_is_grpc_web_local,
                             req_is_grpc_web_text_local,
                             req_grpc_web_suffix_local]() {
                            if (cancelled->load(std::memory_order_acquire)) return;
                            // Erase the per-stream abort hook BEFORE
                            // SubmitStreamResponse: that call drives
                            // SendPendingFrames(), and nghttp2 can
                            // synchronously close the stream and fire
                            // the close callback inline. Without this
                            // erase, the close-callback path would run
                            // a stale abort hook AFTER our finalize and
                            // re-record bookkeeping/observability.
                            s->EraseStreamAbortHook(stream_id);
                            // gRPC + gRPC-Web wraps. The async-handler
                            // path doesn't carry a live HttpRequest into
                            // the dispatcher closure; we use the per-
                            // request gRPC flags captured at dispatch
                            // time to drive a synthetic request the
                            // wraps consult for is_grpc_ / is_grpc_web_.
                            // Idempotent — short-circuits when the
                            // handler didn't return a Trailers-Only or
                            // when the request wasn't gRPC / gRPC-Web.
                            HttpRequest synthetic_req;
                            synthetic_req.is_grpc_          = req_is_grpc_local;
                            synthetic_req.is_grpc_web_      = req_is_grpc_web_local;
                            synthetic_req.is_grpc_web_text_ = req_is_grpc_web_text_local;
                            synthetic_req.grpc_web_suffix_  = req_grpc_web_suffix_local;
                            // Populate the snapshot so that gRPC wrap paths
                            // that write grpc_response_status_ (via
                            // SynthesizeMiddlewareReject → obs_snapshot->
                            // set_grpc_response_status) fire correctly. Without
                            // this, rpc.response.status_code exports as
                            // __missing__ for every async-handler 4xx/5xx on
                            // gRPC-routed requests.
                            synthetic_req.obs_snapshot = obs_snap_local;
                            GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(synthetic_req, *shared_resp);
                            GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(synthetic_req, *shared_resp);
                            // Finalize AFTER submit + flush so we know
                            // the response actually reached the wire.
                            // SubmitStreamResponse returns -1 if
                            // Http2Session rejected the call (stream
                            // already closed / 1xx misuse), and even on
                            // a 0 return the post-submit flush can
                            // discard frames if the peer batched
                            // RST_STREAM behind the request:
                            //   * submit_rv != 0 ⇒ definitely failed
                            //   * submit_rv == 0 + WasStreamClosedSuccessfully
                            //     ⇒ delivered (in flight or clean close)
                            //   * submit_rv == 0 + !WasStreamClosedSuccessfully
                            //     ⇒ frames were discarded (peer-RST during
                            //     same recv batch). Record client_disconnect.
                            const int submit_rv =
                                s->SubmitStreamResponse(stream_id, *shared_resp);
                            const bool delivered =
                                submit_rv == 0 &&
                                s->WasStreamClosedSuccessfully(stream_id);
                            if (obs_snap_local) {
                                auto mgr = obs_snap_local->manager.lock();
                                if (mgr) {
                                    if (delivered) {
                                        const uint64_t wire_size =
                                            ObsWireBodySize(*shared_resp,
                                                              was_head_local);
                                        mgr->FinalizeFromSnapshot(
                                            *obs_snap_local,
                                            shared_resp->GetStatusCode(),
                                            wire_size,
                                            /*error_type=*/std::string{});
                                    } else {
                                        mgr->FinalizeFromSnapshot(
                                            *obs_snap_local,
                                            /*status_code=*/0,
                                            /*wire_body_size=*/0,
                                            /*error_type=*/"client_disconnect");
                                    }
                                }
                            }
                            if (!bookkeeping_done->exchange(
                                    true, std::memory_order_acq_rel)) {
                                active_counter->fetch_sub(
                                    1, std::memory_order_relaxed);
                            }
                        });
                    };

                auto finalize_request =
                    [active_counter, bookkeeping_done,
                     obs_snap_local, was_head_local](
                        int status_code, uint64_t bytes_sent,
                        std::string error_type) {
                    // Same observability finalize as the H1 streaming
                    // path — see that lambda for the full contract.
                    if (obs_snap_local) {
                        auto mgr = obs_snap_local->manager.lock();
                        if (mgr) {
                            const uint64_t wire_body =
                                was_head_local ? 0u : bytes_sent;
                            mgr->FinalizeFromSnapshot(
                                *obs_snap_local, status_code, wire_body,
                                std::move(error_type));
                        }
                    }
                    if (!bookkeeping_done->exchange(
                            true, std::memory_order_acq_rel)) {
                        active_counter->fetch_sub(
                            1, std::memory_order_relaxed);
                    }
                };

                // Real H2 send_interim + push_resource. Both capture a
                // weak_ptr to the H2 handler and the per-stream id and
                // delegate to the handler's primitives, which enforce
                // the dispatcher-thread-only contract — off-thread
                // callers (async work resuming on a worker) must hop
                // via RunOnDispatcher() before invoking the closure.
                std::weak_ptr<Http2ConnectionHandler> h2_weak = self;
                // Capture the per-request `completed` flag so H2
                // interims / pushes behave the same as H1 interims:
                // once complete() has been invoked for this request,
                // subsequent control-frame emissions are dropped. On
                // H2 this protects against the case where a handler
                // calls complete() and then send_interim() /
                // push_resource() inline on the dispatcher thread
                // before returning — the FinalResponseSubmitted flag
                // on the stream won't be set until CompleteAsync's
                // enqueued lambda runs, so the per-stream guard alone
                // is too late. `completed` is flipped synchronously
                // inside complete() BEFORE the lambda is enqueued, so
                // checking it here reliably gates late emissions.
                auto send_interim =
                    [h2_weak, stream_id, response_claimed](
                        int status_code,
                        const std::vector<std::pair<std::string, std::string>>& hdrs) {
                    if (response_claimed->load(std::memory_order_acquire)) return;
                    auto h2 = h2_weak.lock();
                    if (!h2) return;
                    auto conn = h2->GetConnection();
                    if (!conn) return;
                    // Request-scoped guard must survive the dispatcher hop.
                    // Without re-checking response_claimed inside the queued
                    // lambda, an off-thread send_interim() followed by
                    // complete() in the same continuation can still emit a
                    // stale 103 after the request was already claimed.
                    if (!conn->IsOnDispatcherThread()) {
                        std::weak_ptr<Http2ConnectionHandler> weak = h2;
                        auto hdrs_copy = hdrs;
                        conn->RunOnDispatcher(
                            [weak, response_claimed, stream_id, status_code,
                             hdrs_copy = std::move(hdrs_copy)]() {
                            if (response_claimed->load(
                                    std::memory_order_acquire)) return;
                            if (auto self2 = weak.lock()) {
                                self2->SendInterimResponse(
                                    stream_id, status_code, hdrs_copy);
                            }
                        });
                        return;
                    }
                    h2->SendInterimResponse(stream_id, status_code, hdrs);
                };
                auto push_resource =
                    [h2_weak, stream_id, response_claimed](
                        const std::string& method,
                        const std::string& scheme,
                        const std::string& authority,
                        const std::string& path,
                        const HttpResponse& resp) -> int32_t {
                    if (response_claimed->load(std::memory_order_acquire)) return -1;
                    auto h2 = h2_weak.lock();
                    if (!h2) return -1;
                    return h2->PushResource(stream_id, method, scheme,
                                             authority, path, resp);
                };
                auto claim_streaming =
                    [response_claimed, streaming_started]() -> bool {
                    bool expected = false;
                    if (!response_claimed->compare_exchange_strong(
                            expected, true, std::memory_order_acq_rel)) {
                        return false;
                    }
                    streaming_started->store(
                        true, std::memory_order_release);
                    return true;
                };
                auto release_streaming_claim =
                    [response_claimed, streaming_started]() {
                    response_claimed->store(false, std::memory_order_release);
                    streaming_started->store(
                        false, std::memory_order_release);
                };
                auto raw_stream_sender = self->CreateStreamingResponseSender(
                    stream_id, claim_streaming, release_streaming_claim,
                    finalize_request);
                auto stream_sender = HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender(
                    std::make_shared<MiddlewareMergingStreamSenderImpl>(
                        std::move(raw_stream_sender), mw_headers));
                try {
                    if (async_head_fallback) {
                        HttpRequest get_req = request;
                        get_req.method = "GET";
                        async_handler(get_req, send_interim, push_resource,
                                      stream_sender, std::move(complete));
                        // Propagate handler-written request-scoped state
                        // back to the live request (same rationale as
                        // the H1 HEAD-fallback path): the value-type
                        // async_cap_sec_override would otherwise diverge
                        // silently and Http2ConnectionHandler's
                        // ResetExpiredStreams would read the default -1
                        // from the stream's original request, applying
                        // the global async cap and 504'ing proxied HEAD
                        // requests whose upstream response_timeout_ms
                        // is explicitly 0 (unbounded).
                        request.async_cap_sec_override =
                            get_req.async_cap_sec_override;
                    } else {
                        async_handler(request, send_interim, push_resource,
                                      stream_sender, std::move(complete));
                    }
                } catch (...) {
                    if (streaming_started->load(std::memory_order_acquire)) {
                        cancelled->store(true, std::memory_order_release);
                        if (cancel_slot && *cancel_slot) {
                            auto local = std::move(*cancel_slot);
                            *cancel_slot = nullptr;
                            try { local(); }
                            catch (const std::exception& e) {
                                logging::Get()->error(
                                    "Async cancel slot threw during H2 "
                                    "streaming handler exception cleanup: {}",
                                    e.what());
                            }
                        }
                        stream_sender.Abort(
                            HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::AbortReason::UPSTREAM_ERROR);
                        // Fallback finalize — see H1 site for rationale.
                        finalize_request(0, 0, "handler_threw");
                        guard.release();
                        return;
                    }
                    response_claimed->store(true, std::memory_order_release);
                    cancelled->store(true, std::memory_order_release);
                    // Same cleanup as the H1 catch: fire the handler's
                    // cancel slot if populated before the throw, so
                    // already-started background work (proxy txn,
                    // upstream lease, timers) is released instead of
                    // running to its own timeout against a stream that
                    // the outer catch is about to fail back to the
                    // client. The per-stream abort hook below is only
                    // installed on the non-throw path, so this catch
                    // is the sole cleanup site for handlers that throw
                    // AFTER kicking off background work.
                    if (cancel_slot && *cancel_slot) {
                        auto local = std::move(*cancel_slot);
                        *cancel_slot = nullptr;
                        try { local(); }
                        catch (const std::exception& e) {
                            logging::Get()->error(
                                "Async cancel slot threw during H2 handler "
                                "exception cleanup: {}", e.what());
                        }
                    }
                    throw;
                }
                // Handler returned without throwing — install a
                // per-stream abort hook for the safety-cap path.
                // When ResetExpiredStreams RSTs a stuck stream, the
                // hook flips the stored complete closure's one-shot
                // completed/cancelled atomics and decrements
                // active_requests exactly once, avoiding the
                // bookkeeping leak that would otherwise occur when
                // the real handler never calls complete(). It also
                // fires the handler-installed cancel_slot (e.g.
                // ProxyHandler's tx->Cancel()) so upstream work is
                // released back to the pool on client-side abort.
                self->SetStreamAbortHook(
                    stream_id,
                    [bookkeeping_done, cancelled, active_counter,
                     cancel_slot, obs_snap_local]() {
                        if (!bookkeeping_done->exchange(
                                true, std::memory_order_acq_rel)) {
                            cancelled->store(true, std::memory_order_release);
                            active_counter->fetch_sub(
                                1, std::memory_order_relaxed);
                            if (cancel_slot && *cancel_slot) {
                                auto local = std::move(*cancel_slot);
                                *cancel_slot = nullptr;
                                try { local(); }
                                catch (const std::exception& e) {
                                    logging::Get()->error(
                                        "Async cancel hook threw: {}",
                                        e.what());
                                }
                            }
                            // Mirror the H1 abort-hook fix — drain the
                            // snapshot so inflight_finalizations_ stays
                            // accurate and the SERVER span lands.
                            if (obs_snap_local) {
                                if (auto mgr =
                                        obs_snap_local->manager.lock()) {
                                    mgr->FinalizeFromSnapshot(
                                        *obs_snap_local,
                                        /*status_code=*/0,
                                        /*wire_body_size=*/0,
                                        /*error_type=*/"client_disconnect");
                                }
                            }
                        }
                    });
                guard.release();
                return;
            }

            // Sync H2 dispatch path: install a thread-local ResourcePusher
            // so synchronous handlers can issue HTTP/2 server push via
            // HTTP2_PUSH_NAMESPACE::PushResource() without changing the sync handler
            // signature. Push remains opt-in via http2.enable_push and
            // is gated per-connection by the peer's SETTINGS_ENABLE_PUSH
            // — the closure delegates to PushResource which enforces
            // both checks. The scope guard guarantees the thread-local
            // never dangles past the dispatch (even on exception).
            HTTP_CALLBACKS_NAMESPACE::ResourcePusher sync_pusher =
                MakeH2ResourcePusher(self, stream_id);
            HttpServer::current_sync_pusher_ = &sync_pusher;
            struct PusherSlotGuard {
                ~PusherSlotGuard() { HttpServer::current_sync_pusher_ = nullptr; }
            } pusher_slot_guard;

            // Phased dispatch — same shape as the H1 path. H2 uses
            // stream-scoped abort hooks and SubmitStreamResponse on
            // resume; ClearDeferred is unnecessary because the H2
            // initial-dispatch gate (Http2Session::SubmitResponseIfFinished
            // checks IsDeferred) doesn't apply to the resume submit.

            if (!router_.RunMiddleware(request, response)) {
                HttpRouter::FillDefaultRejectionResponse(response);
                FinalizeIfSnapshot(request, response,
                                    /*error_type=*/"rejected_by_middleware");
                return;
            }

            std::shared_ptr<HttpRouter::AsyncPendingState> state;
            if (!router_.RunAsyncMiddleware(request, response, state)) {
                // Defer() is required on H2 too: without it, the H2
                // dispatcher submits an immediate default response and
                // closes the stream before resume runs.
                response.Defer();

                auto req_copy  = std::make_shared<HttpRequest>(request);
                auto resp_copy = std::make_shared<HttpResponse>(std::move(response));
                std::weak_ptr<Http2ConnectionHandler> h2_weak = self;
                auto active_counter_local = active_requests_;

                // See H1 suspend hook above — finalize the snapshot
                // on suspend-time aborts so it doesn't leak into the
                // shutdown kill loop.
                auto suspend_obs_snap = req_copy->obs_snapshot;
                self->SetStreamAbortHook(stream_id,
                    [state, suspend_obs_snap]() {
                    state->TripCancel();
                    if (suspend_obs_snap) {
                        if (auto mgr = suspend_obs_snap->manager.lock()) {
                            mgr->FinalizeFromSnapshot(
                                *suspend_obs_snap,
                                /*status_code=*/0,
                                /*wire_body_size=*/0,
                                /*error_type=*/"client_disconnect");
                        }
                    }
                });

                // Protocol-specific bits go into the three callables below;
                // the common scaffolding is in MakeAsyncResumeCallback.
                auto pre_dispatch =
                    [stream_id](Http2ConnectionHandler& h) -> bool {
                    // Erasing the abort hook here (matching the sync-path
                    // contract) prevents a late RST_STREAM from racing
                    // with the in-flight response submission. Always
                    // proceed — H2 has no per-handler "is response
                    // pending" gate distinct from cancelled/aborted.
                    h.EraseStreamAbortHook(stream_id);
                    return true;
                };
                auto tweak_response =
                    [](HttpResponse&, bool) {
                    // H2 has no Connection: close — graceful shutdown
                    // handles GOAWAY/RST_STREAM separately.
                };
                auto submit =
                    [stream_id](Http2ConnectionHandler& h, HttpRequest& req,
                                HttpResponse& r, std::string error_type) {
                    // Both wraps hoisted to the TOP of the lambda so they
                    // run before EITHER SubmitStreamResponse or
                    // FinalizeIfSnapshot, translating handler-produced 4xx
                    // responses on gRPC / gRPC-Web routes correctly.
                    // Idempotent — wraps short-circuit on already-Trailers-
                    // Only / already-grpc-web-rewritten responses.
                    GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, r);
                    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, r);
                    // H2 ordering: defer FinalizeIfSnapshot until AFTER
                    // submit + flush so the recorded outcome reflects
                    // whether nghttp2 actually accepted the response.
                    // Mirrors the H2 async-completion fix: pre_dispatch
                    // already erased the abort hook, so without this
                    // outcome check a stream RST'd between the resume
                    // hop and the post-submit flush would lock a clean
                    // status onto a dropped response.
                    if (!error_type.empty()) {
                        // Handler-error path (handler_threw /
                        // rejected_by_async_middleware) — record the
                        // semantic error regardless of wire outcome and
                        // still attempt to submit so the client gets a
                        // 500 / 4xx response.
                        HttpServer::FinalizeIfSnapshot(req, r,
                                                        std::move(error_type));
                        h.SubmitStreamResponse(stream_id, r);
                        return;
                    }
                    const int submit_rv =
                        h.SubmitStreamResponse(stream_id, r);
                    const bool delivered =
                        submit_rv == 0 &&
                        h.WasStreamClosedSuccessfully(stream_id);
                    HttpServer::FinalizeIfSnapshot(
                        req, r,
                        delivered ? std::string{}
                                  : std::string{"client_disconnect"});
                };
                auto resume_cb = MakeAsyncResumeCallback(
                    router_, h2_weak, req_copy, resp_copy, state,
                    std::move(pre_dispatch),
                    std::move(tweak_response),
                    std::move(submit));

                state->ArmResume(std::move(resume_cb), active_counter_local);
                guard.release();
                return;
            }

            // `state` is null on empty-chain implicit PASS.
            if (state && state->sync_result() ==
                    HttpRouter::AsyncMiddlewareResult::DENY) {
                // gRPC final-emission wrap BEFORE finalize. The wrap
                // writes grpc_response_status_ to the snapshot AND
                // swaps the response to Trailers-Only (:status 200 +
                // FinalizeIfSnapshot internalizes the gRPC wrap so the
                // snapshot captures the synthesized Trailers-Only status
                // rather than the pre-synthesis HTTP code.
                FinalizeIfSnapshot(request, response,
                                    /*error_type=*/"rejected_by_async_middleware");
                return;
            }

            // Capture middleware-stamped X-Auth-* debug headers before
            // dispatch — restored after the handler returns to survive
            // any handler that wholesale-replaces the response object.
            // Mirrors the H1 sync DispatchHandler site above; see the
            // CaptureDebugAuthHeaders / RestoreDebugAuthHeaders helpers.
            const auto auth_hdrs = CaptureDebugAuthHeaders(response);
            if (!router_.DispatchHandler(request, response)) {
                response.Status(HttpStatus::NOT_FOUND).Text("Not Found");
            }
            RestoreDebugAuthHeaders(response, auth_hdrs);
            // gRPC final-emission wrap MUST run BEFORE the
            // observability snapshot captures the response status. The
            // Http2Session-side wrap (DispatchStreamRequest /
            // DispatchStreamRequestStreaming) runs AFTER this callback
            // returns and is idempotent (SynthesizeMiddlewareReject's
            // IsTrailersOnly early-return). Running the wrap here
            // ensures observability sees the synthesized Trailers-Only
            // wire shape rather than the pre-synthesis HTTP status.
            // RewriteTrailersOnlyForGrpcWeb runs immediately after
            // the gRPC reject wrap so the observability snapshot
            // sees the post-bridge wire body size (the rewrite changes
            // both the wire shape AND the body byte count).
            GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(
                request, response);
            GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(request, response);
            // H2 sync-path observability finalize MUST defer until
            // AFTER OnRawData's post-receive flush. This callback runs
            // INSIDE Http2Session::DispatchStreamRequest, BEFORE that
            // function calls SubmitResponse and BEFORE the tail
            // SendPendingFrames. If the peer batched
            // [HEADERS+END_STREAM] [RST_STREAM] in the same recv buffer,
            // nghttp2 processes the RST during the rest of ReceiveData
            // and the post-receive flush silently discards the queued
            // response — observability would otherwise lock a clean
            // status onto a dropped response. Snapshot the values now,
            // then queue an outcome-checked finalize on the H2 handler
            // (drained by OnRawData after the tail flush; also drained
            // by FireAllStreamAbortHooks on connection teardown). The
            // snap.finalized CAS makes a future call idempotent if any
            // error path also tries to finalize.
            if (request.obs_snapshot) {
                auto snap = request.obs_snapshot;
                const bool was_head_local = (request.method == "HEAD");
                const uint64_t wire_body_size =
                    ObsWireBodySize(response, was_head_local);
                const int status = response.GetStatusCode();
                std::weak_ptr<Http2ConnectionHandler> h2_weak = self;
                self->EnqueuePostReceiveTask(
                    [h2_weak, stream_id, snap = std::move(snap),
                     status, wire_body_size]() {
                    auto mgr = snap->manager.lock();
                    if (!mgr) return;
                    auto h2 = h2_weak.lock();
                    const bool delivered =
                        h2 && h2->WasStreamClosedSuccessfully(stream_id);
                    if (delivered) {
                        mgr->FinalizeFromSnapshot(*snap, status,
                                                    wire_body_size,
                                                    std::string{});
                    } else {
                        mgr->FinalizeFromSnapshot(*snap, /*status=*/0,
                                                    /*wire_body_size=*/0,
                                                    "client_disconnect");
                    }
                });
            }
        }
    );

    // Stream open/close counter callbacks.
    // Also maintain per-connection local_stream_count_ for thread-safe
    // compensation on abrupt close (avoids reading session containers
    // from the wrong thread).
    h2_conn->SetStreamOpenCallback(
        [this](std::shared_ptr<Http2ConnectionHandler> self, int32_t /*stream_id*/) {
            active_h2_streams_.fetch_add(1, std::memory_order_relaxed);
            self->IncrementLocalStreamCount();
        }
    );
    h2_conn->SetStreamCloseCallback(
        [this](std::shared_ptr<Http2ConnectionHandler> self,
               int32_t stream_id, uint32_t /*error_code*/) {
            active_h2_streams_.fetch_sub(1, std::memory_order_relaxed);
            self->DecrementLocalStreamCount();
            // FIRE the abort hook — do NOT merely erase it. A client-side
            // RST_STREAM, peer disconnect, or connection-level GOAWAY
            // can close a pending async stream BEFORE the handler ever
            // calls complete(). If we only erased, a stuck handler
            // would never decrement active_requests_ and /stats would
            // stay permanently elevated. Firing is idempotent: the
            // hook's one-shot `completed` exchange(true) returns true
            // on the normal-complete path (closure already fired the
            // decrement), so the hook is a no-op on clean close and
            // releases bookkeeping on early close.
            self->FireAndEraseStreamAbortHook(stream_id);
        }
    );

    h2_conn->SetResolveRouteOptionsCallback(
        [this](const std::string& method, const std::string& path) {
            return router_.ResolveOptionsAtHeaders(method, path);
        }
    );
}

HttpServer::ConnectionSnapshot HttpServer::SnapshotConnections() {
    ConnectionSnapshot snap;
    std::lock_guard<std::mutex> lck(conn_mtx_);
    snap.h1.reserve(http_connections_.size());
    for (auto& [fd, hconn] : http_connections_) {
        snap.h1.push_back(hconn);
    }
    snap.h2.reserve(h2_connections_.size());
    for (auto& [fd, h2conn] : h2_connections_) {
        snap.h2.push_back(h2conn);
    }
    snap.pending.reserve(pending_detection_.size());
    for (auto& [fd, pd] : pending_detection_) {
        snap.pending.push_back(pd.conn);
    }
    return snap;
}

bool HttpServer::Reload(ServerConfig new_config) {
    // Serialise Reload-vs-Reload and provide a post-drain teardown barrier
    // for Stop(). Held for the full function scope.
    // TODO: holding reload_mtx_ across ResolveMany blocks /stats handlers
    // (GetLiveConfigSnapshot / GetUpstreamResolvedSnapshot) for up to
    // dns.overall_timeout_ms during a reload. Consider splitting into a
    // serialization mutex (held across the whole Reload) plus a brief
    // snapshot mutex (held only across live_config_ writes/reads).
    // Reload-vs-Reload + Reload-vs-snapshot serialization. Held across
    // the entire reload body, including the upstream re-resolution batch
    // dispatched against `dns_resolver_->ResolveMany`. Stop's post-drain
    // teardown barrier acquires + releases this same mutex so a Stop()
    // observed mid-reload waits for completion before tearing the
    // server down.
    std::lock_guard<std::mutex> reload_lock(reload_mtx_);

    // Gate 1: abort immediately if Stop() has already signalled shutdown.
    if (stopping_.load(std::memory_order_acquire)) {
        logging::Get()->info("Reload() aborted: server stopping");
        return false;
    }

    // Self-normalize — in-process callers that build a ServerConfig
    // and call Reload() directly get the same canonicalization as the
    // SIGHUP path in main.cc. Warn-downgrade on malformed host fields:
    // bind_host / upstreams[].host are restart-only, so a malformed value
    // must not block live-safe edits (DNS timeouts, rate-limit tweaks,
    // auth) in the same reload. The downgraded warn leaves the original
    // string in place; the subsequent Validate step then catches the
    // semantic issue on the restart-only warn path.
    try {
        ConfigLoader::Normalize(new_config);
    } catch (const std::invalid_argument& e) {
        logging::Get()->warn(
            "Reload: host normalization failed for restart-only field(s); "
            "live-safe edits in this reload will still apply: {}", e.what());
    }

    // Gate on server readiness — socket_dispatchers_ is built during Start()
    // and must not be walked until construction is complete.
    if (!server_ready_.load(std::memory_order_acquire)) {
        logging::Get()->warn("Reload() called before server is ready, ignored");
        return false;
    }

    // Validate reload-safe fields only — restart-only fields (bind_host,
    // bind_port, tls.*, worker_threads, http2.enabled) are ignored by Reload()
    // so they must not block validation. Build a copy with restart-only fields
    // set to the known-valid construction values that pass Validate().
    {
        ServerConfig validation_copy = new_config;
        validation_copy.bind_host = "127.0.0.1";  // always valid
        validation_copy.bind_port = 8080;          // always valid
        validation_copy.worker_threads = 1;        // always valid
        validation_copy.tls.enabled = false;       // skip TLS path checks
        // Validate H2 sub-settings only when the running server currently
        // has H2 enabled AND the new config keeps it enabled. Two cases
        // skip validation:
        //   1. H2 disabled at startup (http2_enabled_=false): sub-settings
        //      are never used, so placeholders are harmless.
        //   2. H2 currently enabled but new config stages a disable
        //      (new_config.http2.enabled=false): http2.enabled is restart-
        //      only, so the disable won't take effect until restart. The
        //      operator may be staging the disable alongside placeholder
        //      H2 tuning; rejecting the reload would block live-safe
        //      field changes (timeouts, limits, log level).
        validation_copy.http2.enabled =
            http2_enabled_ && new_config.http2.enabled;
        // dns.resolver_max_inflight is restart-only (the worker pool is sized
        // at construction). Reset to the running value so a staged invalid
        // cap doesn't reject otherwise-live-safe edits.
        validation_copy.dns.resolver_max_inflight =
            live_config_.dns.resolver_max_inflight;
        // Upstream configs are RESTART-ONLY for topology fields, but the
        // per-upstream `circuit_breaker` block is HOT-RELOADABLE — clearing
        // upstreams entirely from validation_copy would skip CB-field
        // validation here. Instead: clear the topology-restart-only
        // path (the full Validate would reject those) and run a separate
        // ValidateHotReloadable on the original new_config so live-
        // reloadable CB rules (range checks, duplicate names) are
        // enforced symmetrically with the SIGHUP path in main.cc.
        // Without this, in-process callers using HttpServer::Reload
        // directly would bypass the gate that the CLI path enforces.
        validation_copy.upstreams.clear();
        // Rate limit config IS live-reloadable and MUST be validated.
        // Unlike upstreams (restart-only), rate_limit changes are applied
        // immediately via rate_limit_manager_->Reload(), so bad values
        // (rate<=0, invalid key_type, duplicate zone names) must be caught.
        validation_copy.rate_limit = new_config.rate_limit;
        // Substitute LIVE values for restart-only observability
        // fields. Validate() applies the full schema (including
        // restart-only cross-checks: otlp_http rejection, exporter
        // allowlist, prometheus.path leading-`/`, histogram bucket
        // layout). Without this substitution a direct in-process
        // HttpServer::Reload that staged `traces.exporter="otlp_http"`
        // or a smaller `traces.batch.max_queue_size` would reject the
        // entire reload — even though those fields are later preserved
        // from live_config_ in the merged commit, never actually
        // applied to the running server. The SIGHUP path in
        // main.cc::ReloadConfig already downgrades restart-only
        // failures to warnings; the in-process path now mirrors that
        // by validating against the live values for restart-only
        // fields and the staged values for everything else.
        validation_copy.observability.enabled =
            live_config_.observability.enabled;
        validation_copy.observability.resource =
            live_config_.observability.resource;
        validation_copy.observability.traces.exporter =
            live_config_.observability.traces.exporter;
        validation_copy.observability.traces.otlp.upstream =
            live_config_.observability.traces.otlp.upstream;
        validation_copy.observability.traces.batch.max_queue_size =
            live_config_.observability.traces.batch.max_queue_size;
        validation_copy.observability.metrics.exporter =
            live_config_.observability.metrics.exporter;
        validation_copy.observability.metrics.otlp.upstream =
            live_config_.observability.metrics.otlp.upstream;
        validation_copy.observability.metrics.prometheus.path =
            live_config_.observability.metrics.prometheus.path;
        validation_copy.observability.metrics.histogram_buckets =
            live_config_.observability.metrics.histogram_buckets;
        try {
            // reload_copy=true — signals the validator that upstreams[]
            // has been deliberately stripped above, so topology cross-
            // reference checks (e.g. `auth.issuers.*.upstream` pointing
            // at a pool name) should be skipped in this context.
            // Startup validation passes false (the default), so genuine
            // startup configs with no upstreams still get their cross-
            // refs checked. See ConfigLoader::Validate docstring.
            ConfigLoader::Validate(validation_copy, /*reload_copy=*/true);
        } catch (const std::invalid_argument& e) {
            logging::Get()->error("Reload() rejected invalid config: {}", e.what());
            return false;
        }

        // Inline proxy.auth validation runs AGAINST the original
        // new_config (full upstreams), not validation_copy. The strip
        // above skips the in-Validate per-upstream auth loop entirely
        // — which would let a reload that toggled
        // `upstreams[i].proxy.auth.enabled=true` slip past the
        // enforcement-not-yet-wired gate AND let bad inline issuer
        // references slide through structural validation until the
        // next restart. ValidateProxyAuth re-runs those checks on the
        // real upstream list so the strict reload gate is
        // enforcement-complete for inline auth too. (Collision
        // detection stays in the main Validate — it requires the
        // cross-source view that the full Validate owns.)
        // Build the live-upstream-names set ONCE here; both
        // ValidateProxyAuth and ValidateHotReloadable use it to scope
        // their per-upstream checks to entries actually running today.
        // Same rationale for both: new/restart-only proxies don't take
        // effect until restart, so the strict reload gate shouldn't
        // fail on them. The `main.cc::ReloadConfig` warn-downgrade
        // path covers operator notification for staged-but-not-live
        // edits.
        std::unordered_set<std::string> live_names;
        live_names.reserve(upstream_configs_.size());
        for (const auto& u : upstream_configs_) {
            live_names.insert(u.name);
        }
        // Build live_issuer_names once — reused by ValidateProxyAuth
        // (to scope `auth.issuers.*.upstream` xrefs to live issuers
        // only) and by ValidateHotReloadable below.
        //
        // Source of truth MUST be the running AuthManager, NOT
        // `auth_config_.issuers`. BuildLiveAppliedAuthConfig below
        // overwrites `auth_config_.issuers` with the STAGED issuer
        // topology even when that topology was just rejected by
        // AuthManager::Reload as restart-required. On the next
        // in-process HttpServer::Reload call, reading from
        // `auth_config_` would therefore treat staged-only issuers as
        // live — the same bug `main.cc::ReloadConfig` fixed by
        // switching to `LiveAuthIssuerNames()`. LiveIssuerNames reads
        // from the runtime `issuers_` map, which is topology-stable
        // post-Start.
        std::unordered_set<std::string> live_issuer_names;
        if (auth_manager_) {
            live_issuer_names = auth_manager_->LiveIssuerNames();
        }
        try {
            ConfigLoader::ValidateProxyAuth(new_config, live_names,
                                             live_issuer_names);
        } catch (const std::invalid_argument& e) {
            logging::Get()->error("Reload() rejected invalid inline auth: {}",
                                  e.what());
            return false;
        }
        // Exact-prefix collision detection, scoped to LIVE upstreams.
        // The validation_copy.upstreams.clear() above hides inline
        // proxy.auth prefixes from `Validate(reload_copy=true)`, so
        // without an explicit call here a SIGHUP could introduce an
        // inline policy sharing a prefix with an existing top-level
        // policy and the collision would only be a warn at
        // AppliedPolicyList rebuild time. But the check MUST be scoped
        // to `live_names` — inline entries on new/renamed upstreams are
        // deferred to restart by ValidateProxyAuth and the applied-
        // policy rebuild, so an unlivable collision against one of
        // those would spuriously block unrelated live-safe edits in the
        // same reload.
        try {
            ConfigLoader::ValidateAuthPrefixCollisions(new_config,
                                                        live_names);
        } catch (const std::invalid_argument& e) {
            logging::Get()->error("Reload() rejected auth prefix collision: {}",
                                  e.what());
            return false;
        }
        // Strict gate for hot-reloadable CB fields + duplicate names.
        // Mirrors main.cc::ReloadConfig — both entry points must reject
        // invalid CB tuning before it reaches live slices.
        //
        // CB validation is scoped to existing upstream names: only
        // those entries get applied via CircuitBreakerManager::Reload,
        // so validating CB blocks for new/renamed entries would
        // block otherwise-safe reloads. `upstream_configs_` is the
        // post-Start snapshot of running upstreams.
        try {
            // Scope auth-issuer validation to the running AuthManager's
            // issuer set (live_issuer_names built above) so a typo in an
            // ADDED/RENAMED issuer (rejected as restart-required anyway
            // by AuthManager::Reload) doesn't abort unrelated live-safe
            // edits.
            //
            // Substitute the LIVE max_queue_size before validating —
            // the queue is restart-only, so the staged value would
            // never take effect, and the validator's batch_size <=
            // queue_size cross-check must reflect what the live worker
            // actually runs against. Without this swap a reload that
            // only stages a smaller queue would falsely reject an
            // otherwise-valid batch_size edit. We restore the staged
            // value afterwards so HttpServer::Reload's restart-required
            // warn (which compares operator==) still fires on the
            // operator's actual edit.
            ServerConfig validation_target = new_config;
            validation_target.observability.traces.batch.max_queue_size =
                live_config_.observability.traces.batch.max_queue_size;
            // observability_live=true iff the running server actually
            // built an ObservabilityManager at construction. When
            // observability was disabled at startup, no live runtime
            // consumes the staged knobs — rejecting stale invalid live
            // values here would block unrelated live-safe edits in the
            // same SIGHUP.
            ConfigLoader::ValidateHotReloadable(
                validation_target, live_names, live_issuer_names,
                /*observability_live=*/observability_manager_ != nullptr);
        } catch (const std::invalid_argument& e) {
            logging::Get()->error("Reload() rejected invalid config: {}",
                                  e.what());
            return false;
        }

        // Auth-validate-before-apply gate. ValidateHotReloadable above
        // covers per-field range/allowlist checks (leeway, algorithms,
        // introspection block) — but the issuer-topology check (the
        // staged issuers map matching the live issuers map) lives only
        // inside AuthManager::Reload's mutate path, late in this
        // function. Without an early validate-only gate, an auth-only
        // bad config (issuer renamed/added/removed) would still allow
        // every other subsystem reload (rate-limit, circuit-breaker,
        // size limits, H2 settings, request timeouts) to apply, then
        // log a warn skipping auth — partial reload on a config the
        // operator intends as atomic.
        //
        // ValidateReload is pure: topology check + per-issuer
        // ValidateReload. Calling it here also positions the gate
        // BEFORE any future hostname-aware reload phase (step 11)
        // would land — so an auth-only bad reload rejects without
        // depending on DNS health, exactly the contract documented
        // for "auth-validate → DNS apply" ordering.
        if (auth_manager_) {
            std::string auth_validate_err;
            if (!auth_manager_->ValidateReload(new_config.auth,
                                                 auth_validate_err)) {
                // Fail-fast: abort the entire reload. The docstring
                // above mandates atomic application — letting later
                // subsystems (DNS commit, rate_limit, circuit_breaker,
                // size_limits, H2 settings, request timeouts) apply
                // while auth is preserved produces a partial reload
                // the operator did not stage. Mirrors the contract of
                // auth_manager_->Reload below, which also rejects on
                // these same conditions; this gate moves the rejection
                // earlier so no DNS resolution work is wasted.
                logging::Get()->error(
                    "Reload rejected: auth pre-apply validation failed: "
                    "{}; live state preserved", auth_validate_err);
                return false;
            }
        }
    }

    // Declared at function scope: assigned in the auth block below
    // and used again at the end of Reload for the topology-change warn and
    // CommitPolicyAndEnforcement. Default-initialised (topology_changed=false)
    // so the no-auth-manager path is safe.
    TopLevelAuthPolicyMergeResult top_level_policy_merge;

    // Pre-apply DNS resolve — re-resolve all LIVE upstreams (restart-only
    // topology) using the staged DNS timeout knobs (hot-reloadable).
    // Auth runs after all DNS gates so a DNS failure or a Stop race
    // can abort with zero live-state mutations.
    {
        std::vector<NET_DNS_NAMESPACE::ResolveRequest> batch;
        batch.reserve(live_config_.upstreams.size());
        for (const auto& u : live_config_.upstreams) {
            NET_DNS_NAMESPACE::ResolveRequest r;
            r.host    = u.host;
            r.port    = u.port;
            r.family  = live_config_.dns.lookup_family;  // restart-only
            r.timeout = std::chrono::milliseconds(
                new_config.dns.resolve_timeout_ms);       // hot-reloadable
            r.tag     = "upstream:" + u.name;
            batch.push_back(std::move(r));
        }

        // dns_results / dns_merged / local_stale are valid only when the
        // DNS batch ran. local_stale is committed to the live atomic AFTER
        // UpdateResolvedEndpoints so aborted reloads never inflate the counter.
        std::vector<NET_DNS_NAMESPACE::ResolvedEndpoint> dns_results;
        NET_DNS_NAMESPACE::ResolvedMap dns_merged;
        uint64_t local_stale = 0;
        bool ran_dns_batch = false;

        if (!batch.empty() && dns_resolver_ && upstream_manager_) {
            static constexpr std::string_view kUpstreamPrefix = "upstream:";

            dns_results = dns_resolver_->ResolveMany(
                std::move(batch),
                std::chrono::milliseconds(new_config.dns.overall_timeout_ms));

            // Gate 2: abort if Stop() landed while ResolveMany was blocking.
            if (stopping_.load(std::memory_order_acquire)) {
                logging::Get()->info(
                    "Reload aborted after DNS resolve (stop requested)");
                return false;
            }

            // Fail-closed when stale_on_error=false and any resolve failed.
            if (!new_config.dns.stale_on_error) {
                for (const auto& r : dns_results) {
                    if (r.error) {
                        logging::Get()->error(
                            "Reload rejected: DNS for '{}' failed ({} — {}); "
                            "stale_on_error=false — no apply step run, live "
                            "state unchanged.",
                            r.tag, r.error_code, r.error_message);
                        return false;
                    }
                }
            }

            dns_merged = NET_DNS_NAMESPACE::MergeResolvedForReload(
                upstream_resolved_, dns_results,
                new_config.dns.stale_on_error,
                &local_stale);

            // Gate 3: abort before any irreversible apply step.
            if (stopping_.load(std::memory_order_acquire)) {
                logging::Get()->info(
                    "Reload aborted after DNS merge (stop requested)");
                return false;
            }

            // Emit info logs for resolved addresses. Status map writes happen
            // after DNS commit (below) so a bad_alloc in unordered_map ops
            // never leaves auth committed but DNS unpublished.
            for (const auto& r : dns_results) {
                if (r.tag.rfind(kUpstreamPrefix, 0) != 0) continue;
                if (!r.error) {
                    std::string svc = r.tag.substr(kUpstreamPrefix.size());
                    logging::Get()->info(
                        "Reload DNS resolved upstream={} host={} -> {}:{}",
                        svc, r.host, r.addr.Ip(), r.addr.Port());
                }
            }

            ran_dns_batch = true;
        } else {
            // No DNS batch (origin-only server or no upstreams).
            // Gate 3 still applies so a Stop race aborts cleanly.
            if (stopping_.load(std::memory_order_acquire)) {
                logging::Get()->info(
                    "Reload aborted after DNS phase (stop requested)");
                return false;
            }
        }

        // the ONLY apply step with a rejecting bool contract.
        // Runs FIRST so a rejected auth reload aborts before any irreversible
        // mutation (DNS commit, rate_limit, CB, size_limits). AuthManager::Reload
        // is side-effect-free with respect to outbound fetches: any post-reload
        // OIDC re-kick is queued on each Issuer (pending_post_reload_kick_) and
        // not actually dispatched until FlushPostReloadKicks() fires below,
        // AFTER UpdateResolvedEndpoints publishes the new partition endpoints.
        if (auth_manager_) {
            std::string auth_err;
            if (!auth_manager_->Reload(new_config.auth, auth_err)) {
                logging::Get()->error(
                    "Reload rejected: auth: {}; live state preserved",
                    auth_err);
                return false;
            }
            std::unordered_set<std::string> auth_live_issuer_names =
                auth_manager_->LiveIssuerNames();
            top_level_policy_merge =
                MergeTopLevelAuthPoliciesPreservingLiveTopology(
                    auth_config_.policies, new_config.auth.policies,
                    auth_live_issuer_names);
            auth_config_ = BuildLiveAppliedAuthConfig(
                auth_config_, new_config.auth,
                top_level_policy_merge.policies);
            live_config_.auth = auth_config_;
        }

        // DNS commit — synchronous release-store on every partition. After
        // this returns, any CreateNewConnection observes the new endpoint
        // via acquire-load (release-acquire sequenced-before).
        if (ran_dns_batch) {
            upstream_manager_->UpdateResolvedEndpoints(dns_merged);
            upstream_resolved_ = std::move(dns_merged);

            // Commit stale-fallback counter now that the DNS result is published.
            total_reload_stale_served_.fetch_add(local_stale,
                                                  std::memory_order_relaxed);

            // Write per-upstream re-resolve status AFTER DNS commit.
            static constexpr std::string_view kUpstreamPrefix = "upstream:";
            for (const auto& r : dns_results) {
                if (r.tag.rfind(kUpstreamPrefix, 0) != 0) continue;
                std::string svc = r.tag.substr(kUpstreamPrefix.size());
                auto& status = upstream_reresolve_status_[svc];
                status.succeeded     = !r.error;
                status.error_message = r.error ? r.error_message : std::string{};
            }
        }

        // Drain any queued OIDC re-kicks now that DNS endpoints are
        // published. Discovery fetches dispatched here read the new
        // partition resolved_endpoint_ via acquire-load. No-op when no
        // issuer needed re-kicking.
        if (auth_manager_) {
            auth_manager_->FlushPostReloadKicks();
        }

        // Warn when staged restart-only DNS fields differ from live —
        // operators editing only `lookup_family` or `resolver_max_inflight`
        // must know the values won't take effect until restart, and the
        // post-success live snapshot continues reporting the construction-
        // time values.
        if (new_config.dns.lookup_family != live_config_.dns.lookup_family) {
            logging::Get()->warn(
                "Reload: dns.lookup_family change is restart-only — "
                "running resolver continues with the startup value");
        }
        if (new_config.dns.resolver_max_inflight !=
            live_config_.dns.resolver_max_inflight) {
            logging::Get()->warn(
                "Reload: dns.resolver_max_inflight change is restart-only — "
                "running resolver pool size is fixed at construction");
        }

        // Persist hot-reloadable DNS knobs unconditionally so origin-only
        // servers (no upstreams, empty batch) also pick up timeout changes.
        // lookup_family is restart-only — do NOT copy it.
        // resolver_max_inflight is restart-only: the worker pool is sized at
        // construction and not resized on reload, so the live snapshot must
        // continue reflecting the construction-time value.
        live_config_.dns.resolve_timeout_ms = new_config.dns.resolve_timeout_ms;
        live_config_.dns.overall_timeout_ms = new_config.dns.overall_timeout_ms;
        live_config_.dns.stale_on_error     = new_config.dns.stale_on_error;
    }

    // Rate limit reload — always safe because manager is always created
    if (rate_limit_manager_) {
        rate_limit_manager_->Reload(new_config.rate_limit);
        live_config_.rate_limit = new_config.rate_limit;
    }

    // Circuit breaker reload — live-propagates breaker-field edits on
    // existing upstream services. CircuitBreakerManager::Reload is
    // idempotent (atomic stores to unchanged values), so calling it
    // unconditionally costs nothing when the operator didn't edit any
    // breaker fields. Topology changes (added / removed service names)
    // are logged as warn + skipped inside the manager; the outer
    // restart-required warning still fires via the upstreams-inequality
    // check below. The topology check itself now only diffs non-breaker
    // fields (UpstreamConfig::operator== excludes circuit_breaker), so a
    // CB-only SIGHUP is a clean hot reload with no spurious warn.
    if (circuit_breaker_manager_) {
        circuit_breaker_manager_->Reload(new_config.upstreams);
    }

    // Three-phase update to prevent mid-reload connections from seeing
    // inconsistent cap vs limits:
    //   1. Set cap to min(old_cap, new_cap) — safe for both shrink and grow
    //   2. Update per-connection limit atomics
    //   3. Set final cap from new limits
    // A connection accepted during any phase gets a cap that's ≤ what its
    // limits enforce, preventing over-buffering.
    {
        // Compute what the new cap will be from the incoming config
        size_t body = new_config.max_body_size;
        size_t hdr = new_config.max_header_size;
        size_t ws = new_config.max_ws_message_size;
        size_t http_cap = 0;
        if (hdr > 0 && body > 0) {
            size_t sum = hdr + body;
            if (sum >= hdr) http_cap = sum;
        } else if (hdr > 0) {
            http_cap = hdr;
        } else if (body > 0) {
            http_cap = body;
        }
        size_t final_cap = (ws > 0) ? (http_cap == 0 ? ws : std::min(http_cap, ws))
                                    : http_cap;
        // Three-step update ensures the cap is never larger than what the
        // limits enforce at any point during the transition:
        //   1. Set cap to min(old, new) — tightest constraint
        //   2. Update limit atomics (SetupHandlers reads these)
        //   3. Set final cap (may be larger if limits grew)
        // 0 means unlimited — never use it as the transitional cap.
        size_t old_cap = ComputeInputCap();  // from current atomics
        size_t transition_cap;
        if (old_cap == 0 && final_cap == 0) transition_cap = 0;
        else if (old_cap == 0) transition_cap = final_cap;
        else if (final_cap == 0) transition_cap = old_cap;
        else transition_cap = std::min(old_cap, final_cap);
        net_server_.SetMaxInputSize(transition_cap);
        max_body_size_.store(new_config.max_body_size, std::memory_order_relaxed);
        max_header_size_.store(new_config.max_header_size, std::memory_order_relaxed);
        max_ws_message_size_.store(new_config.max_ws_message_size, std::memory_order_relaxed);
        net_server_.SetMaxInputSize(final_cap);

        // Push updated limits to existing connections. Per-connection limits
        // are dispatcher-thread-only fields (plain size_t, not atomic), so
        // enqueue updates through each connection's dispatcher.
        {
            auto snap = SnapshotConnections();
            size_t body = new_config.max_body_size;
            size_t header = new_config.max_header_size;
            size_t ws_msg = new_config.max_ws_message_size;

            for (auto& hconn : snap.h1) {
                auto conn = hconn->GetConnection();
                if (!conn) continue;
                conn->RunOnDispatcher([hconn, body, header, ws_msg, final_cap]() {
                    hconn->UpdateSizeLimits(body, header, ws_msg, final_cap);
                });
            }
            for (auto& h2conn : snap.h2) {
                auto conn = h2conn->GetConnection();
                if (!conn) continue;
                conn->RunOnDispatcher([h2conn, conn, body, header, final_cap]() {
                    h2conn->SetMaxBodySize(body);
                    h2conn->SetMaxHeaderSize(header);
                    conn->SetMaxInputSize(final_cap);
                });
            }
            // Pending-detection connections have no protocol handler yet —
            // only the transport-level input cap needs updating.
            for (auto& conn : snap.pending) {
                if (!conn) continue;
                conn->RunOnDispatcher([conn, final_cap]() {
                    conn->SetMaxInputSize(final_cap);
                });
            }
        }

        // Persist size-limit scalars so GetLiveConfigSnapshot() stays coherent.
        live_config_.max_body_size        = new_config.max_body_size;
        live_config_.max_header_size      = new_config.max_header_size;
        live_config_.max_ws_message_size  = new_config.max_ws_message_size;
        live_config_.max_connections      = new_config.max_connections;
    }

    // Streaming-request watermarks: live-reloadable. Update atomics first so
    // newly-accepted connections see the new values, then walk live H1/H2
    // handlers via their per-dispatcher RunOnDispatcher hop.
    {
        h1_streaming_high_water_.store(
            new_config.http1.streaming.high_water_bytes,
            std::memory_order_relaxed);
        h1_streaming_low_water_.store(
            new_config.http1.streaming.low_water_bytes,
            std::memory_order_relaxed);
        h2_streaming_high_water_.store(
            new_config.http2.streaming.high_water_bytes,
            std::memory_order_relaxed);
        h2_streaming_low_water_.store(
            new_config.http2.streaming.low_water_bytes,
            std::memory_order_relaxed);
        h2_streaming_window_update_.store(
            new_config.http2.streaming.window_update_bytes,
            std::memory_order_relaxed);

        auto snap = SnapshotConnections();
        const size_t h1_high = new_config.http1.streaming.high_water_bytes;
        const size_t h1_low  = new_config.http1.streaming.low_water_bytes;
        const size_t h2_high = new_config.http2.streaming.high_water_bytes;
        const size_t h2_low  = new_config.http2.streaming.low_water_bytes;
        const size_t h2_win  = new_config.http2.streaming.window_update_bytes;
        for (auto& hconn : snap.h1) {
            auto conn = hconn->GetConnection();
            if (!conn) continue;
            conn->RunOnDispatcher([hconn, h1_high, h1_low]() {
                hconn->SetStreamingWatermarks(h1_high, h1_low);
            });
        }
        for (auto& h2conn : snap.h2) {
            auto conn = h2conn->GetConnection();
            if (!conn) continue;
            conn->RunOnDispatcher([h2conn, h2_high, h2_low, h2_win]() {
                h2conn->SetStreamingWatermarks(h2_high, h2_low, h2_win);
            });
        }
    }

    // Update the remaining reload-safe fields
    request_timeout_sec_.store(new_config.request_timeout_sec, std::memory_order_relaxed);
    shutdown_drain_timeout_sec_.store(new_config.shutdown_drain_timeout_sec,
                                     std::memory_order_relaxed);
    net_server_.SetMaxConnections(new_config.max_connections);

    // Push updated request timeout to existing connections. Like size limits,
    // request_timeout_sec_ is a plain int on each handler, snapshotted at
    // accept time. Without this, long-lived keep-alive/H2 sessions use the
    // old Slowloris deadline after a reload.
    {
        int timeout = new_config.request_timeout_sec;
        auto snap = SnapshotConnections();

        for (auto& hconn : snap.h1) {
            auto conn = hconn->GetConnection();
            if (!conn) continue;
            conn->RunOnDispatcher([hconn, timeout]() {
                hconn->SetRequestTimeout(timeout);
            });
        }
        for (auto& h2conn : snap.h2) {
            auto conn = h2conn->GetConnection();
            if (!conn) continue;
            conn->RunOnDispatcher([h2conn, timeout]() {
                h2conn->SetRequestTimeout(timeout);
            });
        }
        // Pending-detection connections have no protocol handler yet, but
        // they may have partial data buffered (Slowloris on the preface).
        // Set/clear a transport-level deadline to match the new timeout.
        for (auto& conn : snap.pending) {
            if (!conn) continue;
            conn->RunOnDispatcher([conn, timeout]() {
                if (timeout > 0) {
                    conn->SetDeadline(std::chrono::steady_clock::now() +
                                      std::chrono::seconds(timeout));
                } else {
                    conn->ClearDeadline();
                }
            });
        }
    }

    // Update idle timeout via EnQueue to dispatcher threads
    net_server_.SetConnectionTimeout(
        std::chrono::seconds(new_config.idle_timeout_sec));

    // Persist timeout scalars so GetLiveConfigSnapshot() stays coherent.
    live_config_.idle_timeout_sec           = new_config.idle_timeout_sec;
    live_config_.request_timeout_sec        = new_config.request_timeout_sec;
    live_config_.shutdown_drain_timeout_sec = new_config.shutdown_drain_timeout_sec;

    // Recompute timer scan interval from the new timeout values. Always
    // apply — the old "only shorten" logic permanently ratcheted the
    // interval down, pinning the server to 1s scans for its entire
    // lifetime after a single low-timeout reload. Existing connections
    // with old deadlines may see detection delayed by at most one extra
    // scan cycle when the interval grows, which is acceptable (timeout
    // changes are documented as applying to new connections).
    {
        int new_interval = ComputeTimerInterval(new_config.idle_timeout_sec,
                                                 new_config.request_timeout_sec);
        // Topology fields (pool.connect_timeout_ms, idle_timeout_sec,
        // proxy.response_timeout_ms) are restart-only, so upstream_configs_
        // is correct for them. But the H2 timer block (ping_idle_sec,
        // ping_timeout_sec, goaway_drain_timeout_sec) is LIVE-reloadable;
        // CommitHttp2Snapshots below will publish the staged values to
        // live partitions when LiveEqual (restart-only fields) matches.
        // Build a cadence-view that mirrors that decision so an H2-only
        // SIGHUP recomputes the timer interval from the JUST-APPLIED
        // timeouts, not the pre-reload ones.
        std::vector<UpstreamConfig> cadence_view = upstream_configs_;
        std::unordered_map<std::string, const Http2UpstreamConfig*> staged_h2;
        staged_h2.reserve(new_config.upstreams.size());
        for (const auto& u : new_config.upstreams) {
            staged_h2.emplace(u.name, &u.http2);
        }
        for (auto& u : cadence_view) {
            auto it = staged_h2.find(u.name);
            if (it != staged_h2.end() && u.http2.LiveEqual(*it->second)) {
                u.http2 = *it->second;
            }
        }
        int upstream_min = UpstreamManager::ComputeMinUpstreamCadenceSec(cadence_view);
        
        new_interval = std::min(new_interval, upstream_min);
        net_server_.SetTimerInterval(new_interval);
    }

    // Update HTTP/2 settings for NEW connections only (under conn_mtx_).
    // Existing sessions keep their negotiated SETTINGS values — submitting
    // a new SETTINGS frame to live sessions mid-stream is not supported.
    // Only apply when H2 is currently enabled AND the new config keeps it
    // enabled. If the new config sets http2.enabled=false, that's a
    // restart-required change — all H2 tuning should be deferred to restart
    // so new connections don't observe staged-for-restart settings.
    if (http2_enabled_ && new_config.http2.enabled) {
        std::lock_guard<std::mutex> lck(conn_mtx_);
        h2_settings_.max_concurrent_streams = new_config.http2.max_concurrent_streams;
        h2_settings_.initial_window_size    = new_config.http2.initial_window_size;
        h2_settings_.max_frame_size         = new_config.http2.max_frame_size;
        h2_settings_.max_header_list_size   = new_config.http2.max_header_list_size;
        // enable_push only takes effect for new connections (the SETTINGS
        // preface is sent once at session creation). Existing connections
        // keep the value they were created with — RFC 9113 §6.5.2 forbids
        // a server from sending ENABLE_PUSH after the preface.
        h2_settings_.enable_push            = new_config.http2.enable_push;
        // Persist so GetLiveConfigSnapshot() returns the applied settings.
        live_config_.http2 = new_config.http2;
    }
    // Persist http1 streaming sub-fields only. Narrow scope so a future
    // restart-only Http1Config field doesn't silently drift into the live
    // snapshot through this reload-safe path. Mirror the same field-by-
    // field discipline used for size limits above.
    live_config_.http1.streaming = new_config.http1.streaming;

    // Rate limit reload — always safe because manager is always created
    if (rate_limit_manager_) {
        rate_limit_manager_->Reload(new_config.rate_limit);
    }

    // Circuit breaker reload — live-propagates breaker-field edits on
    // existing upstream services. CircuitBreakerManager::Reload is
    // idempotent (atomic stores to unchanged values), so calling it
    // unconditionally costs nothing when the operator didn't edit any
    // breaker fields. Topology changes (added / removed service names)
    // are logged as warn + skipped inside the manager; the outer
    // restart-required warning still fires via the upstreams-inequality
    // check below. After this call, update the breaker slices on every
    // partition via per-dispatcher EnQueue — the manager handles that
    // routing internally. The topology check itself now only diffs non-
    // breaker fields (UpstreamConfig::operator== excludes circuit_breaker),
    // so a CB-only SIGHUP is a clean hot reload with no spurious warn.
    if (circuit_breaker_manager_) {
        circuit_breaker_manager_->Reload(new_config.upstreams);
    }

    // H2 sub-config live propagation. Topology (added/removed upstreams)
    // is restart-required, so live partitions only see commits for
    // upstreams that already exist; new entries in new_config.upstreams
    // are ignored at runtime until restart. Live partitions missing
    // from the staged set keep their existing snapshot.
    if (upstream_manager_) {
        upstream_manager_->CommitHttp2Snapshots(new_config.upstreams);
    }

    // AuthManager::Reload was invoked earlier (auth-first reject gate,
    // before DNS commit / rate-limit / CB / size-limits / H2 settings).
    // Issuer snapshots are already live by this point; the final
    // CommitPolicyAndEnforcement below publishes policies/forward/
    // master_enabled as the closing cutover.

    // Upstream topology changes (host/port/pool/proxy/tls) require a
    // restart — pools are built once in Start() and cannot be rebuilt
    // at runtime without a full drain cycle. The equality operator on
    // UpstreamConfig deliberately excludes `circuit_breaker` so a CB-
    // only edit doesn't trigger this warning (the reload above already
    // applied the new breaker settings to live slices).
    //
    // When topology DIFFERS, we deliberately DO NOT copy the staged
    // config into `upstream_configs_`: subsequent reloads (including
    // the timer-cadence recomputation above) read from this vector to
    // match live pool state. Adopting staged-but-inactive topology
    // values would silently widen the dispatcher timer past the active
    // pool timeouts — e.g. staging `pool.connect_timeout_ms=10000`
    // (restart required) then reloading any unrelated field would
    // recompute cadence from 10s while the live pool still uses 3s,
    // firing connect-timeouts late. The CB-field portion of the edit
    // was already applied live via `circuit_breaker_manager_->Reload`
    // above, so the live slices carry the new tuning regardless of
    // whether `upstream_configs_` shows it.
    //
    // When topology MATCHES (the common case, including CB-only
    // edits), adopt the new snapshot as the fresh baseline so CB-
    // field edits persist for later reload diffs.
    //
    // Compare as name-keyed maps rather than vectors: live pools and
    // CircuitBreakerManager are both keyed by upstream name, so a pure
    // reorder of otherwise-identical entries is NOT a topology change.
    // Vector equality would fire a spurious "restart required" warning
    // and skip the upstream_configs_ update, leaving every subsequent
    // breaker-only reload on that reordered file forever looking like a
    // topology change. UpstreamConfig::operator== already excludes the
    // live-reloadable `circuit_breaker` field, so map equality reflects
    // the true restart-vs-live partition. Duplicate names were rejected
    // upstream by ValidateHotReloadable, so the map conversion is
    // lossless here.
    auto by_name = [](const std::vector<UpstreamConfig>& v) {
        std::map<std::string, const UpstreamConfig*> m;
        for (const auto& u : v) m[u.name] = &u;
        return m;
    };
    const auto old_map = by_name(upstream_configs_);
    const auto new_map = by_name(new_config.upstreams);

    // Per-upstream merge: each LIVE upstream is evaluated independently
    // against its staged counterpart. `UpstreamConfig::operator==` is
    // defined to exclude live-reloadable fields (circuit_breaker and
    // proxy.auth reloadable subset), so `==` means "restart-only fields
    // match" — in that case we adopt the staged entry wholesale to pick
    // up the reloadable edits. When restart-only fields differ, or the
    // upstream is removed in staged, we keep the live entry (any
    // reloadable edits bundled into the divergent staged copy are
    // deferred to restart along with the topology change). New staged
    // upstreams that don't exist live are also restart-required — they
    // don't enter upstream_configs_ this cycle.
    //
    // Why per-upstream rather than all-or-nothing: the prior behavior
    // rolled BACK reloadable edits on UNCHANGED upstreams whenever ANY
    // other upstream had a restart-only divergence. That silently lost
    // unrelated live-safe proxy.auth edits — per-upstream deferral, not
    // blanket rollback, is the right granularity.
    bool any_diverged = false;
    std::vector<UpstreamConfig> merged;
    merged.reserve(upstream_configs_.size());
    for (const auto& live : upstream_configs_) {
        auto it = new_map.find(live.name);
        if (it == new_map.end()) {
            // Removed in staged — restart-required; keep live.
            any_diverged = true;
            merged.push_back(live);
            continue;
        }
        if (*it->second == live) {
            // Restart-only fields match → reloadable-field delta only.
            // Adopt staged so the new CB / proxy.auth reloadable fields
            // carry into upstream_configs_ for the policy rebuild below.
            merged.push_back(*it->second);
        } else {
            // Restart-only divergence on THIS upstream — keep live topology,
            // but copy the staged `circuit_breaker` block so the live
            // snapshot stays coherent with what CircuitBreakerManager::Reload
            // (above) just applied. The CB manager iterates by service name
            // and applies the staged CB regardless of topology delta; without
            // this copy, GetLiveConfigSnapshot() would report the pre-reload
            // CB and a later in-process reload from that snapshot would push
            // the old values back to the manager. proxy.auth reloadable
            // subset stays deferred per the warn-doc contract — those edits
            // require the topology restart to take effect.
            any_diverged = true;
            UpstreamConfig keep = live;
            keep.circuit_breaker = it->second->circuit_breaker;
            merged.push_back(std::move(keep));
        }
    }
    // New upstreams (in staged, not live) are restart-required and
    // skipped. Flag topology divergence so the operator sees the warn.
    if (new_map.size() != old_map.size()) any_diverged = true;

    if (any_diverged) {
        logging::Get()->warn("Reload: upstream topology changes require a "
                             "restart to take effect on the affected "
                             "upstream(s); unchanged upstreams' live-"
                             "reloadable fields (circuit_breaker, "
                             "proxy.auth reloadable subset) were applied");
    }
    upstream_configs_ = std::move(merged);
    // Mirror the post-merge shadow back into live_config_.upstreams so
    // GetLiveConfigSnapshot() returns coherent state for stats / debugging.
    live_config_.upstreams = upstream_configs_;

    if (auth_manager_ && top_level_policy_merge.topology_changed) {
        logging::Get()->warn(
            "Reload: top-level auth policy topology changes require a "
            "restart to take effect (preserving live applies_to/name set)");
    }

    // Final policy publish. Void return; cannot reject. Runs LAST so it sees
    // post-merge live upstream topology. The rebuild + master_enabled_ atomic
    // cutover happen under AuthManager's own snapshot_mtx_, closing the
    // false→true reload window. AuthManager::Reload was already invoked
    // earlier in this function (auth-first reject gate, before DNS commit /
    // rate-limit / CB / size-limits / H2 settings) so a rejected auth
    // reload short-circuited the entire reload before reaching here.
    if (auth_manager_) {
        auth_manager_->CommitPolicyAndEnforcement(
            upstream_configs_,
            auth_config_.policies,
            new_config.auth.forward,
            new_config.auth.enabled,
            new_config.auth.debug_response_headers);
    }

    // Observability live-reloadable subset (sampler, batch sizing,
    // export interval/timeout, traces.enabled / metrics.enabled,
    // include_target_info). Master `enabled` and Resource (service.*)
    // are restart-required and ignored by Manager::Reload — operators
    // editing those see them surface as a warn here. The merged-commit
    // block below preserves the live values silently, so without this
    // diff/warn an operator could SIGHUP a new exporter, prometheus
    // path, or `enabled=true` and see "reload OK" with no indication
    // that the change was ignored.
    //
    // ObservabilityConfig::operator== covers exactly the restart-only
    // fields (enabled, resource.*, exporters, otlp.upstream pair,
    // max_queue_size, prometheus.path, histogram_buckets). Live-only
    // edits never trigger this warn.
    if (live_config_.observability != new_config.observability) {
        logging::Get()->warn(
            "Reload: observability restart-only fields changed "
            "(enabled / resource.* / exporters / otlp.upstream / "
            "max_queue_size / prometheus.path / histogram_buckets) — "
            "restart required for those fields to take effect; "
            "live-reloadable knobs (sampler, batch tuning, "
            "include_target_info, traces.enabled, metrics.enabled) "
            "applied normally");
    }
    if (observability_manager_) {
        observability_manager_->Reload(new_config.observability);
        // ObservabilityManager::Reload propagates sampler/batch/reader
        // settings, but the OtlpHttpExporter is owned by HttpServer and
        // does not see SIGHUP otherwise. Push the (live-reloadable)
        // headers + timeouts into it so rotated auth tokens / changed
        // export deadlines take effect without a restart.
        //
        // Gate the push on the exporter-identity restart-only fields
        // (exporter type + otlp.upstream). If those changed in the
        // staged config, we already warned the operator that a restart
        // is required — pushing the staged headers/timeout into the
        // live exporter would silently apply a partial change (e.g. a
        // SIGHUP that switches metrics to prometheus_pull would clear
        // the live OTLP auth headers, breaking exports until restart).
        // Keep the live exporter exactly as it was.
        const bool exporter_identity_unchanged =
            live_config_.observability.traces.exporter
                == new_config.observability.traces.exporter
            && live_config_.observability.metrics.exporter
                == new_config.observability.metrics.exporter
            && live_config_.observability.traces.otlp.upstream
                == new_config.observability.traces.otlp.upstream
            && live_config_.observability.metrics.otlp.upstream
                == new_config.observability.metrics.otlp.upstream;
        if (otlp_exporter_ && exporter_identity_unchanged) {
            otlp_exporter_->ReloadHeaders(
                new_config.observability.traces.otlp.headers,
                new_config.observability.metrics.otlp.headers,
                new_config.observability.traces.otlp.timeout_ms,
                new_config.observability.metrics.otlp.timeout_ms);
        } else if (otlp_exporter_) {
            logging::Get()->info(
                "Reload: OTLP exporter identity changed (exporter or "
                "otlp.upstream) — restart required; live exporter "
                "options preserved (headers, timeout)");
        }
        // Preserve restart-only fields in the live snapshot so that
        // /config and any subsequent in-process Reload read the values
        // actually in use at runtime, not the staged-but-not-applied
        // values. Restart-only fields (mirroring Manager::Reload's
        // intentional skip set):
        //   - master `enabled`
        //   - service.{name,version,instance_id} (Resource)
        //   - traces.exporter, metrics.exporter
        //   - traces.otlp.upstream, metrics.otlp.upstream
        //   - traces.batch.max_queue_size (queue allocated at ctor)
        //   - metrics.prometheus.path
        //   - metrics.histogram_buckets (instruments built at ctor;
        //     bucket layout cannot change once Series are populated)
        // Live-reloadable fields are taken from the staged config.
        OBSERVABILITY_NAMESPACE::ObservabilityConfig merged =
            new_config.observability;
        merged.enabled                 = live_config_.observability.enabled;
        merged.resource                = live_config_.observability.resource;
        merged.traces.exporter         = live_config_.observability.traces.exporter;
        merged.metrics.exporter        = live_config_.observability.metrics.exporter;
        merged.traces.otlp.upstream    = live_config_.observability.traces.otlp.upstream;
        merged.metrics.otlp.upstream   = live_config_.observability.metrics.otlp.upstream;
        merged.traces.batch.max_queue_size =
            live_config_.observability.traces.batch.max_queue_size;
        merged.metrics.prometheus.path = live_config_.observability.metrics.prometheus.path;
        merged.metrics.histogram_buckets =
            live_config_.observability.metrics.histogram_buckets;
        live_config_.observability = std::move(merged);
    }

    return true;
}

HttpServer::ServerStats HttpServer::GetStats() const {
    ServerStats stats;
    // Use server_ready_ as the publication barrier for start_time_ (which
    // is non-atomic, written by MarkServerReady on the server thread).
    // Also check shutting_down_started_: Stop() clears server_ready_ before
    // the drain phase, but start_time_ is still valid — without this,
    // /stats during graceful shutdown reports uptime 0.
    if (server_ready_.load(std::memory_order_acquire) ||
        shutting_down_started_.load(std::memory_order_acquire)) {
        auto now = std::chrono::steady_clock::now();
        stats.uptime_seconds = std::chrono::duration_cast<std::chrono::seconds>(
            now - start_time_).count();
    }
    stats.active_connections      = active_connections_.load(std::memory_order_relaxed);
    stats.active_http1_connections = active_http1_connections_.load(std::memory_order_relaxed);
    stats.active_http2_connections = active_http2_connections_.load(std::memory_order_relaxed);
    // Clamp to 0 — compensation/close-callback races can briefly drive negative
    stats.active_h2_streams       = std::max<int64_t>(0,
        active_h2_streams_.load(std::memory_order_relaxed));
    stats.total_accepted          = total_accepted_.load(std::memory_order_relaxed);
    stats.total_requests          = total_requests_.load(std::memory_order_relaxed);
    stats.active_requests         = active_requests_->load(std::memory_order_relaxed);
    stats.max_connections     = net_server_.GetMaxConnections();
    stats.idle_timeout_sec    = static_cast<int>(net_server_.GetConnectionTimeout().count());
    stats.request_timeout_sec = request_timeout_sec_.load(std::memory_order_relaxed);
    stats.worker_threads      = resolved_worker_threads_;
    return stats;
}

HttpServer::HttpServerDnsStats HttpServer::GetDnsStatsSnapshot() const {
    HttpServerDnsStats s;
    if (dns_resolver_) {
        s.resolver = dns_resolver_->Snapshot();
    }
    s.total_reload_stale_served =
        total_reload_stale_served_.load(std::memory_order_relaxed);
    return s;
}

std::vector<HttpServer::UpstreamResolvedEntry>
HttpServer::GetUpstreamResolvedSnapshot() const {
    std::vector<UpstreamResolvedEntry> result;

    std::lock_guard<std::mutex> lk(reload_mtx_);

    // Capture `now` AFTER the lock — if /stats blocks waiting on a reload,
    // a fresh upstream_resolved_ entry's resolved_at can be later than a
    // pre-lock now, producing negative age_seconds.
    const auto now = std::chrono::steady_clock::now();

    // Walk upstream_configs_ to preserve declaration order and include
    // upstreams whose DNS resolution is absent (not yet resolved).
    for (const auto& cfg : upstream_configs_) {
        UpstreamResolvedEntry e;
        e.service_name = cfg.name;
        e.host_bare    = cfg.host;

        auto it = upstream_resolved_.find(cfg.name);
        if (it != upstream_resolved_.end() && it->second) {
            const auto& ep = *it->second;
            e.resolved_ip        = ep.addr.Ip();
            e.resolved_authority = ep.addr.ToString();
            e.resolved_family    =
                (ep.addr.family() == InetAddr::Family::kIPv6) ? "v6" : "v4";
            e.age_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                now - ep.resolved_at).count();
        } else {
            // No resolved entry: report empty fields and negative age.
            e.resolved_ip        = "";
            e.resolved_authority = "";
            e.resolved_family    = "";
            e.age_seconds        = -1;
        }

        auto rs_it = upstream_reresolve_status_.find(cfg.name);
        if (rs_it != upstream_reresolve_status_.end()) {
            e.last_reresolve_succeeded = rs_it->second.succeeded;
            if (!rs_it->second.error_message.empty()) {
                e.last_reresolve_error = rs_it->second.error_message;
            }
        }

        result.push_back(std::move(e));
    }
    return result;
}
