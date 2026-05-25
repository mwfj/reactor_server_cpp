#pragma once

#include "common.h"
#include "auth/auth_context.h"
#include "grpc/grpc_reject_kind.h"       // GRPC_NAMESPACE::MiddlewareRejectKind enum
#include "http/route_match.h"
#include "observability/common.h"        // forward decls for Span / ObservabilitySnapshot
#include "observability/trace_context.h" // RequestTraceContext (complete type for std::optional<>)
// <unordered_map> provided by common.h

namespace http {
class BodyStream;
}

// Forward declarations for observability types we hold as pointer /
// shared_ptr (no header pull required at this point — full type only
// needed at .cc construction sites).
class Dispatcher;

struct HttpRequest {
    std::string method;           // "GET", "POST", "PUT", "DELETE", etc.
    std::string url;              // Full URL as received ("/path?query=value")
    std::string path;             // URL path component ("/path")
    std::string query;            // Query string ("query=value")
    int http_major = 1;
    int http_minor = 1;
    std::map<std::string, std::string> headers;  // Header names stored lowercase
    std::string body;
    // Streaming-request handle. Non-null in RouteRequestMode::Streaming;
    // nullptr in Buffered mode. shared_ptr preserves HttpRequest's implicit
    // copy ctor (async-resume sites make_shared<HttpRequest>(req)).
    // When non-null, `body` is empty — chunks flow through the stream.
    std::shared_ptr<http::BodyStream> body_stream;
    // max_body_size enforcement on streaming routes (cumulative bytes
    // pushed to body_stream).
    size_t pushed_body_bytes = 0;
    // RESERVED: per-request upstream deadline override (ms). 0 → use
    // ProxyConfig default. Intended for the gRPC grpc-timeout decorator
    // path; no middleware writes this today, and ProxyTransaction does
    // not read it. Kept as the API surface for the eventual gRPC wiring.
    int upstream_deadline_override_ms = 0;
    bool keep_alive = true;
    bool upgrade = false;         // Connection: Upgrade (for WebSocket)
    size_t content_length = 0;
    bool headers_complete = false; // True when headers are parsed (body may still be pending)
    bool complete = false;        // True when full request has been parsed

    // Route parameters populated by HttpRouter during dispatch.
    std::unordered_map<std::string, std::string> params;

    // Resolved route's identity, written by HttpRouter::ResolveRouteMatch /
    // PopulateRouteParams BEFORE the middleware chain runs. Read by the
    // observability middleware (per-route sampling, http.route metric
    // label) and by the dispatch site (which switches on `kind` to pick
    // the right handler shape). See include/http/route_match.h.
    RouteMatch route_match;

    // ============== OpenTelemetry observability fields ==============
    //
    // All six fields are populated by the observability middleware and/or
    // the connection handler. When observability is disabled (the
    // default deployment), the manager is null and these stay default-
    // constructed — the disabled fast path costs one branch per request.

    // W3C Trace Context state for this request — extracted from inbound
    // `traceparent` (may be default-constructed when absent), plus a
    // freshly-generated `current_local` SpanContext that identifies the
    // gateway's INBOUND server hop. Always-set when observability is
    // enabled (regardless of sampling decision); used for outbound
    // propagation including DROP-sampled requests so downstream services
    // attach to a synthetic per-attempt span_id.
    std::optional<OBSERVABILITY_NAMESPACE::RequestTraceContext> trace_ctx;

    // The inbound SERVER span allocated by the observability middleware,
    // or null on DROP / when traces are disabled. The proxy and upstream
    // child-span allocation paths use this as the StartSpanOptions parent
    // so child CLIENT spans attach correctly under the SERVER span.
    std::shared_ptr<OBSERVABILITY_NAMESPACE::Span> observability_span;

    // url.scheme — populated by the connection handler at parse time.
    // H1 derives "http" / "https" from `ConnectionHandler::HasTls()`;
    // H2 copies the `:scheme` pseudo-header. Carries the OTel HTTP
    // semconv `url.scheme` value for server spans + metric labels.
    std::string url_scheme;

    // network.protocol.version — populated by the connection handler at
    // parse time. H1 formats as "1.0" / "1.1" (this server explicitly
    // accepts HTTP/1.0; hardcoding "1.1" would mislabel HTTP/1.0 spans).
    // H2 always emits "2". Carries the OTel HTTP semconv
    // `network.protocol.version` value.
    std::string network_protocol_version;

    // The dispatcher (event loop) that owns this connection. The
    // observability snapshot's kill-marshal target reads this field to
    // choose between inline-on-self-dispatcher and cross-dispatcher
    // EnQueue. Set by the connection handler at parse time (Dispatcher
    // has no thread-local Current() accessor).
    Dispatcher* owning_dispatcher = nullptr;

    // Per-request observability bookkeeping snapshot — populated by the
    // observability middleware AFTER Span allocation, BEFORE auth /
    // rate-limit run (so middleware-rejection paths can finalize through
    // the snapshot). Async wrappers + streaming senders capture this
    // shared_ptr by value BEFORE any HttpRequest::Reset(), so the
    // snapshot's lifetime is independent of the request slot.
    std::shared_ptr<OBSERVABILITY_NAMESPACE::ObservabilitySnapshot> obs_snapshot;
    // ===============================================================

    // Index of the dispatcher (event loop) handling this request's connection.
    // Set by the connection handler; used for upstream pool partition affinity.
    // Mutable because it's set at dispatch time, not parser time.
    mutable int dispatcher_index = -1;

    // Peer connection metadata -- set by the connection handler at dispatch time.
    // Mutable because they are populated during dispatch, not during parsing.
    mutable std::string client_ip;    // Peer remote address (from ConnectionHandler::ip_addr())
    mutable bool client_tls = false;  // True if downstream connection has TLS
    mutable int client_fd = -1;       // Client socket fd (for log correlation)

    // Cancel channel for async handlers.
    //
    // The framework allocates this before dispatching to an async
    // handler and stashes the shared_ptr in the per-request abort
    // hook's capture set. A handler (e.g. ProxyHandler) may install a
    // cancel callback on the slot that will be fired AT MOST ONCE
    // when the request's async cycle is aborted:
    //   - client disconnect (RemoveConnection → TripAsyncAbortHook)
    //   - deferred-response safety cap (HTTP/1 heartbeat)
    //   - stream-close / async-cap RST (HTTP/2)
    //
    // For proxy routes this is the only reliable way to tell a
    // ProxyTransaction to stop: transport callbacks and queued
    // checkout completions all hold shared_ptrs to the transaction,
    // so without an explicit Cancel() signal a disconnected client
    // would leave the transaction running against a slow/hung upstream
    // until that upstream responds or times out — starving the pool
    // under a burst of disconnects.
    //
    // Dispatcher-thread only: both Set() (from the handler) and Fire()
    // (from the abort hook) run on the connection's dispatcher, so
    // no synchronization is needed. Null on sync routes.
    mutable std::shared_ptr<std::function<void()>> async_cancel_slot;

    // Per-request override for the async-deferred safety cap.
    //
    //   -1 (default): use HttpConnectionHandler::max_async_deferred_sec_
    //                 / Http2ConnectionHandler::max_async_deferred_sec_
    //                 (the global cap computed by RecomputeAsyncDeferredCap
    //                 from proxy.response_timeout_ms + buffer).
    //    0         : DISABLE the safety cap for this specific request —
    //                 the deferred heartbeat / ResetExpiredStreams will
    //                 not abort it on cap expiry. Used by proxy handlers
    //                 whose upstream has response_timeout_ms=0 (SSE,
    //                 long-poll, intentionally unbounded backends).
    //   >0         : use this many seconds as the cap for this request.
    //
    // Rationale: a single global cap cannot satisfy both "protect
    // unrelated routes from stuck handlers" and "honor the configured
    // 'disabled' semantic for specific proxies." Per-request override
    // lets the handler pick the right behavior for its own request:
    //   - Custom async handlers that don't set this → global cap applies.
    //   - Proxies with response_timeout_ms > 0 → don't set this; global
    //     cap still provides the last-resort abort above the per-request
    //     upstream deadline.
    //   - Proxies with response_timeout_ms == 0 → set to 0; the operator
    //     has explicitly opted out of timeouts and expects unbounded
    //     lifetime for the request.
    //
    // Mutable because, like async_cancel_slot / params, it is populated
    // by the handler during dispatch through a const HttpRequest&.
    // Dispatcher-thread only.
    mutable int async_cap_sec_override = -1;

    // Authenticated identity populated by the auth middleware on successful
    // validation. Read by downstream middleware / handlers and by
    // HeaderRewriter when constructing the outbound upstream request.
    //
    // Mutable because, like params / client_ip / async_cancel_slot, it is
    // populated during dispatch through a const HttpRequest&.
    // Dispatcher-thread only. Left empty when no auth policy matches.
    mutable std::optional<AUTH_NAMESPACE::AuthContext> auth;

    // ============== gRPC classification ==============
    // Set by the inbound classifier at HEADERS-complete. Drives downstream
    // trailer-forwarding, Trailers-Only synthesis, and grpc-timeout
    // enforcement. Default false on non-gRPC requests.
    bool is_grpc_ = false;

    // Parsed inbound grpc-timeout in milliseconds. 0 → header absent.
    // The proxy clamps against route.response_timeout_ms in Start().
    int grpc_timeout_ms = 0;

    // Set by the classifier when the request must be rejected before
    // middleware runs (invalid grpc-timeout grammar, non-POST method,
    // sub-ms timeout). Dispatch checks this BEFORE middleware and
    // short-circuits to SynthesizeMiddlewareReject. Empty when valid.
    std::optional<GRPC_NAMESPACE::MiddlewareRejectKind> grpc_reject_kind_;

    // Parsed Service-Name from :path (between the first and second '/').
    // Populated only when is_grpc_. Read by observability for rpc.service /
    // rpc.method labels.
    std::string grpc_service_;

    // Parsed method-name from :path (after the second '/'). Populated only
    // when is_grpc_.
    std::string grpc_method_;

    // gRPC-Web bridge mode. Set by the classifier when the inbound
    // content-type matches application/grpc-web[-text][+suffix] AND
    // the route has proxy.grpc_web.enabled = true. When true,
    // is_grpc_ is also forced true so every gRPC surface (Trailers-
    // Only synthesis, deadline, retry, OTel rpc.*) applies unchanged;
    // is_grpc_web_ is purely the bridge-mode discriminator that drives
    // wire-byte translation. is_grpc_web_text_ distinguishes the binary
    // (application/grpc-web) and per-flush base64 (application/grpc-web-text)
    // variants. grpc_web_suffix_ carries the +suffix slice (e.g. "+proto",
    // "+json") so the response content-type can echo the client's variant.
    bool is_grpc_web_ = false;
    bool is_grpc_web_text_ = false;
    std::string grpc_web_suffix_;
    // ============================================================

    // Case-insensitive header lookup
    std::string GetHeader(const std::string& name) const {
        std::string lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c){ return std::tolower(c); });
        auto it = headers.find(lower);
        return (it != headers.end()) ? it->second : "";
    }

    bool HasHeader(const std::string& name) const {
        std::string lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c){ return std::tolower(c); });
        return headers.find(lower) != headers.end();
    }

    // True if this request's framing implies a body (Transfer-Encoding
    // present OR Content-Length > 0). Framing-only — does NOT consult the
    // method: a streaming proxy must forward explicitly framed bodies on
    // GET/HEAD/DELETE.
    static bool ExpectsRequestBody(
        std::string_view /*method*/,
        const std::map<std::string, std::string>& headers) {
        // Parser stores header keys lowercase — direct find is safe.
        auto te = headers.find("transfer-encoding");
        if (te != headers.end() && !te->second.empty()) return true;
        auto cl = headers.find("content-length");
        if (cl != headers.end()) {
            const std::string& v = cl->second;
            char* end = nullptr;
            uint64_t n = std::strtoull(v.c_str(), &end, 10);
            if (end != v.c_str() && n > 0) return true;
        }
        return false;
    }

    // Reset for reuse (keep-alive pipelining)
    void Reset() {
        method.clear();
        url.clear();
        path.clear();
        query.clear();
        http_major = 1;
        http_minor = 1;
        headers.clear();
        body.clear();
        body_stream.reset();
        pushed_body_bytes = 0;
        upstream_deadline_override_ms = 0;
        keep_alive = true;
        upgrade = false;
        content_length = 0;
        headers_complete = false;
        complete = false;
        params.clear();
        route_match = {};
        // Observability fields — cleared symmetrically with the other
        // dispatch-time mutable state. Async wrappers + streaming
        // senders capture obs_snapshot by value BEFORE Reset, so this
        // reset is safe; it just tells the next pipelined request to
        // allocate its own snapshot.
        trace_ctx.reset();
        observability_span.reset();
        url_scheme.clear();
        network_protocol_version.clear();
        owning_dispatcher = nullptr;
        obs_snapshot.reset();
        dispatcher_index = -1;
        client_ip.clear();
        client_tls = false;
        client_fd = -1;
        async_cancel_slot.reset();
        async_cap_sec_override = -1;
        auth.reset();
        // gRPC classification — reset symmetrically with the other
        // dispatch-time state. The classifier re-runs at HEADERS-complete
        // on the next pipelined request.
        is_grpc_ = false;
        grpc_timeout_ms = 0;
        grpc_reject_kind_.reset();
        grpc_service_.clear();
        grpc_method_.clear();
        is_grpc_web_ = false;
        is_grpc_web_text_ = false;
        grpc_web_suffix_.clear();
    }
};
