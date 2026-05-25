#include "grpc/grpc_synthesis.h"

#include "grpc/grpc_status.h"
#include "grpc/grpc_timeout.h"
#include "grpc/grpc_web_bridge.h"
#include "http/http_status.h"
#include "log/logger.h"
#include "log/log_utils.h"
#include "observability/observability_snapshot.h"
#include <charconv>

namespace GRPC_NAMESPACE {

namespace {

constexpr char kHexUpper[] = "0123456789ABCDEF";

bool IsAsciiPrintableExceptPercent(unsigned char b) noexcept {
    return b >= 0x20 && b <= 0x7E && b != 0x25;
}

}  // namespace

std::string PercentEncodeGrpcMessage(std::string_view message) {
    std::string out;
    out.reserve(message.size());
    for (unsigned char b : message) {
        if (IsAsciiPrintableExceptPercent(b)) {
            out.push_back(static_cast<char>(b));
        } else {
            out.push_back('%');
            out.push_back(kHexUpper[(b >> 4) & 0x0F]);
            out.push_back(kHexUpper[b & 0x0F]);
        }
    }
    return out;
}

void AssignTrailersOnlyInPlace(HttpResponse& resp,
                               int grpc_status,
                               std::string_view grpc_message) {
    // Precondition: caller must NOT have set IsGrpcWebRewritten() before
    // calling this function. RewriteTrailersOnlyForGrpcWeb checks
    // IsGrpcWebRewritten() as its idempotency gate — if the flag is already
    // set, the rewrite is silently skipped and the response is emitted as
    // a raw gRPC Trailers-Only, not as a gRPC-Web in-body trailer frame.
    // MaybeSynthesizeGrpcRejectFromHttpStatus → SynthesizeMiddlewareReject
    // → AssignTrailersOnlyInPlace is the canonical call chain; callers that
    // set MarkGrpcWebRewritten() before this chain short-circuit the bridge.

    // Preserve all caller-stamped headers (Connection: close, CORS, etc.).
    // Header() uses set-semantics: replaces any existing grpc/ct header.
    resp.Status(HttpStatus::OK);
    resp.Header("content-type", "application/grpc");
    resp.Header("grpc-status", std::to_string(grpc_status));
    resp.Header("grpc-message", PercentEncodeGrpcMessage(grpc_message));
    // Clear any prior body and trailer-vector; set the Trailers-Only intent
    // flag. Existing non-gRPC headers (Connection, CORS, etc.) survive.
    resp.Body("");
    resp.ClearPreservedContentLength();
    resp.ClearTrailerState();
    resp.MarkTrailersOnly();
}

HttpResponse MakeTrailersOnlyResponse(int grpc_status,
                                      std::string_view grpc_message) {
    HttpResponse resp;
    AssignTrailersOnlyInPlace(resp, grpc_status, grpc_message);
    return resp;
}

int MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind kind) noexcept {
    switch (kind) {
        case MiddlewareRejectKind::InvalidArgument:    return GrpcStatus::INVALID_ARGUMENT;
        case MiddlewareRejectKind::Unauthorized:       return GrpcStatus::UNAUTHENTICATED;
        case MiddlewareRejectKind::Forbidden:          return GrpcStatus::PERMISSION_DENIED;
        case MiddlewareRejectKind::NotFound:           return GrpcStatus::UNIMPLEMENTED;
        case MiddlewareRejectKind::MethodNotAllowed:   return GrpcStatus::UNIMPLEMENTED;
        case MiddlewareRejectKind::PayloadTooLarge:    return GrpcStatus::RESOURCE_EXHAUSTED;
        case MiddlewareRejectKind::RateLimit:          return GrpcStatus::UNAVAILABLE;
        case MiddlewareRejectKind::InternalError:      return GrpcStatus::INTERNAL;
        case MiddlewareRejectKind::BadGateway:         return GrpcStatus::UNAVAILABLE;
        case MiddlewareRejectKind::ServiceUnavailable: return GrpcStatus::UNAVAILABLE;
        case MiddlewareRejectKind::GatewayTimeout:     return GrpcStatus::UNAVAILABLE;
        case MiddlewareRejectKind::DeadlineExceeded:   return GrpcStatus::DEADLINE_EXCEEDED;
        case MiddlewareRejectKind::ExpectationFailed:  return GrpcStatus::FAILED_PRECONDITION;
    }
    return GrpcStatus::UNKNOWN;
}

bool HandleClassifierReject(const HttpRequest& req, HttpResponse& resp) {
    if (!req.grpc_reject_kind_) return false;
    const int grpc_status = MapMiddlewareRejectToGrpcStatus(*req.grpc_reject_kind_);
    // Use in-place assignment to preserve caller-stamped headers on resp
    // (e.g. Connection: close from async cap-fire, CORS, auth-debug headers).
    // Wholesale `resp = MakeTrailersOnlyResponse(...)` would destroy them.
    AssignTrailersOnlyInPlace(resp, grpc_status, GrpcStatusName(grpc_status));
    if (req.obs_snapshot) {
        req.obs_snapshot->set_grpc_response_status(grpc_status);
    }
    return true;
}

bool MaybeSynthesizeGrpcRejectFromHttpStatus(const HttpRequest& req,
                                             HttpResponse& resp) {
    if (!req.is_grpc_) return false;
    const int status = resp.GetStatusCode();
    MiddlewareRejectKind kind;
    switch (status) {
        // 400 → INTERNAL per the canonical http-grpc-status-mapping
        // table (not InvalidArgument). The
        // MiddlewareRejectKind::InvalidArgument variant is reserved
        // for classifier-driven rejects with explicit gRPC-semantic
        // intent (non-POST method, malformed grpc-timeout). Generic
        // HTTP 400s from other middleware / async body-abort paths
        // follow the table: INTERNAL.
        case HttpStatus::BAD_REQUEST:           kind = MiddlewareRejectKind::InternalError;      break;
        case HttpStatus::UNAUTHORIZED:          kind = MiddlewareRejectKind::Unauthorized;       break;
        case HttpStatus::FORBIDDEN:             kind = MiddlewareRejectKind::Forbidden;          break;
        case HttpStatus::NOT_FOUND:             kind = MiddlewareRejectKind::NotFound;           break;
        case HttpStatus::METHOD_NOT_ALLOWED:    kind = MiddlewareRejectKind::MethodNotAllowed;   break;
        case HttpStatus::PAYLOAD_TOO_LARGE:     kind = MiddlewareRejectKind::PayloadTooLarge;    break;
        case HttpStatus::TOO_MANY_REQUESTS:     kind = MiddlewareRejectKind::RateLimit;          break;
        case HttpStatus::EXPECTATION_FAILED:    kind = MiddlewareRejectKind::ExpectationFailed;  break;
        case HttpStatus::INTERNAL_SERVER_ERROR: kind = MiddlewareRejectKind::InternalError;      break;
        case HttpStatus::BAD_GATEWAY:           kind = MiddlewareRejectKind::BadGateway;         break;
        case HttpStatus::SERVICE_UNAVAILABLE:   kind = MiddlewareRejectKind::ServiceUnavailable; break;
        case HttpStatus::REQUEST_TIMEOUT:       kind = MiddlewareRejectKind::DeadlineExceeded;   break;
        case HttpStatus::GATEWAY_TIMEOUT:       kind = MiddlewareRejectKind::GatewayTimeout;     break;
        default:
            // 2xx (success), 1xx (interim), 3xx (rare for gRPC),
            // unrecognized 4xx/5xx (e.g. 412) — pass through.
            return false;
    }
    return SynthesizeMiddlewareReject(req, resp, kind);
}

bool SynthesizeMiddlewareReject(const HttpRequest& req,
                                HttpResponse& resp,
                                MiddlewareRejectKind kind) {
    // A bridge-rewritten response already carries grpc-status inside an
    // in-body trailer frame. Re-synthesizing would clobber the upstream's
    // authoritative grpc-status with an HTTP-derived one, violating the
    // rule that grpc-status on the wire takes precedence over HTTP→gRPC
    // mapping. This guard must precede all other checks.
    if (resp.IsGrpcWebRewritten()) {
        return false;
    }
    if (!req.is_grpc_) {
        return false;
    }
    // Idempotent — if a prior synthesis on the same response already ran,
    // don't double-wrap. Distinguishes via the marker set by
    // MakeTrailersOnlyResponse.
    if (resp.IsTrailersOnly()) {
        return false;
    }

    const int grpc_status = MapMiddlewareRejectToGrpcStatus(kind);
    const std::string_view message_default = GrpcStatusName(grpc_status);

    // Snapshot write — the observability finalize site reads
    // grpc_response_status_ at emit time. Every gRPC-routed synthesis
    // path must populate the snapshot BEFORE delivery so the finalizer
    // emits the correct rpc.response.status_code.
    if (req.obs_snapshot) {
        req.obs_snapshot->set_grpc_response_status(grpc_status);
    }

    // Use in-place assignment to preserve caller-stamped headers on resp
    // (e.g. Connection: close from async cap-fire, CORS, auth-debug headers).
    // Wholesale `resp = MakeTrailersOnlyResponse(...)` would destroy them.
    AssignTrailersOnlyInPlace(resp, grpc_status, message_default);

    logging::Get()->debug(
        "grpc synth reject: kind={} grpc_status={} ({})",
        static_cast<int>(kind), grpc_status, message_default);
    return true;
}

void ClassifyRequest(HttpRequest& req, const http::RouteOptions& route_opts) {
    // gRPC requires HTTP/2 (RFC PROTOCOL-HTTP2). Suppress classification on
    // H1 regardless of content-type — H1 with `application/grpc` is a
    // protocol violation. gRPC-Web bridging for HTTP/1.x clients is a
    // separate future surface outside this gate.
    if (req.http_major != 2) {
        return;
    }

    // HttpParser stores header keys lowercase — direct map find avoids
    // the case-insensitive scan + string copy inside GetHeader().
    static const std::string kEmpty;
    const auto ct_it = req.headers.find("content-type");
    const std::string& ct = (ct_it != req.headers.end()) ? ct_it->second : kEmpty;

    // gRPC-Web detection — strict media-type parser per the bridge's
    // contract (rejects spelling-adjacent neighbours like
    // application/grpc-websocket). Only admitted when the route opts in
    // via grpc_web.enabled AND the protocol isn't Rest. When admitted,
    // is_grpc_web_ is set AND is_grpc_=true so every gRPC surface
    // applies unchanged — the bridge is purely a wire-format shim.
    bool ct_is_grpc_web_text = false;
    std::string ct_grpc_web_suffix;
    const bool ct_is_grpc_web = IsGrpcWebMediaType(
        ct, &ct_is_grpc_web_text, &ct_grpc_web_suffix);
    const bool grpc_web_route_allows =
        route_opts.grpc_web_enabled &&
        route_opts.protocol != http::RouteProtocol::Rest;
    const bool admit_grpc_web = ct_is_grpc_web && grpc_web_route_allows;

    // Pure-gRPC detection — application/grpc[+suffix] strictly. Uses the
    // strict IsNativeGrpcMediaType parser instead of the loose StartsWithCi
    // check that was admitting spelling-adjacent media types (e.g.
    // application/grpc-websocket, application/grpcfoo) as native gRPC.
    const bool is_grpc_by_ct = IsNativeGrpcMediaType(ct);

    bool grpc_by_route = (route_opts.protocol == http::RouteProtocol::Grpc);
    bool grpc_by_ct_auto =
        (route_opts.protocol == http::RouteProtocol::Auto) && is_grpc_by_ct;

    req.is_grpc_ = grpc_by_route || grpc_by_ct_auto || admit_grpc_web;
    if (admit_grpc_web) {
        req.is_grpc_web_ = true;
        req.is_grpc_web_text_ = ct_is_grpc_web_text;
        req.grpc_web_suffix_ = std::move(ct_grpc_web_suffix);
    }
    if (!req.is_grpc_) return;

    // Parse `:path` into service / method. Format is "/Service/Method"
    // (per PROTOCOL-HTTP2.md). A path that lacks a second slash (e.g. "/"
    // or "/Service") is malformed — reject immediately with INVALID_ARGUMENT.
    {
        // nghttp2 enforces strict :path validation at the wire layer for the
        // production H2 entry point, but the CR/LF/NUL token check defends
        // any future caller that invokes ClassifyRequest outside an
        // nghttp2-validated context — mirrors MaybeClassifyGrpcWebOnH1.
        auto valid_token = [](const std::string& s) {
            for (unsigned char c : s) {
                if (c == '\r' || c == '\n' || c == '\0') return false;
            }
            return true;
        };
        const std::string& p = req.path;
        if (!p.empty() && p[0] == '/') {
            const size_t slash2 = p.find('/', 1);
            if (slash2 != std::string::npos) {
                req.grpc_service_ = p.substr(1, slash2 - 1);
                req.grpc_method_ = p.substr(slash2 + 1);
                // Both parts must be non-empty: "/Svc/" or "//Method" are invalid.
                if (req.grpc_service_.empty() || req.grpc_method_.empty() ||
                    !valid_token(req.grpc_service_) ||
                    !valid_token(req.grpc_method_)) {
                    req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
                    return;
                }
            } else {
                req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
                return;
            }
        } else {
            req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
            return;
        }
    }

    // Method MUST be POST per the gRPC HTTP/2 spec.
    if (req.method != "POST") {
        req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
        return;
    }

    // grpc-timeout parsing (quad-state).
    if (auto it = req.headers.find("grpc-timeout"); it != req.headers.end()) {
        int parsed_ms = 0;
        const ParseGrpcTimeoutResult result =
            ParseGrpcTimeoutMs(it->second, parsed_ms);
        switch (result) {
            case ParseGrpcTimeoutResult::Valid:
                req.grpc_timeout_ms = parsed_ms;
                break;
            case ParseGrpcTimeoutResult::SubMs:
                req.grpc_reject_kind_ = MiddlewareRejectKind::DeadlineExceeded;
                break;
            case ParseGrpcTimeoutResult::Invalid:
                req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
                break;
        }
    }

    // Soft signal: warn-only on missing `te: trailers` (gRPC clients
    // SHOULD send it). Outbound side synthesizes the header regardless.
    if (req.headers.find("te") == req.headers.end()) {
        logging::Get()->debug(
            "gRPC classifier: inbound request missing `te: trailers` path={} "
            "(non-fatal — outbound emits `te: trailers` unconditionally)",
            logging::SanitizePath(req.path));
    }

    // Warn-only on non-streaming request_mode for gRPC routes.
    if (route_opts.request_mode != http::RouteRequestMode::Streaming) {
        logging::Get()->debug(
            "gRPC classifier: route request_mode is not Streaming for gRPC "
            "request path={} — gRPC works best with streaming-mode routes",
            logging::SanitizePath(req.path));
    }
}

ParseGrpcRetryPushbackResult ParseGrpcRetryPushback(
    const std::vector<std::pair<std::string, std::string>>& kv) noexcept {
    ParseGrpcRetryPushbackResult out;
    for (const auto& [k, v] : kv) {
        // Trailer keys are HPACK-lowercased on the wire.
        if (k != "grpc-retry-pushback-ms") continue;

        // gRFC A6 grammar: signed 32-bit integer with no unnecessary
        // leading zeros; empty / negative / unparseable / overflow /
        // leading-zero-prefixed all map to Terminal ("do not retry").
        // The '-' early-reject MUST run BEFORE from_chars to catch
        // "-0" — from_chars would otherwise parse it as numeric 0
        // (Delay/0ms = retry immediately) and silently turn an
        // operator-intended "do not retry" into a permissive retry.
        const char* first = v.data();
        const char* last = v.data() + v.size();
        if (first == last || *first == '-') {
            out.state = ParseGrpcRetryPushbackResult::State::Terminal;
            return out;
        }
        if (*first == '0' && (last - first) > 1) {
            out.state = ParseGrpcRetryPushbackResult::State::Terminal;
            return out;
        }
        int parsed = 0;
        const auto fc = std::from_chars(first, last, parsed);
        if (fc.ec != std::errc{} || fc.ptr != last || parsed < 0) {
            out.state = ParseGrpcRetryPushbackResult::State::Terminal;
            return out;
        }
        out.state = ParseGrpcRetryPushbackResult::State::Delay;
        out.delay_ms = parsed;
        return out;
    }
    return out;  // Absent
}

http::RouteProtocol RouteProtocolFromConfigString(const std::string& s) {
    if (s == "grpc") return http::RouteProtocol::Grpc;
    if (s == "rest") return http::RouteProtocol::Rest;
    if (s != "auto") {
        logging::Get()->warn(
            "RouteProtocolFromConfigString: unknown value '{}', defaulting to Auto", s);
    }
    return http::RouteProtocol::Auto;
}

std::string_view PushbackStateName(
    ParseGrpcRetryPushbackResult::State state) noexcept {
    switch (state) {
        case ParseGrpcRetryPushbackResult::State::Absent:   return "absent";
        case ParseGrpcRetryPushbackResult::State::Terminal: return "terminal";
        case ParseGrpcRetryPushbackResult::State::Delay:    return "delay";
    }
    return "unknown";
}

}  // namespace GRPC_NAMESPACE
