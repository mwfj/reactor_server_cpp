#include "grpc/grpc_synthesis.h"

#include "grpc/grpc_status.h"
#include "grpc/grpc_timeout.h"
#include "http/http_status.h"
#include "log/logger.h"
#include "observability/observability_snapshot.h"
#include <charconv>

namespace GRPC_NAMESPACE {

namespace {

constexpr char kHexUpper[] = "0123456789ABCDEF";

bool IsAsciiPrintableExceptPercent(unsigned char b) noexcept {
    return b >= 0x20 && b <= 0x7E && b != 0x25;
}

bool StartsWithCi(std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(s[i]);
        const unsigned char b = static_cast<unsigned char>(prefix[i]);
        const unsigned char la = (a >= 'A' && a <= 'Z') ? a + 32 : a;
        const unsigned char lb = (b >= 'A' && b <= 'Z') ? b + 32 : b;
        if (la != lb) return false;
    }
    return true;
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

HttpResponse MakeTrailersOnlyResponse(int grpc_status,
                                      std::string_view grpc_message) {
    HttpResponse resp;
    resp.Status(HttpStatus::OK)
        .Header("content-type", "application/grpc")
        .Header("grpc-status", std::to_string(grpc_status))
        .Header("grpc-message", PercentEncodeGrpcMessage(grpc_message))
        .MarkTrailersOnly();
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
    }
    return GrpcStatus::UNKNOWN;
}

bool HandleClassifierReject(const HttpRequest& req, HttpResponse& resp) {
    if (!req.grpc_reject_kind_) return false;
    const int grpc_status = MapMiddlewareRejectToGrpcStatus(*req.grpc_reject_kind_);
    resp = MakeTrailersOnlyResponse(grpc_status, GrpcStatusName(grpc_status));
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
        case HttpStatus::INTERNAL_SERVER_ERROR: kind = MiddlewareRejectKind::InternalError;      break;
        case HttpStatus::BAD_GATEWAY:           kind = MiddlewareRejectKind::BadGateway;         break;
        case HttpStatus::SERVICE_UNAVAILABLE:   kind = MiddlewareRejectKind::ServiceUnavailable; break;
        case HttpStatus::GATEWAY_TIMEOUT:       kind = MiddlewareRejectKind::GatewayTimeout;     break;
        default:
            // 2xx (success), 1xx (interim), 3xx (rare for gRPC),
            // unrecognized 4xx/5xx (e.g. 408, 412) — pass through.
            return false;
    }
    return SynthesizeMiddlewareReject(req, resp, kind);
}

bool SynthesizeMiddlewareReject(const HttpRequest& req,
                                HttpResponse& resp,
                                MiddlewareRejectKind kind) {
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

    resp = MakeTrailersOnlyResponse(grpc_status, message_default);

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
    const bool is_grpc_web = StartsWithCi(ct, "application/grpc-web");
    const bool is_grpc_by_ct = StartsWithCi(ct, "application/grpc") && !is_grpc_web;

    bool grpc_by_route = (route_opts.protocol == http::RouteProtocol::Grpc);
    bool grpc_by_ct_auto =
        (route_opts.protocol == http::RouteProtocol::Auto) && is_grpc_by_ct;

    req.is_grpc_ = grpc_by_route || grpc_by_ct_auto;
    if (!req.is_grpc_) return;

    // Parse `:path` into service / method. Format is "/Service/Method"
    // (per PROTOCOL-HTTP2.md). The path is set by the HTTP/2 parser
    // verbatim; we extract the first two '/'-separated segments. A
    // malformed path leaves the fields empty — the upstream surfaces the
    // protocol error if it reaches dispatch.
    {
        const std::string& p = req.path;
        if (!p.empty() && p[0] == '/') {
            const size_t slash2 = p.find('/', 1);
            if (slash2 != std::string::npos) {
                req.grpc_service_ = p.substr(1, slash2 - 1);
                req.grpc_method_ = p.substr(slash2 + 1);
            }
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
            req.path);
    }

    // Warn-only on non-streaming request_mode for gRPC routes.
    if (route_opts.request_mode != http::RouteRequestMode::Streaming) {
        logging::Get()->debug(
            "gRPC classifier: route request_mode is not Streaming for gRPC "
            "request path={} — gRPC works best with streaming-mode routes",
            req.path);
    }
}

ParseGrpcRetryPushbackResult ParseGrpcRetryPushback(
    const std::vector<std::pair<std::string, std::string>>& kv) noexcept {
    ParseGrpcRetryPushbackResult out;
    for (const auto& [k, v] : kv) {
        // Trailer keys are HPACK-lowercased on the wire.
        if (k != "grpc-retry-pushback-ms") continue;

        // gRFC A6 grammar: signed 32-bit integer with no unnecessary
        // leading zeros. Empty / sign-prefixed / leading-zero-prefixed
        // / unparseable / overflow all map to Terminal ("do not retry").
        //
        // Sign prefix: any '-' means Terminal — the spec says negative
        // values are Terminal, and "-0" (textually negative zero)
        // signals operator intent of "do not retry" even though it
        // would parse numerically to zero. Symmetric with the
        // leading-zero gate that catches "-00" / "-05".
        //
        // Leading zeros: "00050" would be silently accepted by
        // from_chars as 50, turning a non-conforming pushback into a
        // permissive retry. Exactly "0" is valid (zero-length retry);
        // "0" followed by more digits is not.
        const char* first = v.data();
        const char* last = v.data() + v.size();
        // The '-' early-reject MUST run BEFORE from_chars below — it
        // catches "-0", which from_chars would otherwise parse to
        // numeric 0 (State::Delay/0ms = retry immediately) and silently
        // turn an operator-intended "do not retry" into a permissive
        // retry. The leading-zero gate at the next line handles "-00"
        // and "-05" via from_chars's sign handling but does NOT catch
        // bare "-0". Keep this early-return as the canonical
        // sign-prefix rejection; do not drop it in a refactor that
        // delegates sign handling to from_chars.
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
        // `from_chars` rejects '+' prefix, whitespace, trailing junk,
        // and overflow. The negative-result check would be dead now
        // (sign prefix already rejected) — kept as defense-in-depth
        // for the unsigned-cast contract.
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
