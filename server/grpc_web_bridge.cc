#include "grpc/grpc_web_bridge.h"

#include "base64.h"
#include "grpc/grpc_reject_kind.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_timeout.h"
#include "http/http_status.h"
#include "log/log_utils.h"
#include "log/logger.h"
#include "observability/observability_snapshot.h"

#include <cctype>
#include <charconv>
// <cstdint> provided transitively via common.h

namespace GRPC_NAMESPACE {

namespace {

// Strip leading / trailing ASCII whitespace from a string_view without
// allocating. Used by the media-type parser to tolerate optional spaces
// around the media-range and `+suffix` slice.
std::string_view StripAsciiWs(std::string_view s) noexcept {
    while (!s.empty() &&
           (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() &&
           (s.back()  == ' ' || s.back()  == '\t')) s.remove_suffix(1);
    return s;
}

// Case-insensitive equality check on two byte ranges.
bool EqIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

// Case-insensitive starts-with check.
bool StartsWithCi(std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) return false;
    return EqIgnoreCase(s.substr(0, prefix.size()), prefix);
}

// Validate a gRPC subtype suffix (the part after the '+', NOT including
// the '+' itself). Shared by IsGrpcWebMediaType and IsNativeGrpcMediaType.
// Per RFC 6838 §4.2:
//   restricted-name-first = ALPHA / DIGIT  (must start with alnum)
//   restricted-name-chars = ALPHA / DIGIT / ! # $ & - ^ _ + .
// Rejects empty (bare '+'), non-alnum first char, whitespace, '/', '@', ';',
// and other chars that could bypass the media-type parser.
bool IsValidGrpcSubtypeSuffix(std::string_view suffix_body) noexcept {
    if (suffix_body.empty()) return false;
    // RFC 6838 §4.2: first char must be ALPHA or DIGIT.
    const unsigned char first = static_cast<unsigned char>(suffix_body.front());
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
          (first >= '0' && first <= '9'))) {
        return false;
    }
    for (unsigned char c : suffix_body) {
        const bool ok =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '!' || c == '#' || c == '$' || c == '&' ||
            c == '-' || c == '^' || c == '_' || c == '+' || c == '.';
        if (!ok) return false;
    }
    return true;
}

}  // namespace

// Strict media-type parser for gRPC-Web. Slices the input at the first
// `;` to isolate the media-range, trims ASCII whitespace, then admits
// exactly four shapes (case-insensitive):
//   application/grpc-web                 → binary, suffix = ""
//   application/grpc-web+<token>         → binary, suffix = "+<token>"
//   application/grpc-web-text            → text,   suffix = ""
//   application/grpc-web-text+<token>    → text,   suffix = "+<token>"
//
// Rejects spelling-adjacent media-types (application/grpc-websocket,
// application/grpc-web-extras, application/grpc-web2) so a typo doesn't
// silently route through the bridge.
bool IsGrpcWebMediaType(const std::string& content_type,
                        bool* out_is_text,
                        std::string* out_suffix) noexcept {
    if (content_type.empty()) return false;

    // Isolate the media-range (everything before the first parameter).
    std::string_view view{content_type};
    const auto semi = view.find(';');
    if (semi != std::string_view::npos) view = view.substr(0, semi);
    view = StripAsciiWs(view);
    if (view.empty()) return false;

    static constexpr std::string_view kPrefixText   = "application/grpc-web-text";
    static constexpr std::string_view kPrefixBinary = "application/grpc-web";

    // Text variant: longer prefix; check first so the binary check below
    // doesn't preempt it.
    if (StartsWithCi(view, kPrefixText)) {
        std::string_view tail = view.substr(kPrefixText.size());
        if (tail.empty()) {
            if (out_is_text) *out_is_text = true;
            if (out_suffix) out_suffix->clear();
            return true;
        }
        if (tail.front() == '+') {
            // Bare '+' with no suffix body is rejected. Every byte after
            // '+' must be an RFC 6838 restricted-name-char.
            std::string_view suffix_body = tail.substr(1);
            if (!IsValidGrpcSubtypeSuffix(suffix_body)) return false;
            if (out_is_text) *out_is_text = true;
            if (out_suffix) out_suffix->assign(tail.data(), tail.size());
            return true;
        }
        return false;  // application/grpc-web-text<anything-not-+> rejected
    }
    if (StartsWithCi(view, kPrefixBinary)) {
        std::string_view tail = view.substr(kPrefixBinary.size());
        if (tail.empty()) {
            if (out_is_text) *out_is_text = false;
            if (out_suffix) out_suffix->clear();
            return true;
        }
        if (tail.front() == '+') {
            // Bare '+' with no suffix body is rejected. Every byte after
            // '+' must be an RFC 6838 restricted-name-char.
            std::string_view suffix_body = tail.substr(1);
            if (!IsValidGrpcSubtypeSuffix(suffix_body)) return false;
            if (out_is_text) *out_is_text = false;
            if (out_suffix) out_suffix->assign(tail.data(), tail.size());
            return true;
        }
        return false;  // application/grpc-web<anything-not-+>
    }
    return false;
}

// Strict media-type parser for native gRPC (application/grpc[+suffix]).
// Admits exactly two shapes (case-insensitive):
//   application/grpc            → bare native gRPC
//   application/grpc+<token>    → structured-suffix variant (proto, json, …)
//
// Critically rejects anything where the characters immediately following
// "application/grpc" are not '+', ';', or ASCII whitespace. This prevents
// spelling-adjacent neighbours like application/grpc-websocket,
// application/grpc-web, application/grpc2, application/grpcfoo from being
// silently admitted as native gRPC under protocol=auto.
bool IsNativeGrpcMediaType(const std::string& content_type) noexcept {
    if (content_type.empty()) return false;
    std::string_view view{content_type};
    const auto semi = view.find(';');
    if (semi != std::string_view::npos) view = view.substr(0, semi);
    view = StripAsciiWs(view);
    if (view.empty()) return false;

    static constexpr std::string_view kPrefix = "application/grpc";
    if (!StartsWithCi(view, kPrefix)) return false;
    std::string_view tail = view.substr(kPrefix.size());

    if (tail.empty()) return true;  // bare "application/grpc"
    // Only '+' is a valid continuation — anything else (including '-') rejects.
    if (tail.front() != '+') return false;
    // Bare '+' with no suffix body is rejected.
    const std::string_view suffix_body = tail.substr(1);
    return IsValidGrpcSubtypeSuffix(suffix_body);
}

// H1 gRPC-Web classifier. Gated strictly to gRPC-Web — H1 carriers of
// raw application/grpc are not classified (gRPC requires HTTP/2 per
// PROTOCOL-HTTP2 §3.2). Only fires when (a) route.grpc_web_enabled, AND
// (b) route.protocol != Rest, AND (c) content-type matches the strict
// IsGrpcWebMediaType parser. On a match: sets is_grpc_web_ /
// is_grpc_web_text_ / grpc_web_suffix_, ALSO sets is_grpc_=true BEFORE
// any path/method/timeout validation, so that reject paths emit proper
// gRPC-Web trailer frames. Parses :path into grpc_service_ / grpc_method_,
// checks POST + grpc-timeout grammar (writing grpc_reject_kind_ on
// violations). Consumers MUST check grpc_reject_kind_ first.
// The dispatch-lambda-top HandleClassifierReject site consumes
// grpc_reject_kind_ before any async-proxy / middleware branch runs.
void MaybeClassifyGrpcWebOnH1(HttpRequest& req,
                              const http::RouteOptions& route_opts) {
    if (req.http_major != 1) return;
    if (!route_opts.grpc_web_enabled) return;
    if (route_opts.protocol == http::RouteProtocol::Rest) return;

    static const std::string kEmpty;
    const auto ct_it = req.headers.find("content-type");
    const std::string& ct = (ct_it != req.headers.end()) ? ct_it->second : kEmpty;
    bool is_text = false;
    std::string suffix;
    if (!IsGrpcWebMediaType(ct, &is_text, &suffix)) return;

    // Parse `:path` into service / method. Format mirrors PROTOCOL-WEB
    // (which inherits from PROTOCOL-HTTP2): /Service/Method.
    // A path that lacks a second slash (e.g. "/" or "/Service") is malformed
    // per the gRPC-Web spec — reject with INVALID_ARGUMENT immediately.
    // Validate that service and method tokens contain no CR/LF/NUL: path
    // values on H1 are parsed by llhttp which tolerates bare CR/LF in
    // header lines under permissive settings; a crafted path could inject
    // extra headers into a forwarded H1 upstream request via grpc_service_ /
    // grpc_method_ fields used in log formatting or upstream header writes.
    //
    // Stamp the classification flags BEFORE validation so that a rejected
    // request still carries is_grpc_web_=true. HandleClassifierReject and
    // RewriteTrailersOnlyForGrpcWeb both key on is_grpc_web_ to decide
    // whether to emit a gRPC-Web trailer frame on reject — setting it only
    // after validation passes causes rejected requests to leak raw HTTP
    // responses to browser gRPC-Web clients that cannot parse them.
    // Consumers MUST check grpc_reject_kind_ first before forwarding.
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = is_text;
    req.grpc_web_suffix_ = suffix;  // copy; suffix still consumed below
    req.is_grpc_ = true;

    static const auto IsValidGrpcPathToken = [](const std::string& s) {
        for (unsigned char c : s) {
            if (c == '\r' || c == '\n' || c == '\0') return false;
        }
        return true;
    };
    if (!req.path.empty() && req.path[0] == '/') {
        const size_t slash2 = req.path.find('/', 1);
        if (slash2 != std::string::npos) {
            req.grpc_service_ = req.path.substr(1, slash2 - 1);
            req.grpc_method_ = req.path.substr(slash2 + 1);
            // Both parts must be non-empty: "/Svc/" or "//Method" are invalid.
            if (req.grpc_service_.empty() || req.grpc_method_.empty() ||
                !IsValidGrpcPathToken(req.grpc_service_) ||
                !IsValidGrpcPathToken(req.grpc_method_)) {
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

    if (req.method != "POST") {
        req.grpc_reject_kind_ = MiddlewareRejectKind::InvalidArgument;
        return;
    }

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

    logging::Get()->debug(
        "gRPC-Web classifier (H1): admitted path={} text_mode={} suffix={}",
        logging::SanitizePath(req.path), is_text, req.grpc_web_suffix_);
}

std::string ComputeClientFacingContentType(bool is_text,
                                            const std::string& suffix) {
    std::string out = is_text ? "application/grpc-web-text"
                              : "application/grpc-web";
    if (!suffix.empty()) {
        // suffix is captured by the classifier WITH the leading '+';
        // assume well-formed (parser enforced).
        out += suffix;
    }
    return out;
}

namespace {

// Lowercase ASCII helper for trailer-name normalisation. Always allocates
// a new string sized to the input; callers on hot paths should consider
// case-insensitive compare instead of repeated conversion.
std::string AsciiToLower(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

// Sanitise a non-bin trailer value for ASCII serialization.
// Strips CR, LF, and NUL bytes to prevent trailer-frame grammar corruption
// (a rogue \r\n in grpc-message would inject a fake trailer-frame line).
// Non-bin, non-grpc-message values go through this path.
std::string StripControlChars(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c != '\r' && c != '\n' && c != '\0') {
            out += static_cast<char>(c);
        }
    }
    return out;
}

// Serialise trailers into the gRPC-Web ASCII payload:
//   "name1: value1\r\nname2: value2"   (NO trailing CRLF)
// Lowercases names per PROTOCOL-WEB §2 / HTTP/2 HPACK convention.
//
// CONTRACT: every value arriving here is in wire form — callers are
// responsible for pre-encoding BEFORE passing to this function:
//
//   -bin values (grpc-status-details-bin, etc.):
//     Per gRPC §2.2, binary metadata travels as base64 on the H2 wire.
//     The proxy path stores upstream trailer values verbatim from the
//     HPACK wire (already base64). Synthesis sites (MakeGrpcWebErrorResponse,
//     MakeTrailersOnlyResponse, EnsureGrpcResponseTrailers) currently never
//     emit -bin trailers — only grpc-status and grpc-message. If a future
//     synthesis site adds a -bin trailer it MUST pre-encode the raw binary
//     with EncodeNoNewline before passing it here.
//
//   grpc-message:
//     MUST be pre-percent-encoded by all callers (PercentEncodeGrpcMessage).
//     This function does NOT re-encode — doing so would produce double-
//     encoding (%XX → %25XX).
//
//   All other non-bin values:
//     CR/LF/NUL stripped to prevent trailer-frame grammar injection.
//
// This serializer applies NO encoding transformation beyond the defensive
// StripControlChars sweep. Base64 alphabet and percent-encoded values do
// not contain CR/LF/NUL, so the strip is a safe no-op for legitimate wire
// values and blocks injected-hop-supplied control chars.
std::string SerializeTrailerPayload(
    const std::vector<std::pair<std::string, std::string>>& trailers) {
    std::string payload;
    bool first = true;
    for (const auto& [k, v] : trailers) {
        if (!first) payload += "\r\n";
        first = false;
        // Strip control characters from names too: a misbehaving upstream with
        // CR/LF in a trailer name could inject extra trailer lines.
        const std::string lower_name = StripControlChars(AsciiToLower(k));
        payload += lower_name;
        payload += ": ";
        // Forward the value verbatim with CR/LF/NUL stripped to prevent
        // trailer-frame grammar injection. -bin suffix values carry
        // base64-encoded binary metadata; they must not be re-encoded
        // (that would corrupt the '=' padding bytes).
        payload += StripControlChars(v);
    }
    return payload;
}

// Wire-format the trailer payload with the 5-byte header (flag 0x80 +
// 4-byte BE length). Returns the raw bytes (NOT base64-encoded).
std::string FrameTrailerPayload(const std::string& payload) {
    const uint32_t len = static_cast<uint32_t>(payload.size());
    std::string framed;
    framed.reserve(5 + payload.size());
    framed += static_cast<char>(0x80);
    framed += static_cast<char>((len >> 24) & 0xFF);
    framed += static_cast<char>((len >> 16) & 0xFF);
    framed += static_cast<char>((len >> 8) & 0xFF);
    framed += static_cast<char>(len & 0xFF);
    framed += payload;
    return framed;
}

}  // namespace

std::string BuildTrailerFrame(
    const std::vector<std::pair<std::string, std::string>>& trailers,
    bool text_mode) {
    const std::string payload = SerializeTrailerPayload(trailers);
    const std::string framed = FrameTrailerPayload(payload);
    if (!text_mode) return framed;
    return UTIL_NAMESPACE::EncodeNoNewline(framed);
}

GrpcWebBridge::GrpcWebBridge(Mode mode, std::string client_suffix)
    : mode_(mode), client_suffix_(std::move(client_suffix)) {}

bool GrpcWebBridge::DecodeBufferedTextBody(std::string& body,
                                            std::string* err_out) {
    if (body.empty()) return true;
    std::string decoded;
    // Use multi-segment decoder: PROTOCOL-WEB.md permits a buffered text-mode
    // body to contain multiple independently-padded base64 segments
    // (e.g. a flush of "AAAA" followed by a final segment "BBBB==").
    // DecodeStandard would reject mid-stream '=' padding; multi-segment
    // decodes each segment independently and concatenates the outputs.
    if (!UTIL_NAMESPACE::DecodeStandardMultiSegment(body, &decoded)) {
        if (err_out) *err_out = "grpc_web_base64_decode_failed";
        return false;
    }
    body = std::move(decoded);
    return true;
}

std::string GrpcWebBridge::TranslateOutboundData(const char* data,
                                                  size_t len) {
    // Defensive: nullptr+len>0 is UB for std::string(data, len) and
    // EncodeNoNewline. Mirror the guard pattern in base64.cc::EncodeNoNewline.
    if (len == 0 || data == nullptr) return std::string();
    if (mode_ == Mode::Binary) {
        // Caller copies as needed; we don't allocate here unnecessarily.
        return std::string(data, len);
    }
    // Text mode: merge new bytes with leftover residue, encode the
    // largest 3-byte-aligned prefix, carry forward the tail.
    std::string combined;
    combined.reserve(partial_outbound_buffer_.size() + len);
    combined.append(partial_outbound_buffer_);
    combined.append(data, len);
    const size_t aligned = (combined.size() / 3) * 3;
    std::string encoded;
    if (aligned > 0) {
        encoded = UTIL_NAMESPACE::EncodeNoNewline(combined.data(), aligned);
    }
    partial_outbound_buffer_.assign(combined, aligned, combined.size() - aligned);
    return encoded;
}

std::string GrpcWebBridge::FlushAndBuildTrailerFrame(
    const std::vector<std::pair<std::string, std::string>>& trailers) {
    if (mode_ == Mode::Binary) {
        return BuildTrailerFrame(trailers, /*text_mode=*/false);
    }
    // Text mode: concatenate the raw-byte residue with the raw trailer frame
    // and encode ONCE. Encoding the residue and trailer-frame as two
    // independent segments would produce mid-stream '=' padding when the
    // residue length is not a multiple of 3, which strict single-pass
    // decoders (browser atob(), Buffer.from('base64')) truncate at the
    // first '=' — dropping the trailer frame entirely. A single encode
    // guarantees padding appears only at the very end, compatible with
    // every conforming base64 decoder.
    const std::string raw_trailer = BuildTrailerFrame(trailers, /*text_mode=*/false);
    std::string combined;
    combined.reserve(partial_outbound_buffer_.size() + raw_trailer.size());
    combined += partial_outbound_buffer_;
    combined += raw_trailer;
    partial_outbound_buffer_.clear();
    return UTIL_NAMESPACE::EncodeNoNewline(combined.data(), combined.size());
}

namespace {

// Helper for the rewrite path: drop existing content-type / content-
// length headers (set/replaced by the gRPC-Web emission), then append
// the gRPC-Web content-type. Mirrors the strip-then-set discipline
// used elsewhere in the codebase to avoid duplicate headers.
void SetGrpcWebContentTypeHeader(HttpResponse& resp,
                                  const HttpRequest& req) {
    const std::string ct = ComputeClientFacingContentType(
        req.is_grpc_web_text_, req.grpc_web_suffix_);
    resp.RemoveHeader("content-type");
    resp.AppendHeader("Content-Type", ct);
}

}  // namespace

// Rewrites a Trailers-Only gRPC response to a gRPC-Web in-stream
// trailer frame. The function has two lookup paths for the grpc-status /
// grpc-message payload:
//
//   1. Trailer vector (priority): MakeTrailersOnlyResponse puts the
//      status in GetTrailers() — use this when non-empty.
//   2. Header-map scan (fallback): some callers (e.g. direct handler
//      responses) put grpc-status directly in the response headers.
//      The scan is case-insensitive so "grpc-Status" is also found.
//
// A fresh GrpcWebBridge is constructed here rather than reusing the
// per-request bridge on ProxyTransaction. Trailers-Only paths always
// produce a single trailer frame with no interleaved body, so the
// bridge has no residue from previous sends and no base64 encode/decode
// state to preserve — constructing a fresh instance is safe and avoids
// the need to pass the per-request bridge through every emission site
// (FinalizeIfSnapshot centralization, H2 direct-response, H1 async).
void RewriteTrailersOnlyForGrpcWeb(const HttpRequest& req, HttpResponse& resp) {
    if (!req.is_grpc_web_) return;
    if (resp.IsGrpcWebRewritten()) return;  // defense-in-depth
    if (!resp.IsTrailersOnly()) return;     // primary idempotency gate

    const bool text_mode = req.is_grpc_web_text_;
    // Priority 1: trailer vector — set by MakeTrailersOnlyResponse.
    std::vector<std::pair<std::string, std::string>> trailers =
        resp.GetTrailers();
    if (trailers.empty()) {
        // Priority 2: header-map scan — direct handler responses put
        // grpc-status in the header map instead of the trailer vector.
        // Case-insensitive: copy values verbatim; missing → defaults.
        for (const auto& [k, v] : resp.GetHeaders()) {
            const std::string lo = AsciiToLower(k);
            if (lo == "grpc-status" || lo == "grpc-message" ||
                lo == "grpc-status-details-bin") {
                trailers.emplace_back(lo, v);
            }
        }
    }
    // Both lookup paths produced empty trailers — synthesize UNKNOWN so the
    // client receives a valid grpc-status rather than a 5-byte empty frame
    // (0x80 00 00 00 00) that conveys no outcome. Mirrors the UNKNOWN default
    // in ProxyTransaction::EnsureGrpcResponseTrailers for the same scenario.
    if (trailers.empty()) {
        logging::Get()->error(
            "gRPC-Web rewrite: Trailers-Only response carries no grpc-status — "
            "synthesizing UNKNOWN for wire framing");
        trailers.emplace_back("grpc-status",
            std::to_string(GrpcStatus::UNKNOWN));
        trailers.emplace_back("grpc-message",
            PercentEncodeGrpcMessage(GrpcStatusName(GrpcStatus::UNKNOWN)));
        if (req.obs_snapshot) {
            req.obs_snapshot->set_grpc_response_status(GrpcStatus::UNKNOWN);
        }
    } else {
        // Priority-1 or priority-2 path found trailers. Publish grpc-status to
        // the observability snapshot so the SERVER span and metrics carry the
        // correct rpc.response.status_code. Without this, direct-handler
        // responses returning a successful Trailers-Only OK export __missing__.
        for (const auto& [k, v] : trailers) {
            const std::string lo = AsciiToLower(k);
            if (lo == "grpc-status") {
                int code = -1;
                const char* first = v.data();
                const char* last  = v.data() + v.size();
                auto fc = std::from_chars(first, last, code);
                if (fc.ec == std::errc{} && fc.ptr == last && code >= 0) {
                    if (req.obs_snapshot) {
                        req.obs_snapshot->set_grpc_response_status(code);
                    }
                }
                break;
            }
        }
    }
    GrpcWebBridge bridge(text_mode ? GrpcWebBridge::Mode::Text
                                   : GrpcWebBridge::Mode::Binary,
                         req.grpc_web_suffix_);
    std::string body = bridge.FlushAndBuildTrailerFrame(trailers);
    resp.Body(std::move(body));
    // Strip grpc-status / grpc-message / etc. from the HEADERS map — on
    // the gRPC-Web wire they belong in the body frame, not the
    // response headers. Leaving them duplicated would confuse clients.
    resp.RemoveHeader("grpc-status");
    resp.RemoveHeader("grpc-message");
    resp.RemoveHeader("grpc-status-details-bin");
    SetGrpcWebContentTypeHeader(resp, req);
    resp.ClearPreservedContentLength();   // codec computes from new body size
    resp.ClearTrailerState();             // strips IsTrailersOnly + trailers
    resp.MarkGrpcWebRewritten();
    resp.Status(HttpStatus::OK);  // gRPC-Web carrier MUST be HTTP 200; error lives in the in-body trailer frame
    logging::Get()->debug(
        "gRPC-Web rewrite: Trailers-Only → in-stream trailer frame "
        "(text_mode={}, body_size={})",
        text_mode, resp.GetBody().size());
}

HttpResponse MakeGrpcWebErrorResponse(const HttpRequest& req,
                                       int grpc_status,
                                       const std::string& grpc_message) {
    HttpResponse resp;
    resp.Status(HttpStatus::OK);  // gRPC-Web pushes status into the trailer
    SetGrpcWebContentTypeHeader(resp, req);
    GrpcWebBridge bridge(req.is_grpc_web_text_ ? GrpcWebBridge::Mode::Text
                                                : GrpcWebBridge::Mode::Binary,
                         req.grpc_web_suffix_);
    // Pre-encode grpc-message: SerializeTrailerPayload no longer re-encodes,
    // so all callers that synthesize raw text must percent-encode before
    // passing to the trailers vector.
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", std::to_string(grpc_status)},
        {"grpc-message", PercentEncodeGrpcMessage(grpc_message)},
    };
    resp.Body(bridge.FlushAndBuildTrailerFrame(trailers));
    resp.MarkGrpcWebRewritten();
    // Defense-in-depth snapshot publish — mirrors SynthesizeMiddlewareReject.
    // Callers historically had to write this themselves; doing it here
    // guarantees rpc.response.status_code never reports __missing__ for any
    // gRPC-Web synthesized error response, regardless of caller discipline.
    if (req.obs_snapshot) {
        req.obs_snapshot->set_grpc_response_status(grpc_status);
    }
    return resp;
}

}  // namespace GRPC_NAMESPACE
