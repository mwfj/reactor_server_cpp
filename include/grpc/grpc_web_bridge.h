#pragma once

#include "common.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/route_options.h"

namespace GRPC_NAMESPACE {

// Inbound media-type predicate for the gRPC-Web classifier. Accepts the
// canonical `application/grpc-web` and `application/grpc-web-text`
// media-ranges, optionally with a `+suffix` (proto / json / vendor /
// thrift). Slices the input at the first `;` to ignore parameters and
// lowercases for case-insensitive comparison. Rejects neighbors that
// share a prefix but are not gRPC-Web (e.g. application/grpc-websocket).
//
// When the input matches:
//   - out_is_text is set to true for application/grpc-web-text*, else false.
//   - out_suffix receives the substring starting at '+' (e.g. "+proto",
//     "+json"), or empty when the bare media-range was supplied. The
//     caller echoes this on the response content-type so the wire
//     variant the client sent round-trips back.
//
// Returns true on match, false otherwise. The two out parameters are
// untouched on a false return.
bool IsGrpcWebMediaType(const std::string& content_type,
                        bool* out_is_text,
                        std::string* out_suffix) noexcept;

// Strict media-type parser for native gRPC. Admits only:
//   application/grpc            → bare native gRPC
//   application/grpc+<token>    → structured-suffix variant (proto, json, …)
// Rejects spelling-adjacent neighbours (application/grpc-websocket,
// application/grpc-web, application/grpc2, application/grpcfoo). Used by
// ClassifyRequest to replace the loose StartsWithCi check that was admitting
// invalid media types as native gRPC under protocol=auto.
bool IsNativeGrpcMediaType(const std::string& content_type) noexcept;

// H1-side gRPC-Web classifier. Fires from HttpConnectionHandler's
// SetHeadersCompleteCallback AFTER route options are resolved. When the
// route admits gRPC-Web (route_opts.grpc_web_enabled && protocol !=
// Rest) AND the content-type matches IsGrpcWebMediaType, sets
// req.is_grpc_web_ (+ is_grpc_web_text_, + grpc_web_suffix_) AND
// req.is_grpc_ = true so every gRPC surface (Trailers-Only
// synthesis, deadline enforcement, OTel rpc.*, retry) keys off is_grpc_
// unchanged. Also runs the gRPC grpc_service_ / grpc_method_ /
// grpc-timeout parse so the dispatcher's classifier-reject check has
// the same fields populated on H1 as it does on H2.
//
// gRPC-Web-only: raw application/grpc on H1 is not classified by this
// hook (gRPC requires HTTP/2 per PROTOCOL-HTTP2 §3.2).
void MaybeClassifyGrpcWebOnH1(HttpRequest& req,
                              const http::RouteOptions& route_opts);

// Converts a Trailers-Only HttpResponse into the gRPC-Web in-stream
// trailer-frame shape (0x80 + 4-byte BE length + ASCII lowercase header
// lines, NO trailing CRLF). When the response is not Trailers-Only, the
// request is not gRPC-Web, or the response was already rewritten
// (IsGrpcWebRewritten()), this is a no-op.
//
// On a successful rewrite:
//   - the response body is replaced with the trailer-frame bytes
//     (text-mode wraps via base64),
//   - response_trailers_ are cleared via ClearTrailerState() so no
//     separate H2 trailer HEADERS frame is emitted,
//   - the response is marked via MarkGrpcWebRewritten() for the
//     defense-in-depth idempotency gate,
//   - Content-Length is recomputed by the codec from the new body size.
void RewriteTrailersOnlyForGrpcWeb(const HttpRequest& req, HttpResponse& resp);

// Inline predicate over the bridge-decoder-emitted abort reasons. The
// streaming consumer ABORTED sites use this to switch the upstream
// failure path to breaker-neutral: the upstream did nothing wrong when
// the bridge rejects a client-shaped malformed body. Returns true ONLY
// for the two strings the decorator's Read path may emit.
inline bool IsGrpcWebBridgeDecodeFailureReason(
    const std::string& reason) noexcept {
    return reason == "grpc_web_truncated_base64_body" ||
           reason == "grpc_web_base64_decode_failed";
}

// Compute the response content-type the client sees on a gRPC-Web
// response. The bridge mirrors the REQUEST wire mode back: text in /
// text out, binary in / binary out. The optional client suffix (e.g.
// "+proto", "+json") is preserved so a client that sent
// application/grpc-web-text+proto sees the same suffix back. Accept-
// header negotiation is intentionally not honored (see Compatibility
// limitations in docs/grpc.md).
//
// Returns "application/grpc-web" or "application/grpc-web-text" (with
// optional suffix). Always non-empty when the caller passed a request
// classified as gRPC-Web.
std::string ComputeClientFacingContentType(bool is_text,
                                            const std::string& suffix);

// Build the gRPC-Web in-stream trailer-frame bytes from a key/value
// pair vector. Wire format: 0x80 flag byte + 4-byte BE length + ASCII
// payload (lowercase `name: value\r\n` per line, NO trailing CRLF
// after the final line). When `text_mode` is true, the returned bytes
// are base64-encoded as a single segment (the bridge's outbound
// residue is flushed separately by FlushAndBuildTrailerFrame). Empty
// trailers still produce a valid 5-byte header + zero-length payload.
std::string BuildTrailerFrame(
    const std::vector<std::pair<std::string, std::string>>& trailers,
    bool text_mode);

// Build a Trailers-Only-shaped gRPC-Web error response where the
// trailer-frame IS the entire response body. Used by the buffered
// cap-overrun fork in ProxyTransaction::BuildClientResponse: when the
// post-bridge body would exceed MAX_RESPONSE_BODY_SIZE, fall back to a
// deterministic empty-body INTERNAL response carrying only the
// trailer-frame so the client still sees a clean gRPC terminal.
// Caller MUST write the obs_snapshot grpc-status BEFORE invoking this
// factory.
//
// Response shape: :status 200, content-type via
// ComputeClientFacingContentType, body = (base64-encoded for text
// mode) trailer-frame with the supplied grpc_status + grpc_message.
// Marks the response via MarkGrpcWebRewritten so re-entrancy through
// the wrap rollout is a no-op.
HttpResponse MakeGrpcWebErrorResponse(const HttpRequest& req,
                                       int grpc_status,
                                       const std::string& grpc_message);

// Per-request bridge state. Owned by ProxyTransaction when the request
// is classified as gRPC-Web (req.is_grpc_web_=true). Holds the text-
// mode outbound residue buffer + tracks the wire variant. The bridge
// is single-threaded by construction — it lives on the txn's
// dispatcher and is consumed exclusively from there.
class GrpcWebBridge {
public:
    enum class Mode { Binary, Text };

    explicit GrpcWebBridge(Mode mode, std::string client_suffix);

    Mode mode() const noexcept { return mode_; }
    bool is_text() const noexcept { return mode_ == Mode::Text; }
    const std::string& client_suffix() const noexcept { return client_suffix_; }

    // Decode `body` IN-PLACE for buffered text-mode inbound. Returns
    // false on malformed base64 input (caller surfaces the error via
    // LocalAbortAndDeliver(RESULT_PARSE_ERROR, INTERNAL, ...)).
    // Binary-mode buffered requests do NOT need decoding — caller skips
    // this method entirely on Mode::Binary.
    bool DecodeBufferedTextBody(std::string& body, std::string* err_out);

    // Translate one chunk of outbound body bytes for downstream emit.
    // Binary mode: returns the input verbatim (no allocation cost
    // beyond the std::string copy semantics).
    // Text mode: appends `data` to an internal residue buffer (which
    // already holds 0-2 bytes from the previous flush); base64-encodes
    // the largest 3-byte-aligned prefix; carries over the remaining
    // 0-2 bytes as new residue. Returns the base64-encoded prefix
    // (may be empty when the input is shorter than the residue gap).
    //
    // Caller is responsible for flushing the residue at terminal time
    // via FlushAndBuildTrailerFrame.
    std::string TranslateOutboundData(const char* data, size_t len);

    // Terminal-emission helper used by every gRPC-Web response path
    // (streaming OnResponseComplete fork, post-commit
    // EmitGrpcTrailersOrAbort fork, buffered BuildClientResponse fork).
    //
    // Text mode: concatenates any pending outbound residue with the raw
    // trailer-frame bytes and base64-encodes the WHOLE concatenation as
    // a SINGLE segment (one trailing padding run at most). Two-segment
    // encoding would place `=` padding mid-stream, which strict single-
    // pass decoders (e.g. browser `atob`, `Buffer.from(_, 'base64')`)
    // truncate at — dropping the trailer frame.
    //
    // Binary mode: returns BuildTrailerFrame(trailers, false) directly.
    std::string FlushAndBuildTrailerFrame(
        const std::vector<std::pair<std::string, std::string>>& trailers);

    // Discard any partial_outbound_buffer_ residue accumulated from prior
    // TranslateOutboundData calls. Called by ProxyTransaction::
    // ResetForRetryAttempt so that a retry attempt does not prepend stale
    // text-mode base64 residue from the previous attempt onto fresh upstream
    // body bytes, which would corrupt the retried gRPC frame on the wire.
    //
    // mode_ and client_suffix_ are invariants of the request and are NOT
    // reset — they are set once from the classified HttpRequest and remain
    // valid across all retry attempts.
    void Reset() noexcept { partial_outbound_buffer_.clear(); }

private:
    Mode mode_;
    std::string client_suffix_;
    // Text-mode outbound residue: 0-2 bytes that did not fill a
    // complete 3-byte base64 group on the previous TranslateOutboundData
    // call. Flushed with padding by FlushAndBuildTrailerFrame.
    std::string partial_outbound_buffer_;
};

}  // namespace GRPC_NAMESPACE
