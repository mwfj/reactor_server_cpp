#pragma once

#include "common.h"
#include "grpc/grpc_reject_kind.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/route_options.h"

namespace GRPC_NAMESPACE {

// Inbound classifier — runs at HEADERS-complete, AFTER
// HttpRouter::ResolveOptionsAtHeaders and BEFORE middleware dispatch.
//
// Sets req.is_grpc_ when (a) http_major == 2, AND (b) either the route
// is declared `protocol: "grpc"` OR (route is `Auto` AND content-type
// starts with "application/grpc" and NOT "application/grpc-web").
//
// When req.is_grpc_ is true:
//   - parses grpc-timeout via the quad-state ParseGrpcTimeoutMs; populates
//     req.grpc_timeout_ms on Valid, sets req.grpc_reject_kind_ on
//     Invalid/SubMs;
//   - validates :method == POST; non-POST sets
//     req.grpc_reject_kind_ = InvalidArgument;
//   - extracts service_name + method_name from `:path` (between the
//     first and second '/', and after the second '/' respectively).
//
// Does NOT short-circuit by itself — dispatch consumes
// req.grpc_reject_kind_ to call SynthesizeMiddlewareReject and skip
// middleware. Cost: ~one map lookup + a starts-with check + a path
// scan — sub-microsecond.
void ClassifyRequest(HttpRequest& req, const http::RouteOptions& route_opts);

// Convert a validated config string ("auto"/"grpc"/"rest") to the
// per-route RouteProtocol enum. Caller is expected to pass strings the
// ConfigLoader has already validated — invalid input defaults to Auto
// with a warn log.
http::RouteProtocol RouteProtocolFromConfigString(const std::string& s);


// Build a Trailers-Only response: a single HEADERS frame with END_STREAM
// carrying `:status 200` plus `grpc-status` and `grpc-message`. The
// emission site (Http2Session::SubmitResponse with data_source=nullptr
// and no trailers vector) produces the single HEADERS-with-END_STREAM
// frame automatically — no new emission code needed. The
// `IsTrailersOnly()` marker is a caller-intent hint only.
//
// `grpc_message` is percent-encoded per PROTOCOL-HTTP2.md:
//   if (0x20 <= b <= 0x7E) && (b != 0x25):  emit literally
//   else:                                    emit '%' followed by two
//                                            uppercase hex digits.
// Note: '%' (0x25) MUST be encoded as `%25` so the receiver can reverse
// the operation losslessly.
HttpResponse MakeTrailersOnlyResponse(int grpc_status,
                                      std::string_view grpc_message);

// Mutates `resp` in-place to a Trailers-Only gRPC error response.
// Unlike MakeTrailersOnlyResponse (which returns a fresh response),
// this PRESERVES any caller-stamped non-gRPC headers on `resp`
// (e.g. Connection: close, CORS, auth-debug headers). The
// content-type, grpc-status, and grpc-message headers are
// set/replaced (set-semantics via Header()), and IsTrailersOnly()
// is marked. Any prior body and trailer-vector are cleared.
//
// Use this from synthesis sites instead of wholesale
// `resp = MakeTrailersOnlyResponse(...)` which destroys all prior
// headers.
void AssignTrailersOnlyInPlace(HttpResponse& resp,
                               int grpc_status,
                               std::string_view grpc_message);

// Standalone encoder for post-commit error paths that build trailers
// without going through MakeTrailersOnlyResponse (see
// ProxyTransaction::LocalAbortAndDeliver / OnError post-commit path).
std::string PercentEncodeGrpcMessage(std::string_view message);

// Convert a MiddlewareRejectKind to the canonical grpc-status code per
// http-grpc-status-mapping.md. Branchless switch — no allocations.
int MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind kind) noexcept;

// If `req.grpc_reject_kind_` is set by the classifier (sub-ms timeout,
// invalid grpc-timeout grammar, non-POST method), replace `resp` with
// the Trailers-Only equivalent, populate the observability snapshot's
// grpc-status, and return true. Caller (each H1 / H2 dispatch site)
// short-circuits middleware + handler dispatch on a true return.
// Returns false when the classifier did not flag the request.
bool HandleClassifierReject(const HttpRequest& req, HttpResponse& resp);

// Status-based wrapper around SynthesizeMiddlewareReject. Maps the
// response's HTTP status code to a MiddlewareRejectKind and calls
// SynthesizeMiddlewareReject. Used at the canonical response-emission
// sites (sync H1, async-resume submit, H2 dispatch) so every middleware
// reject path (auth, rate-limit, body-limit, 404, 405) is covered in
// one line without touching each emit-site individually.
//
// 2xx and 1xx statuses are passed through unchanged. Returns true when
// the response was swapped to Trailers-Only (gRPC request + recognized
// 4xx/5xx status).
bool MaybeSynthesizeGrpcRejectFromHttpStatus(const HttpRequest& req,
                                             HttpResponse& resp);

// Single entry point used by every middleware that may reject a request.
// On gRPC routes with no response yet committed downstream:
//   - REPLACES the HttpResponse argument with a Trailers-Only equivalent
//     (status 200 + grpc-status + grpc-message).
//   - Populates req.obs_snapshot->set_grpc_response_status(mapped_status)
//     so the observability finalize site emits the correct
//     rpc.response.status_code / rpc.grpc.status_code values.
// On non-gRPC routes (or when the response was already swapped to
// Trailers-Only by a prior synthesis), leaves resp untouched and does
// NOT write the snapshot.
//
// Returns true when the response was swapped to Trailers-Only by this
// call (so the caller can log / branch). Always logs the decision at
// debug level.
bool SynthesizeMiddlewareReject(const HttpRequest& req,
                                HttpResponse& resp,
                                MiddlewareRejectKind kind);

// gRFC A6 `grpc-retry-pushback-ms` tri-state parse result. Collocated
// with the synthesis helpers (rather than in retry_policy.h) so the
// MiddlewareRejectKind enum and the pushback parser share one
// translation-unit boundary. Consumed by the trailer-status retry path.
//
//   Absent   — header not present. Caller uses the policy's default
//              backoff (jittered exponential).
//   Terminal — header present + parses < 0 OR is unparseable. Per
//              gRFC A6 the server is explicitly saying "do not retry".
//   Delay    — header present + parses >= 0. Use exactly `delay_ms` ms.
//
// `delay_ms` is populated only when state == Delay.
struct ParseGrpcRetryPushbackResult {
    enum class State { Absent, Terminal, Delay };
    State state = State::Absent;
    int delay_ms = 0;
};

ParseGrpcRetryPushbackResult ParseGrpcRetryPushback(
    const std::vector<std::pair<std::string, std::string>>& kv) noexcept;

// Lowercase short identifier for a parsed-pushback state. Used by log
// messages and diagnostics that report which branch of the gRFC A6
// tristate the caller took. Returns "absent" / "terminal" / "delay" /
// "unknown" (defensive default).
std::string_view PushbackStateName(
    ParseGrpcRetryPushbackResult::State state) noexcept;

}  // namespace GRPC_NAMESPACE
