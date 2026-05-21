#pragma once

#include "common.h"

namespace GRPC_NAMESPACE {

// Three-state parse result. Callers establish header presence before
// invoking this parser (the classifier checks `headers.find(...)` first),
// so absence is not a parser-visible outcome.
//
//   Invalid — value does not match the spec grammar (bad unit, too
//             many digits, no digits, missing unit, trailing junk,
//             or empty value).
//             Classifier maps to MiddlewareRejectKind::InvalidArgument.
//   SubMs   — grammar-valid value that truncates to <1ms.
//             Classifier maps to MiddlewareRejectKind::DeadlineExceeded.
//   Valid   — out_ms populated (>= 1ms). Spec-valid values exceeding
//             INT_MAX ms (~24.8 days) clamp to INT_MAX and still
//             return Valid — the gRPC HTTP/2 grammar puts no upper
//             ceiling on TimeoutValue, so `99999999H` (~11,400 years)
//             is spec-compliant. Project safety caps (e.g. min with
//             route timeout) live in `ProxyTransaction::Start()`,
//             never conflated with grammar validation.
//
// `out_ms` is populated only when the result == Valid.
enum class ParseGrpcTimeoutResult {
    Invalid,
    SubMs,
    Valid,
};

// Parse a `grpc-timeout` header value per the gRPC HTTP/2 protocol:
//   TimeoutValue = 1*8DIGIT
//   TimeoutUnit  = "H" | "M" | "S" | "m" | "u" | "n"
// Grammar is the ONLY parser-enforced constraint — the gRPC wire format
// imposes no upper ceiling on the resulting duration. Values that
// overflow `int` ms clamp to INT_MAX and still return Valid; project
// safety caps live downstream in `ProxyTransaction::Start()`.
ParseGrpcTimeoutResult ParseGrpcTimeoutMs(std::string_view value,
                                          int& out_ms) noexcept;

// Serialize a millisecond duration back to grpc-timeout canonical form.
// Picks the FINEST unit whose count fits in the grammar's 8-digit cap
// — coarsest-first exact-fit walk to preserve precision when divisible
// by H/M/S, then finest-first floor-divide fallback when m's count
// exceeds 8 digits. NEVER emits a nanosecond/microsecond unit on the
// outbound side (sub-ms precision isn't preserved and rounding down
// would expire the budget at the upstream). When `ms < 1`, encodes
// "1m" so the upstream sees a non-zero deadline.
//
// Called per-attempt from `ProxyTransaction::RefreshOutboundGrpcTimeout`
// to decrement the inbound budget by elapsed time before forwarding;
// also exercised by the gRPC unit suite. Floor-divide on the fallback
// path ensures the outbound budget never overstates the gateway's
// actual remaining deadline.
std::string EncodeGrpcTimeout(int ms);

}  // namespace GRPC_NAMESPACE
