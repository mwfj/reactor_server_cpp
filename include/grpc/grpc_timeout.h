#pragma once

#include "common.h"

namespace GRPC_NAMESPACE {

// Four-state parse result. Distinguishes "header absent" from "header
// present but malformed" from "header valid grammar but sub-millisecond
// precision" so the classifier can map each outcome to a single
// MiddlewareRejectKind without inferring intent:
//
//   Absent  — reserved sentinel; callers signal absence by NOT invoking
//             the parser. With the present-but-empty fix the parser
//             never returns this value, so the classifier's Absent
//             switch arm is defensive-only.
//   Invalid — value does not match the spec grammar (bad unit, too
//             many digits, no digits, > 24h cap, or empty value).
//             Classifier maps to MiddlewareRejectKind::InvalidArgument.
//   SubMs   — grammar-valid value that truncates to <1ms.
//             Classifier maps to MiddlewareRejectKind::DeadlineExceeded.
//   Valid   — out_ms populated (>= 1ms).
//
// `out_ms` is populated only when the result == Valid.
enum class ParseGrpcTimeoutResult {
    Absent,
    Invalid,
    SubMs,
    Valid,
};

// Parse a `grpc-timeout` header value per the gRPC HTTP/2 protocol:
//   TimeoutValue = 1*8DIGIT
//   TimeoutUnit  = "H" | "M" | "S" | "m" | "u" | "n"
// 24h cap (86_400_000 ms) per spec.
ParseGrpcTimeoutResult ParseGrpcTimeoutMs(std::string_view value,
                                          int& out_ms) noexcept;

// Serialize a millisecond duration back to grpc-timeout canonical form.
// Uses the smallest unit that fits in 8 digits: milliseconds for
// sub-second budgets, seconds for sub-minute, etc. NEVER emits a
// nanosecond/microsecond unit on the outbound side (we don't preserve
// sub-ms precision and rounding down would expire the budget at the
// upstream). When `ms < 1`, encodes "1m" so the upstream sees a non-zero
// deadline (the local pre-dispatch short-circuit catches this case anyway).
//
// Reserved — the outbound grpc-timeout decrement at HEADERS-build time
// will adopt this when wired. Currently exercised by the unit suite only.
std::string EncodeGrpcTimeout(int ms);

}  // namespace GRPC_NAMESPACE
