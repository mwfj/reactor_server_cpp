#pragma once

namespace GRPC_NAMESPACE {

// Kind of middleware reject — drives the HTTP → gRPC status mapping.
// Caller passes the SAME kind it uses to build the HTTP error; the
// synthesizer maps it to the canonical http-grpc-status-mapping.md
// gRPC status without re-reading the HTTP code from HttpResponse.
//
// Kept in this small standalone header so it can be referenced from
// HttpRequest::grpc_reject_kind_ (via std::optional<...>) without
// pulling in the full synthesis header — which itself needs HttpRequest.
enum class MiddlewareRejectKind {
    InvalidArgument,    // grpc-only — malformed grpc-timeout grammar,
                        //              non-POST method (→ INVALID_ARGUMENT, 3)
    Unauthorized,       // 401 → UNAUTHENTICATED (16)
    Forbidden,          // 403 → PERMISSION_DENIED (7)
    NotFound,           // 404 → UNIMPLEMENTED (12)
    MethodNotAllowed,   // 405 → UNIMPLEMENTED (12) (RFC: closest mapping)
    PayloadTooLarge,    // 413 → RESOURCE_EXHAUSTED (8)
    RateLimit,          // 429 → UNAVAILABLE (14)
    InternalError,      // 500 → INTERNAL (13)
    BadGateway,         // 502 → UNAVAILABLE (14)
    ServiceUnavailable, // 503 → UNAVAILABLE (14)
    GatewayTimeout,     // 504 → UNAVAILABLE (14)
    DeadlineExceeded,   // grpc-only — sub-ms grpc-timeout pre-dispatch
                        //              OR grpc-timeout expiry (→ DEADLINE_EXCEEDED, 4)
    ExpectationFailed,  // 417 → FAILED_PRECONDITION (9) (unsupported Expect value)
};

}  // namespace GRPC_NAMESPACE
