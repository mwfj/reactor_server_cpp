#pragma once

#include "common.h"

namespace GRPC_NAMESPACE {

// Canonical gRPC status codes per grpc/grpc statuscodes.md.
struct GrpcStatus {
    static constexpr int OK                  = 0;
    static constexpr int CANCELLED           = 1;
    static constexpr int UNKNOWN             = 2;
    static constexpr int INVALID_ARGUMENT    = 3;
    static constexpr int DEADLINE_EXCEEDED   = 4;
    static constexpr int NOT_FOUND           = 5;
    static constexpr int ALREADY_EXISTS      = 6;
    static constexpr int PERMISSION_DENIED   = 7;
    static constexpr int RESOURCE_EXHAUSTED  = 8;
    static constexpr int FAILED_PRECONDITION = 9;
    static constexpr int ABORTED             = 10;
    static constexpr int OUT_OF_RANGE        = 11;
    static constexpr int UNIMPLEMENTED       = 12;
    static constexpr int INTERNAL            = 13;
    static constexpr int UNAVAILABLE         = 14;
    static constexpr int DATA_LOSS           = 15;
    static constexpr int UNAUTHENTICATED     = 16;
};

// Canonical HTTP → gRPC mapping per http-grpc-status-mapping.md.
// 400 → INTERNAL ; 401 → UNAUTHENTICATED ; 403 → PERMISSION_DENIED
// 404 → UNIMPLEMENTED ; 405 → UNIMPLEMENTED (closest mapping)
// 413 → RESOURCE_EXHAUSTED ; 429 → UNAVAILABLE ; 500 → INTERNAL
// 502/503/504 → UNAVAILABLE ; everything else → UNKNOWN.
int MapHttpToGrpcStatus(int http_status) noexcept;

// Maps internal ProxyTransaction RESULT_* codes to grpc-status. Wraps
// MakeErrorResponse's mapping; RESULT_GRPC_DEADLINE_EXCEEDED is the
// new addition (→ DEADLINE_EXCEEDED, NOT UNAVAILABLE).
int MapProxyResultToGrpcStatus(int result_code) noexcept;

// Human-readable name for log + grpc-message default. NOT for the wire
// (grpc-message is operator-controlled).
std::string_view GrpcStatusName(int grpc_status) noexcept;

// Lowercase short identifier suitable for OTel `error.type`. Mirrors
// the project's existing ErrorTypeForResult convention
// (lowercase_snake_case) — e.g. UNAVAILABLE → "unavailable",
// DEADLINE_EXCEEDED → "deadline_exceeded". Returns "ok" for the OK
// status; callers should only set `error.type` when status != OK.
std::string_view GrpcStatusErrorType(int grpc_status) noexcept;

}  // namespace GRPC_NAMESPACE
