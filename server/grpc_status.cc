#include "grpc/grpc_status.h"

#include "http/http_status.h"
#include "upstream/proxy_transaction.h"

namespace GRPC_NAMESPACE {

int MapHttpToGrpcStatus(int http_status) noexcept {
    switch (http_status) {
        case HttpStatus::BAD_REQUEST:                return GrpcStatus::INTERNAL;
        case HttpStatus::UNAUTHORIZED:               return GrpcStatus::UNAUTHENTICATED;
        case HttpStatus::FORBIDDEN:                  return GrpcStatus::PERMISSION_DENIED;
        case HttpStatus::NOT_FOUND:                  return GrpcStatus::UNIMPLEMENTED;
        case HttpStatus::METHOD_NOT_ALLOWED:         return GrpcStatus::UNIMPLEMENTED;
        case HttpStatus::PAYLOAD_TOO_LARGE:          return GrpcStatus::RESOURCE_EXHAUSTED;
        case HttpStatus::TOO_MANY_REQUESTS:          return GrpcStatus::UNAVAILABLE;
        case HttpStatus::INTERNAL_SERVER_ERROR:      return GrpcStatus::INTERNAL;
        case HttpStatus::BAD_GATEWAY:                return GrpcStatus::UNAVAILABLE;
        case HttpStatus::SERVICE_UNAVAILABLE:        return GrpcStatus::UNAVAILABLE;
        case HttpStatus::GATEWAY_TIMEOUT:            return GrpcStatus::UNAVAILABLE;
        default:                                     return GrpcStatus::UNKNOWN;
    }
}

int MapProxyResultToGrpcStatus(int result_code) noexcept {
    using PT = ProxyTransaction;
    switch (result_code) {
        case PT::RESULT_SUCCESS:
            return GrpcStatus::OK;
        case PT::RESULT_GRPC_DEADLINE_EXCEEDED:
            return GrpcStatus::DEADLINE_EXCEEDED;
        case PT::RESULT_RESPONSE_TIMEOUT:
            return GrpcStatus::UNAVAILABLE;
        case PT::RESULT_CHECKOUT_FAILED:
        case PT::RESULT_UPSTREAM_DISCONNECT:
        case PT::RESULT_GOAWAY_UNPROCESSED:
        case PT::RESULT_GOAWAY_MAYBE_PROCESSED:
        case PT::RESULT_H2_ALPN_NOT_NEGOTIATED:
        case PT::RESULT_POOL_EXHAUSTED:
        case PT::RESULT_CIRCUIT_OPEN:
        // RESULT_RETRY_BUDGET_EXHAUSTED surfaces as HTTP 503 (a "we're
        // temporarily out of capacity to retry" signal) — by the HTTP→gRPC
        // mapping table that's UNAVAILABLE, not INTERNAL. The client is
        // free to retry with backoff at its own discretion.
        case PT::RESULT_RETRY_BUDGET_EXHAUSTED:
            return GrpcStatus::UNAVAILABLE;
        case PT::RESULT_REQUEST_BODY_LIMIT_EXCEEDED:
            return GrpcStatus::RESOURCE_EXHAUSTED;
        case PT::RESULT_H2_METHOD_NOT_SUPPORTED:
            return GrpcStatus::UNIMPLEMENTED;
        case PT::RESULT_SEND_FAILED:
        case PT::RESULT_PARSE_ERROR:
        case PT::RESULT_RESPONSE_TOO_LARGE:
        case PT::RESULT_TRUNCATED_RESPONSE:
        case PT::RESULT_RETRY_DENIED_STREAMING_SOURCE_CONSUMED:
        case PT::RESULT_RETRY_DENIED_STREAMING_BODY_ON_WIRE:
        case PT::RESULT_RETRY_DENIED_NON_IDEMPOTENT_HEADERS_QUEUED:
            return GrpcStatus::INTERNAL;
        default:
            return GrpcStatus::UNKNOWN;
    }
}

std::string_view GrpcStatusName(int grpc_status) noexcept {
    switch (grpc_status) {
        case GrpcStatus::OK:                  return "OK";
        case GrpcStatus::CANCELLED:           return "CANCELLED";
        case GrpcStatus::UNKNOWN:             return "UNKNOWN";
        case GrpcStatus::INVALID_ARGUMENT:    return "INVALID_ARGUMENT";
        case GrpcStatus::DEADLINE_EXCEEDED:   return "DEADLINE_EXCEEDED";
        case GrpcStatus::NOT_FOUND:           return "NOT_FOUND";
        case GrpcStatus::ALREADY_EXISTS:      return "ALREADY_EXISTS";
        case GrpcStatus::PERMISSION_DENIED:   return "PERMISSION_DENIED";
        case GrpcStatus::RESOURCE_EXHAUSTED:  return "RESOURCE_EXHAUSTED";
        case GrpcStatus::FAILED_PRECONDITION: return "FAILED_PRECONDITION";
        case GrpcStatus::ABORTED:             return "ABORTED";
        case GrpcStatus::OUT_OF_RANGE:        return "OUT_OF_RANGE";
        case GrpcStatus::UNIMPLEMENTED:       return "UNIMPLEMENTED";
        case GrpcStatus::INTERNAL:            return "INTERNAL";
        case GrpcStatus::UNAVAILABLE:         return "UNAVAILABLE";
        case GrpcStatus::DATA_LOSS:           return "DATA_LOSS";
        case GrpcStatus::UNAUTHENTICATED:     return "UNAUTHENTICATED";
        default:                              return "UNKNOWN";
    }
}

std::string_view GrpcStatusErrorType(int grpc_status) noexcept {
    switch (grpc_status) {
        case GrpcStatus::OK:                  return "ok";
        case GrpcStatus::CANCELLED:           return "cancelled";
        case GrpcStatus::UNKNOWN:             return "unknown";
        case GrpcStatus::INVALID_ARGUMENT:    return "invalid_argument";
        case GrpcStatus::DEADLINE_EXCEEDED:   return "deadline_exceeded";
        case GrpcStatus::NOT_FOUND:           return "not_found";
        case GrpcStatus::ALREADY_EXISTS:      return "already_exists";
        case GrpcStatus::PERMISSION_DENIED:   return "permission_denied";
        case GrpcStatus::RESOURCE_EXHAUSTED:  return "resource_exhausted";
        case GrpcStatus::FAILED_PRECONDITION: return "failed_precondition";
        case GrpcStatus::ABORTED:             return "aborted";
        case GrpcStatus::OUT_OF_RANGE:        return "out_of_range";
        case GrpcStatus::UNIMPLEMENTED:       return "unimplemented";
        case GrpcStatus::INTERNAL:            return "internal";
        case GrpcStatus::UNAVAILABLE:         return "unavailable";
        case GrpcStatus::DATA_LOSS:           return "data_loss";
        case GrpcStatus::UNAUTHENTICATED:     return "unauthenticated";
        default:                              return "unknown";
    }
}

}  // namespace GRPC_NAMESPACE
