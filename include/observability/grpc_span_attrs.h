#pragma once

// Helpers for stamping the OTel `rpc.*` semconv attribute set on a Span
// and for building the matching `rpc.*.call.duration` histogram label
// vector. Per OTel gRPC semconv, SERVER and CLIENT have DIFFERENT
// error-classification rules:
//   - CLIENT considers every non-OK gRPC status an error.
//   - SERVER only considers UNKNOWN, DEADLINE_EXCEEDED, UNIMPLEMENTED,
//     INTERNAL, UNAVAILABLE, DATA_LOSS as errors. Application outcomes
//     like UNAUTHENTICATED, PERMISSION_DENIED, INVALID_ARGUMENT are
//     normal server-side responses, not errors.
// Helpers come in matching SERVER/CLIENT pairs to keep each call site's
// emission rules explicit and prevent mis-classification at refactor time.

#include "observability/attr_value.h"
#include "observability/metric_label_registry.h"   // kMissingSentinel
#include "observability/observability_snapshot.h"
#include "observability/semantic_conventions.h"
#include "observability/span.h"
#include "grpc/grpc_status.h"

namespace OBSERVABILITY_NAMESPACE {

// True when the supplied gRPC status counts as an error for SERVER
// emission per the OTel gRPC semconv (UNKNOWN, DEADLINE_EXCEEDED,
// UNIMPLEMENTED, INTERNAL, UNAVAILABLE, DATA_LOSS).
inline bool IsGrpcServerErrorStatus(int code) noexcept {
    switch (code) {
        case GRPC_NAMESPACE::GrpcStatus::UNKNOWN:
        case GRPC_NAMESPACE::GrpcStatus::DEADLINE_EXCEEDED:
        case GRPC_NAMESPACE::GrpcStatus::UNIMPLEMENTED:
        case GRPC_NAMESPACE::GrpcStatus::INTERNAL:
        case GRPC_NAMESPACE::GrpcStatus::UNAVAILABLE:
        case GRPC_NAMESPACE::GrpcStatus::DATA_LOSS:
            return true;
        default:
            return false;
    }
}

// Map an internal HTTP-style error tag (lowercase_snake produced by
// ErrorTypeForResult — "connect_failure", "timeout", etc., or the
// stringified HTTP status code "500"/"502"/...) to the canonical
// UPPERCASE gRPC status name expected on the rpc.* metric
// `error.type` label. Returns empty on empty input; non-empty input
// always returns a non-empty canonical name (default "INTERNAL")
// because the OTel RPC metric semconv contract is that `error.type`
// is present on every failed call.
//
// Mapping uses the canonical HTTP→gRPC table (mirrors
// `MapHttpToGrpcStatus` in `grpc_status.cc`) so that span / metric
// emit sites share one mapping and a future addition only needs to
// update both this helper AND the runtime mapper.
inline std::string_view MapErrorTypeToGrpcCanonical(std::string_view tag) {
    if (tag.empty()) return {};
    // Internal ErrorTypeForResult tags (lowercase_snake).
    if (tag == "connect_failure" || tag == "upstream_disconnect" ||
        tag == "upstream_truncated" || tag == "checkout_failed" ||
        tag == "pool_exhausted" || tag == "circuit_open" ||
        tag == "retry_budget_exhausted" || tag == "goaway_unprocessed" ||
        tag == "goaway_maybe_processed" || tag == "h2_alpn_not_negotiated") {
        return "UNAVAILABLE";
    }
    if (tag == "timeout" || tag == "grpc_deadline_exceeded" ||
        tag == "response_timeout") {
        return "DEADLINE_EXCEEDED";
    }
    if (tag == "client_disconnect" || tag == "cancelled") {
        return "CANCELLED";
    }
    if (tag == "request_body_limit_exceeded") {
        return "RESOURCE_EXHAUSTED";
    }
    if (tag == "h2_method_not_supported") {
        return "UNIMPLEMENTED";
    }
    // Stringified HTTP status codes (effective_error fallback for
    // bare 5xx on a gRPC route — see observability_manager.cc).
    // Mirrors `MapHttpToGrpcStatus`.
    if (tag == "500") return "INTERNAL";
    if (tag == "502" || tag == "503" || tag == "504") return "UNAVAILABLE";
    if (tag == "429")                                  return "UNAVAILABLE";
    if (tag == "401")                                  return "UNAUTHENTICATED";
    if (tag == "403")                                  return "PERMISSION_DENIED";
    if (tag == "404" || tag == "405")                  return "UNIMPLEMENTED";
    if (tag == "413")                                  return "RESOURCE_EXHAUSTED";
    if (tag == "400")                                  return "INTERNAL";
    // Unknown / unmapped tags (parse_error, send_failed,
    // response_too_large, truncated_response, etc.) surface as
    // INTERNAL — the generic "something went wrong server-side"
    // bucket. Non-empty always returns non-empty so the caller can
    // emit without a separate gate.
    return "INTERNAL";
}

// Stamp identity attrs (`rpc.system.name` canonical + legacy
// `rpc.system`, fully-qualified `rpc.method`, project-local
// `rpc.service` and `rpc.grpc.method`) onto the span from the
// snapshot's gRPC accessors. Identity is request-scoped so reading
// from the snapshot is always correct.
inline void StampGrpcSpanIdentityAttrs(Span& span,
                                       const ObservabilitySnapshot& snap) {
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcSystemName),
                      AttrValue(std::string(SEMCONV_NAMESPACE::kRpcSystemGrpc)));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcSystem),
                      AttrValue(std::string(SEMCONV_NAMESPACE::kRpcSystemGrpc)));
    if (!snap.grpc_fully_qualified_method().empty()) {
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcMethod),
                          AttrValue(snap.grpc_fully_qualified_method()));
    }
    if (!snap.grpc_service().empty()) {
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcService),
                          AttrValue(snap.grpc_service()));
    }
    if (!snap.grpc_method().empty()) {
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcGrpcMethod),
                          AttrValue(snap.grpc_method()));
    }
}

// Internal helper: stamp identity-independent response attrs that are
// the same for SERVER and CLIENT (rpc.response.status_code +
// rpc.grpc.status_code). Returns the parsed code when present.
namespace detail {
inline std::optional<int> StampGrpcResponseStatusAttrs(
    Span& span, std::optional<int> grpc_status_opt) {
    if (!grpc_status_opt.has_value()) return std::nullopt;
    const int code = *grpc_status_opt;
    const std::string name(GRPC_NAMESPACE::GrpcStatusName(code));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
                      AttrValue(name));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcGrpcStatusCode),
                      AttrValue(static_cast<int64_t>(code)));
    return code;
}
}  // namespace detail

// SERVER-side response stamp: rpc.response.status_code +
// rpc.grpc.status_code always; error.type + SpanStatusCode::ERROR ONLY
// when the status is in the OTel gRPC server-error set. Returns true
// when a status was supplied.
inline bool StampGrpcServerSpanResponseAttrs(
    Span& span, std::optional<int> grpc_status_opt) {
    const auto code_opt = detail::StampGrpcResponseStatusAttrs(span, grpc_status_opt);
    if (!code_opt.has_value()) return false;
    const int code = *code_opt;
    if (IsGrpcServerErrorStatus(code)) {
        const std::string name(GRPC_NAMESPACE::GrpcStatusName(code));
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kErrorType),
                          AttrValue(name));
        span.SetStatus(SpanStatusCode::ERROR, name);
    }
    return true;
}

// CLIENT-side response stamp: rpc.response.status_code +
// rpc.grpc.status_code always; error.type set on every non-OK status
// (caller decides whether to also call SetStatus(ERROR, ...) — the
// existing CLIENT call site does so). Returns true when a status was
// supplied.
inline bool StampGrpcClientSpanResponseAttrs(
    Span& span, std::optional<int> grpc_status_opt) {
    const auto code_opt = detail::StampGrpcResponseStatusAttrs(span, grpc_status_opt);
    if (!code_opt.has_value()) return false;
    const int code = *code_opt;
    if (code != GRPC_NAMESPACE::GrpcStatus::OK) {
        // OTel RPC semconv on CLIENT: every non-OK is an error.type.
        // Overrides any HTTP-derived error.type because the gRPC
        // outcome is the more meaningful failure signal (non-OK gRPC
        // can ride on HTTP 200).
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kErrorType),
                          AttrValue(std::string(GRPC_NAMESPACE::GrpcStatusName(code))));
    }
    return true;
}

namespace detail {
// Shared label-vector base: rpc.system.name + rpc.method (with
// __missing__ substitution). Both SERVER and CLIENT histograms emit
// these unconditionally.
inline void AppendGrpcBaseLabels(
    std::vector<std::pair<std::string, std::string>>& labels,
    const ObservabilitySnapshot& snap) {
    labels.emplace_back(std::string(SEMCONV_NAMESPACE::kRpcSystemName),
                        std::string(SEMCONV_NAMESPACE::kRpcSystemGrpc));
    labels.emplace_back(
        std::string(SEMCONV_NAMESPACE::kRpcMethod),
        snap.grpc_fully_qualified_method().empty()
            ? std::string(kMissingSentinel)
            : snap.grpc_fully_qualified_method());
}

// Emit rpc.response.status_code + (conditional) error.type given the
// gRPC status, kind-specific error predicate, and HTTP-style fallback
// tag (for pre-status failures). Centralizes the canonical-uppercase
// contract — fallback tag is mapped to a canonical gRPC name BEFORE
// emit so error.type stays in a single bucket regardless of whether
// the failure was observed as a gRPC trailer or a pre-status transport
// fault.
template <typename ErrorPredicate>
void AppendGrpcStatusLabels(
    std::vector<std::pair<std::string, std::string>>& labels,
    std::optional<int> grpc_status_opt,
    ErrorPredicate is_error,
    std::string_view fallback_error_type) {
    if (grpc_status_opt.has_value()) {
        const int code = *grpc_status_opt;
        const std::string name(GRPC_NAMESPACE::GrpcStatusName(code));
        labels.emplace_back(
            std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode), name);
        if (is_error(code)) {
            labels.emplace_back(
                std::string(SEMCONV_NAMESPACE::kErrorType), name);
        }
        return;
    }
    labels.emplace_back(
        std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
        std::string(kMissingSentinel));
    if (!fallback_error_type.empty()) {
        // MapErrorTypeToGrpcCanonical always returns non-empty for
        // non-empty input (defaults to "INTERNAL" for unmapped tags),
        // so the secondary empty-check that used to live here was
        // dead code that masked drift between ErrorTypeForResult's
        // tag set and the helper's allowlist.
        labels.emplace_back(
            std::string(SEMCONV_NAMESPACE::kErrorType),
            std::string(MapErrorTypeToGrpcCanonical(fallback_error_type)));
    }
}
}  // namespace detail

// Build the canonical label vector for `rpc.server.call.duration`.
// Labels: rpc.system.name (always "grpc"), rpc.method (or
// __missing__), rpc.response.status_code (uppercase status name or
// __missing__), error.type (ONLY on OTel gRPC server-error statuses
// or when fallback_error_type maps to a gRPC-class failure).
// server.address/server.port are NOT emitted — those are CLIENT-only
// per OTel RPC metrics semconv.
inline std::vector<std::pair<std::string, std::string>>
BuildGrpcServerDurationLabels(const ObservabilitySnapshot& snap,
                              std::optional<int> grpc_status_opt,
                              std::string_view fallback_error_type = {}) {
    std::vector<std::pair<std::string, std::string>> labels;
    labels.reserve(4);
    detail::AppendGrpcBaseLabels(labels, snap);
    detail::AppendGrpcStatusLabels(labels, grpc_status_opt,
                                    IsGrpcServerErrorStatus,
                                    fallback_error_type);
    return labels;
}

// Build the canonical label vector for `rpc.client.call.duration`.
// Labels: rpc.system.name, rpc.method, rpc.response.status_code,
// error.type (on every non-OK gRPC status per CLIENT semconv, or
// canonical mapping of fallback_error_type on pre-status failures),
// server.address (required per OTel RPC metrics semconv; empty
// omitted), server.port (conditionally-required; emitted iff in
// (0, 65535]).
//
// `server_port` is accepted as `int` rather than uint16_t so that
// out-of-range values from programmatic/test configs (which bypass
// ConfigLoader's range check) are explicitly rejected here rather
// than silently truncating to 0 via implicit narrowing — a port of
// 65536 truncated to uint16(0) would then be OMITTED entirely by the
// gate, collapsing the misconfiguration into a no-port bucket on
// dashboards.
inline std::vector<std::pair<std::string, std::string>>
BuildGrpcClientDurationLabels(const ObservabilitySnapshot& snap,
                              std::optional<int> grpc_status_opt,
                              std::string_view server_address,
                              int server_port,
                              std::string_view fallback_error_type = {}) {
    std::vector<std::pair<std::string, std::string>> labels;
    labels.reserve(6);
    detail::AppendGrpcBaseLabels(labels, snap);
    detail::AppendGrpcStatusLabels(
        labels, grpc_status_opt,
        [](int code) {
            return code != GRPC_NAMESPACE::GrpcStatus::OK;
        },
        fallback_error_type);
    if (!server_address.empty()) {
        labels.emplace_back(std::string(SEMCONV_NAMESPACE::kServerAddress),
                             std::string(server_address));
    }
    if (server_port > 0 && server_port <= 65535) {
        labels.emplace_back(std::string(SEMCONV_NAMESPACE::kServerPort),
                             std::to_string(server_port));
    }
    return labels;
}

}  // namespace OBSERVABILITY_NAMESPACE
