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

// String-named counterpart for the SERVER-error set; used on the
// pre-status fallback path where the canonical name is derived
// from `MapErrorTypeToGrpcCanonical` and there's no numeric status
// code in hand.
inline bool IsGrpcServerErrorCanonicalName(std::string_view name) noexcept {
    return name == "UNKNOWN" || name == "DEADLINE_EXCEEDED" ||
           name == "UNIMPLEMENTED" || name == "INTERNAL" ||
           name == "UNAVAILABLE" || name == "DATA_LOSS";
}

// Map an internal HTTP-style error tag to the canonical UPPERCASE
// gRPC status name expected on the rpc.* metric `error.type` label.
// Returns empty on empty input; non-empty input always returns a
// non-empty canonical name (default "UNKNOWN") because the OTel RPC
// metric semconv contract is that `error.type` is present on every
// failed call.
//
// MUST stay byte-for-byte aligned with `MapProxyResultToGrpcStatus`
// in `grpc_status.cc` so the metric label, the SetStatus description,
// and the wire `grpc-status` ALL carry the same canonical bucket
// (otherwise dashboards joining spans to metrics on `error.type`
// split the bucket on the most important retry-targeted failure
// modes). The cases below are grouped by canonical destination AND
// commented with the corresponding RESULT_* code so a future
// `ErrorTypeForResult` / `MapProxyResultToGrpcStatus` change only
// needs to update both files in parallel. Stringified HTTP status
// codes ("500"/"502"/...) are the effective_error fallback for bare
// 5xx synthesis paths on a gRPC route — mirror `MapHttpToGrpcStatus`.
// Validity is enforced by a consistency unit test that walks every
// RESULT_* and asserts parity.
inline std::string_view MapErrorTypeToGrpcCanonical(std::string_view tag) {
    if (tag.empty()) return {};
    // Wire UNAVAILABLE. Mirrors MapProxyResultToGrpcStatus:
    //   RESULT_CHECKOUT_FAILED          → "connect_failure"
    //   RESULT_RESPONSE_TIMEOUT         → "timeout"
    //   RESULT_UPSTREAM_DISCONNECT      → "upstream_disconnect"
    //   RESULT_POOL_EXHAUSTED           → "pool_exhausted"
    //   RESULT_CIRCUIT_OPEN             → "circuit_open"
    //   RESULT_RETRY_BUDGET_EXHAUSTED   → "retry_budget_exhausted"
    //   RESULT_GOAWAY_UNPROCESSED       → "goaway_unprocessed"
    //   RESULT_GOAWAY_MAYBE_PROCESSED   → "goaway_maybe_processed"
    //   RESULT_H2_ALPN_NOT_NEGOTIATED   → "h2_alpn_not_negotiated"
    if (tag == "connect_failure" || tag == "timeout" ||
        tag == "upstream_disconnect" || tag == "pool_exhausted" ||
        tag == "circuit_open" || tag == "retry_budget_exhausted" ||
        tag == "goaway_unprocessed" || tag == "goaway_maybe_processed" ||
        tag == "h2_alpn_not_negotiated") {
        return "UNAVAILABLE";
    }
    // Wire DEADLINE_EXCEEDED. Mirrors MapProxyResultToGrpcStatus:
    //   RESULT_GRPC_DEADLINE_EXCEEDED   → "grpc_deadline_exceeded"
    if (tag == "grpc_deadline_exceeded") {
        return "DEADLINE_EXCEEDED";
    }
    // Wire INTERNAL. Mirrors MapProxyResultToGrpcStatus:
    //   RESULT_SEND_FAILED              → "send_failed"
    //   RESULT_PARSE_ERROR              → "parse_error"
    //   RESULT_RESPONSE_TOO_LARGE       → "response_too_large"
    //   RESULT_TRUNCATED_RESPONSE       → "upstream_truncated"
    //   RESULT_RETRY_DENIED_*           → "retry_denied_*"
    if (tag == "send_failed" || tag == "parse_error" ||
        tag == "response_too_large" || tag == "upstream_truncated" ||
        tag == "retry_denied_streaming_source_consumed" ||
        tag == "retry_denied_streaming_body_on_wire" ||
        tag == "retry_denied_non_idempotent_headers_queued") {
        return "INTERNAL";
    }
    // Wire RESOURCE_EXHAUSTED. Mirrors MapProxyResultToGrpcStatus:
    //   RESULT_REQUEST_BODY_LIMIT_EXCEEDED → "request_body_limit_exceeded"
    if (tag == "request_body_limit_exceeded") {
        return "RESOURCE_EXHAUSTED";
    }
    // Wire UNIMPLEMENTED. Mirrors MapProxyResultToGrpcStatus:
    //   RESULT_H2_METHOD_NOT_SUPPORTED  → "h2_method_not_supported"
    if (tag == "h2_method_not_supported") {
        return "UNIMPLEMENTED";
    }
    // Stringified HTTP status codes (effective_error fallback for
    // bare 5xx on a gRPC route — see observability_manager.cc).
    // Mirrors `MapHttpToGrpcStatus`.
    if (tag == "500" || tag == "400")                  return "INTERNAL";
    if (tag == "502" || tag == "503" || tag == "504" ||
        tag == "429")                                  return "UNAVAILABLE";
    if (tag == "401")                                  return "UNAUTHENTICATED";
    if (tag == "403")                                  return "PERMISSION_DENIED";
    if (tag == "404" || tag == "405")                  return "UNIMPLEMENTED";
    if (tag == "413")                                  return "RESOURCE_EXHAUSTED";
    // Default mirrors `MapProxyResultToGrpcStatus`'s default —
    // unrecognized tag means an unknown failure class. "upstream_error"
    // (ErrorTypeForResult's default for unhandled RESULT_*) lands here.
    // UNKNOWN matches the wire's catchall and lets dashboards detect
    // mapper drift.
    return "UNKNOWN";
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

// Internal helper: stamp identity-independent response attrs that
// are the same for SERVER and CLIENT (rpc.response.status_code +
// rpc.grpc.status_code). Returns the parsed code when present.
// `Internal*` prefix marks the helper as implementation-only — the
// project's namespace convention is UPPER_SNAKE_CASE only, so a
// nested lowercase `detail::` would violate it; the prefix is the
// header-inline equivalent of an anonymous namespace in .cc.
inline std::optional<int> InternalStampGrpcResponseStatusAttrs(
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

// SERVER-side response stamp: rpc.response.status_code +
// rpc.grpc.status_code always; error.type + SpanStatusCode::ERROR ONLY
// when the status is in the OTel gRPC server-error set. Returns true
// when a status was supplied.
inline bool StampGrpcServerSpanResponseAttrs(
    Span& span, std::optional<int> grpc_status_opt) {
    const auto code_opt =
        InternalStampGrpcResponseStatusAttrs(span, grpc_status_opt);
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
    const auto code_opt =
        InternalStampGrpcResponseStatusAttrs(span, grpc_status_opt);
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

// Internal helper: shared label-vector base (rpc.system.name +
// rpc.method with __missing__ substitution). Both SERVER and CLIENT
// histograms emit these unconditionally. `Internal*` prefix — see
// `InternalStampGrpcResponseStatusAttrs` rationale above.
inline void InternalAppendGrpcBaseLabels(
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

// Internal helper: emit rpc.response.status_code + (conditional)
// error.type given the gRPC status, kind-specific error predicate,
// and HTTP-style fallback tag (for pre-status failures). Centralizes
// the canonical-uppercase contract — fallback tag is mapped to a
// canonical gRPC name BEFORE emit so error.type stays in a single
// bucket regardless of whether the failure was observed as a gRPC
// trailer or a pre-status transport fault.
template <typename ErrorPredicate>
void InternalAppendGrpcStatusLabels(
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
        // non-empty input (defaults to "UNKNOWN" for unmapped tags
        // to match the wire's MapProxyResultToGrpcStatus default).
        labels.emplace_back(
            std::string(SEMCONV_NAMESPACE::kErrorType),
            std::string(MapErrorTypeToGrpcCanonical(fallback_error_type)));
    }
}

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
    InternalAppendGrpcBaseLabels(labels, snap);
    InternalAppendGrpcStatusLabels(labels, grpc_status_opt,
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
    InternalAppendGrpcBaseLabels(labels, snap);
    InternalAppendGrpcStatusLabels(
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
