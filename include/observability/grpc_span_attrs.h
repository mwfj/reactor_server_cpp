#pragma once

// Helpers for stamping the OTel `rpc.*` semconv attribute set on a Span
// and for building the matching `rpc.*.call.duration` histogram label
// vector. The SERVER inbound span (`OnFinalizeWinner`) and the
// per-attempt CLIENT outbound span (`SetupAttemptObservability` +
// `FinalizeAttemptSpan`) share these helpers so the canonical key set
// + the legacy `rpc.system` dual-emit + the project-local
// `rpc.service` / `rpc.grpc.method` / `rpc.grpc.status_code` attrs
// stay in lockstep. Callers gate on `is_grpc` before invocation; the
// helpers themselves do not re-check.

#include "observability/attr_value.h"
#include "observability/metric_label_registry.h"   // kMissingSentinel
#include "observability/observability_snapshot.h"
#include "observability/semantic_conventions.h"
#include "observability/span.h"
#include "grpc/grpc_status.h"

namespace OBSERVABILITY_NAMESPACE {

// Stamp identity attrs (`rpc.system.name` canonical + legacy
// `rpc.system`, fully-qualified `rpc.method`, project-local
// `rpc.service` and `rpc.grpc.method`) onto the span from the
// snapshot's gRPC accessors. The identity is request-scoped (does not
// vary per attempt) so reading from the snapshot is always correct.
// Conditional sets skip empty snapshot values so a partially-classified
// request (defensive — should not normally occur on `is_grpc=true`)
// doesn't pollute attributes with empty strings.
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

// Stamp response-side attrs from the supplied status. Callers pass the
// SERVER snapshot's grpc_response_status (final delivered status) for
// the SERVER span, and the per-attempt local attempt_grpc_status_ for
// each CLIENT span — the latter prevents a stale prior-attempt status
// from leaking onto a fresh attempt's CLIENT span that failed before
// receiving a gRPC response.
//
// `error.type` uses the canonical uppercase status name per OTel RPC
// semconv ("UNAVAILABLE", "DEADLINE_EXCEEDED"). Returns true when a
// status was supplied; callers may layer additional behaviour (e.g.
// SetStatus(ERROR, ...)) on a true return + non-OK status. Returns
// false when `grpc_status_opt` is nullopt; callers decide whether
// that's a code-bug to log (SERVER finalize) or a normal pre-headers
// transport failure (CLIENT finalize).
inline bool StampGrpcSpanResponseAttrs(Span& span,
                                       std::optional<int> grpc_status_opt) {
    if (!grpc_status_opt.has_value()) return false;
    const int code = *grpc_status_opt;
    const std::string name(GRPC_NAMESPACE::GrpcStatusName(code));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
                      AttrValue(name));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcGrpcStatusCode),
                      AttrValue(static_cast<int64_t>(code)));
    if (code != GRPC_NAMESPACE::GrpcStatus::OK) {
        // Per OTel RPC semconv: when the response status code indicates
        // an error, `error.type` is set to the canonical status name
        // (uppercase). The HTTP-derived `error.type` set earlier (if
        // any) is intentionally overwritten because a non-OK gRPC
        // status can ride on HTTP 200 — the gRPC outcome is the more
        // meaningful failure signal.
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kErrorType),
                          AttrValue(name));
    }
    return true;
}

// Build the canonical label vector for `rpc.server.call.duration` and
// `rpc.client.call.duration` histogram observations. Labels:
//   - `rpc.system.name` = "grpc" (always)
//   - `rpc.method` = fully-qualified service/method, or `__missing__`
//     when the snapshot's identity field is empty. The label is
//     ALWAYS emitted to keep the per-instrument label cardinality
//     consistent (Prometheus / OTLP backends prefer stable schemas).
//   - `rpc.response.status_code` = uppercase status name, or
//     `__missing__` when no status was observed for the call.
//   - `error.type` = same uppercase status name on non-OK gRPC. When
//     `grpc_status_opt` is nullopt (call ended before a gRPC status
//     was observed — connect failure, deadline expiry pre-headers,
//     TLS failure) and `fallback_error_type` is non-empty, emit it
//     instead so the OTel RPC metric semconv contract ("error.type
//     present on failed operations") is satisfied for pre-status
//     failures too. Empty / nullopt without fallback → label absent
//     (success case).
// Project-local `rpc.service` is intentionally NOT a metric label —
// cardinality already encoded in the fully-qualified `rpc.method`.
inline std::vector<std::pair<std::string, std::string>>
BuildGrpcDurationLabels(const ObservabilitySnapshot& snap,
                        std::optional<int> grpc_status_opt,
                        std::string_view fallback_error_type = {}) {
    std::vector<std::pair<std::string, std::string>> labels;
    labels.reserve(4);
    labels.emplace_back(std::string(SEMCONV_NAMESPACE::kRpcSystemName),
                        std::string(SEMCONV_NAMESPACE::kRpcSystemGrpc));
    labels.emplace_back(
        std::string(SEMCONV_NAMESPACE::kRpcMethod),
        snap.grpc_fully_qualified_method().empty()
            ? std::string(kMissingSentinel)
            : snap.grpc_fully_qualified_method());
    if (grpc_status_opt.has_value()) {
        const int code = *grpc_status_opt;
        const std::string name(GRPC_NAMESPACE::GrpcStatusName(code));
        labels.emplace_back(
            std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode), name);
        if (code != GRPC_NAMESPACE::GrpcStatus::OK) {
            labels.emplace_back(
                std::string(SEMCONV_NAMESPACE::kErrorType), name);
        }
    } else {
        labels.emplace_back(
            std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
            std::string(kMissingSentinel));
        if (!fallback_error_type.empty()) {
            labels.emplace_back(
                std::string(SEMCONV_NAMESPACE::kErrorType),
                std::string(fallback_error_type));
        }
    }
    return labels;
}

}  // namespace OBSERVABILITY_NAMESPACE
