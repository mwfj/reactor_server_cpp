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
// snapshot's gRPC accessors. Conditional sets skip empty
// snapshot values so a partially-classified request (defensive — should
// not normally occur on `is_grpc=true`) doesn't pollute attributes with
// empty strings.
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

// Stamp response-side attrs (`rpc.response.status_code` string,
// project-local `rpc.grpc.status_code` numeric, and `error.type`
// lowercase identifier on non-OK). Returns true when a status was
// present on the snapshot; callers may layer additional behaviour
// (e.g. SetStatus(ERROR, ...)) on a true return + non-OK status.
// Returns false when the snapshot's grpc_response_status is nullopt;
// callers decide whether that's a code-bug to log (SERVER-finalize) or
// a normal pre-headers transport failure (CLIENT-finalize).
inline bool StampGrpcSpanResponseAttrs(Span& span,
                                       const ObservabilitySnapshot& snap) {
    const auto grpc_status_opt = snap.grpc_response_status();
    if (!grpc_status_opt.has_value()) return false;
    const int code = *grpc_status_opt;
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
                      AttrValue(std::string(GRPC_NAMESPACE::GrpcStatusName(code))));
    span.SetAttribute(std::string(SEMCONV_NAMESPACE::kRpcGrpcStatusCode),
                      AttrValue(static_cast<int64_t>(code)));
    if (code != GRPC_NAMESPACE::GrpcStatus::OK) {
        span.SetAttribute(std::string(SEMCONV_NAMESPACE::kErrorType),
                          AttrValue(std::string(
                              GRPC_NAMESPACE::GrpcStatusErrorType(code))));
    }
    return true;
}

// Build the canonical 3-label vector for `rpc.server.call.duration` and
// `rpc.client.call.duration` histogram observations. When the snapshot
// has no grpc_response_status, falls back to `kMissingSentinel` so the
// bucket stays distinct from a legitimate UNKNOWN response. Project-
// local `rpc.service` is NOT included — would double the per-method
// cardinality without adding signal (the fully-qualified method
// already encodes the service).
inline std::vector<std::pair<std::string, std::string>>
BuildGrpcDurationLabels(const ObservabilitySnapshot& snap) {
    std::vector<std::pair<std::string, std::string>> labels;
    labels.reserve(3);
    labels.emplace_back(std::string(SEMCONV_NAMESPACE::kRpcSystemName),
                        std::string(SEMCONV_NAMESPACE::kRpcSystemGrpc));
    if (!snap.grpc_fully_qualified_method().empty()) {
        labels.emplace_back(std::string(SEMCONV_NAMESPACE::kRpcMethod),
                            snap.grpc_fully_qualified_method());
    }
    const auto grpc_status_opt = snap.grpc_response_status();
    labels.emplace_back(
        std::string(SEMCONV_NAMESPACE::kRpcResponseStatusCode),
        grpc_status_opt.has_value()
            ? std::string(GRPC_NAMESPACE::GrpcStatusName(*grpc_status_opt))
            : std::string(kMissingSentinel));
    return labels;
}

}  // namespace OBSERVABILITY_NAMESPACE
