// Internal tests use `#define private public` to access private members of
// production classes. They MUST be included before any other header pulls in
// those production classes with default access (the production headers'
// #pragma once guard would otherwise prevent a second include with the macro
// in effect). Within this group, proxy_transaction_internal_test.h goes FIRST
// because its `#define private public` block also covers ConnectionHandler /
// SocketHandler / UpstreamConnection — superset of the other internal tests'
// reach.
#include "upstream/proxy_transaction_internal_test.h"
#include "http/http_internal_test.h"
#include "http2/http2_internal_test.h"
#include "observability/observability_link_kill_test.h"

// Test suite headers — grouped by feature subfolder (mirroring include/),
// alphabetical within each group. Root-level cross-cutting tests + the shared
// test_framework header follow at the end. Subfolder names are lowercase to
// match include/'s convention; namespace identifiers (e.g. HTTP_NAMESPACE)
// remain UPPER_SNAKE_CASE per CODE_CONVENTIONS.md but folder paths do not.

// auth/
#include "auth/auth_failure_mode_test.h"
#include "auth/auth_foundation_test.h"
#include "auth/auth_integration_test.h"
#include "auth/auth_introspection_integration_test.h"
#include "auth/auth_manager_test.h"
#include "auth/auth_multi_issuer_test.h"
#include "auth/auth_observability_test.h"
#include "auth/auth_race_test.h"
#include "auth/auth_reload_test.h"
#include "auth/auth_websocket_upgrade_test.h"
#include "auth/header_rewriter_auth_test.h"
#include "auth/introspection_cache_test.h"
#include "auth/introspection_client_test.h"
#include "auth/jwks_cache_test.h"
#include "auth/jwt_verifier_test.h"
#include "auth/oidc_discovery_test.h"

// circuit_breaker/
#include "circuit_breaker/circuit_breaker_components_test.h"
#include "circuit_breaker/circuit_breaker_integration_test.h"
#include "circuit_breaker/circuit_breaker_observability_test.h"
#include "circuit_breaker/circuit_breaker_reload_test.h"
#include "circuit_breaker/circuit_breaker_retry_budget_test.h"
#include "circuit_breaker/circuit_breaker_test.h"
#include "circuit_breaker/circuit_breaker_wait_queue_drain_test.h"

// cli/
#include "cli/cli_test.h"

// config/
#include "config/config_test.h"

// grpc/
#include "grpc/grpc_obs_test.h"
#include "grpc/grpc_proxy_test.h"
#include "grpc/grpc_test.h"
#include "grpc/grpc_web_edge_test.h"
#include "grpc/grpc_web_test.h"

// http/ (http_internal_test.h included above in the internal-tests group)
#include "http/http_test.h"
#include "http/route_test.h"
#include "http/router_async_middleware_test.h"
#include "http/streaming_request_test.h"
#include "http/timeout_test.h"

// http2/ (http2_internal_test.h included above in the internal-tests group)
#include "http2/h2_trailer_test.h"
#include "http2/http2_test.h"

// net/
#include "net/dns_resolver_test.h"
#include "net/dual_stack_test.h"

// observability/
#include "observability/observability_auth_trace_test.h"
#include "observability/observability_catalog_test.h"
#include "observability/observability_config_test.h"
#include "observability/observability_connection_metrics_test.h"
#include "observability/observability_e2e_test.h"
#include "observability/observability_export_pipeline_test.h"
#include "observability/observability_foundation_test.h"
#include "observability/observability_issue_inject_test.h"
#include "observability/observability_jaeger_propagator_test.h"
#include "observability/observability_kill_marshal_test.h"
// observability_link_kill_test.h included above in the internal-tests group
#include "observability/observability_manager_test.h"
#include "observability/observability_metrics_test.h"
#include "observability/observability_middleware_metrics_test.h"
#include "observability/observability_pool_gauges_test.h"
#include "observability/observability_prometheus_test.h"
#include "observability/observability_propagator_test.h"
#include "observability/observability_proxy_client_test.h"
#include "observability/observability_self_handler_test.h"
#include "observability/observability_self_metrics_test.h"
#include "observability/observability_shutdown_test.h"
#include "observability/observability_stress_test.h"
#include "observability/observability_tracer_test.h"
#include "observability/observability_ws_messages_test.h"

// rate_limit/
#include "rate_limit/rate_limit_test.h"

// tls/
#include "tls/tls_test.h"

// upstream/ (proxy_transaction_internal_test.h included above in the internal-tests group)
#include "upstream/h2_upstream_test.h"
#include "upstream/proxy_test.h"
#include "upstream/upstream_pool_test.h"

// ws/
#include "ws/websocket_test.h"

// test/ (root — cross-cutting infrastructure + shared framework)
#include "basic_test.h"
#include "kqueue_test.h"
#include "race_condition_test.h"
#include "sharded_lru_cache_test.h"
#include "stress_test.h"
#include "test_framework.h"

#include <algorithm>
#include <sys/resource.h>

// Raise fd limit on macOS where the default soft limit is 256.
// 138 tests with concurrent servers can exhaust this quickly.
static void RaiseFdLimit() {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        if (rl.rlim_cur < 4096) {
            rl.rlim_cur = std::min(rl.rlim_max, (rlim_t)4096);
            setrlimit(RLIMIT_NOFILE, &rl);
        }
    }
}


// Single entry point for the circuit-breaker feature family. Mirrors the
// order operators see when running individual CLI flags, so the umbrella
// invocation (`./test_runner circuit_breaker`) and the full sweep both
// produce stable, predictable output. Sub-suites split because the work
// landed across multiple development phases — they remain ONE feature.
void RunAllCircuitBreakerFamily() {
    CircuitBreakerTests::RunAllTests();
    CircuitBreakerComponentsTests::RunAllTests();
    CircuitBreakerIntegrationTests::RunAllTests();
    CircuitBreakerRetryBudgetTests::RunAllTests();
    CircuitBreakerWaitQueueDrainTests::RunAllTests();
    CircuitBreakerObservabilityTests::RunAllTests();
    CircuitBreakerReloadTests::RunAllTests();
}

// Single entry point for the proxy feature family — internal state-machine
// regressions plus the end-to-end engine tests. Both run the same proxy
// transaction code paths from different angles.
void RunAllProxyFamily() {
    ProxyTransactionInternalTests::RunAllTests();
    ProxyTests::RunAllTests();
}

// Single entry point for the DNS / dual-stack feature family. Same rationale
// as the other family wrappers — DnsResolver primitives + dual-stack
// integration are one feature split across two suites for readability.
void RunAllDnsFamily() {
    DnsResolverTests::RunAllTests();
    DualStackTests::RunAllTests();
}

// Single entry point for the auth feature family. Same rationale as
// RunAllCircuitBreakerFamily — multi-phase development produced multiple
// suites, but they're all the same feature. Order matches a bottom-up
// dependency walk: foundation → primitives → manager → integration →
// failure / reload / multi-issuer / WS / race → introspection → observability.
void RunAllAuthFamily() {
    AuthFoundationTests::RunAllTests();
    JwtVerifierTests::RunAllTests();
    JwksCacheTests::RunAllTests();
    OidcDiscoveryTests::RunAllTests();
    HeaderRewriterAuthTests::RunAllTests();
    AuthManagerTests::RunAllTests();
    AuthIntegrationTests::RunAllTests();
    AuthFailureModeTests::RunAllTests();
    AuthReloadTests::RunAllTests();
    AuthMultiIssuerTests::RunAllTests();
    AuthWebSocketUpgradeTests::RunAllTests();
    AuthRaceTests::RunAllTests();
    RouterAsyncMiddlewareTests::RunAllTests();
    IntrospectionCacheTests::RunAllTests();
    IntrospectionClientTests::RunAllTests();
    AuthIntrospectionIntegrationTests::RunAllTests();
    AuthObservabilityTests::RunAllTests();
}

void RunAllTest(){
    std::cout << "Run All Tests - Test Suite" << std::endl;
    // Run basic functional tests
    BasicTests::RunAllTests();

    // Skip stress in GitHub Actions PR-matrix runs — nightly-stress.yml
    // invokes `./test_runner stress` directly (the explicit-flag path
    // bypasses RunAllTest). Local runs and Codespaces (where
    // GITHUB_ACTIONS is unset) include stress so devs get full coverage.
    if (std::getenv("GITHUB_ACTIONS") == nullptr) {
        StressTests::RunStressTests();
    }

    // Run race condition tests
    RaceConditionTests::RunRaceConditionTests();

    // Run timeout tests
    TimeoutTests::RunAllTests();

    // Run config tests
    ConfigTests::RunAllTests();

    // Run ShardedLruCache utility tests
    ShardedLruCacheTests::RunAllTests();

    // Run focused internal HTTP/1 streaming regressions
    HttpInternalTests::RunAllTests();

    // Run HTTP tests
    HttpTests::RunAllTests();

    // Run WebSocket tests
    WebSocketTests::RunAllTests();

    // Run TLS tests
    TlsTests::RunAllTests();

    // Run CLI tests
    CliTests::RunAllTests();

    // Run focused internal HTTP/2 regressions
    Http2InternalTests::RunAllTests();

    // Run HTTP/2 tests
    Http2Tests::RunAllTests();

    // Run route trie and router pattern tests
    RouteTests::RunAllTests();

    // Run kqueue platform tests (skipped on Linux)
    KqueueTests::RunAllTests();

    // Run upstream connection pool tests
    UpstreamPoolTests::RunAllTests();

    // Proxy feature family (internal regressions + end-to-end engine).
    RunAllProxyFamily();

    // Run rate limit tests
    RateLimitTests::RunAllTests();

    // Circuit-breaker feature family (umbrella runs every CB sub-suite).
    RunAllCircuitBreakerFamily();

    // Auth feature family (umbrella runs every auth-related sub-suite —
    // foundation, JWT verifier, JWKS cache, OIDC discovery, header
    // rewriter overlay, AuthManager, integration, failure modes, reload,
    // multi-issuer, WebSocket upgrade, race, router async, introspection
    // cache + client + integration, observability).
    RunAllAuthFamily();

    // DNS / dual-stack feature family (transport layer, not inbound auth).
    RunAllDnsFamily();

    // H2 upstream client path (H2 codec, connection table, pool snapshots,
    // wire-level nghttp2 session tests).
    H2UpstreamTests::RunAllH2UpstreamTests();

    // Observability foundation — pure value-type tests (TraceId / SpanId /
    // TraceFlags / TraceState / SpanContext / LabelSet / AttrValue).
    ObservabilityFoundationTests::RunAllTests();

    // Observability tracer / sampler / span lifecycle tests — pure
    // in-process (no I/O); uses InMemorySpanProcessor.
    ObservabilityTracerTests::RunAllTests();

    // Observability metrics tests — Counter / Histogram / Meter /
    // MeterProvider + cardinality registry.
    ObservabilityMetricsTests::RunAllTests();

    // Observability manager + middleware tests — snapshot register-
    // and-count, FinalizeFromSnapshot CAS gate, KillOutstandingSnapshots,
    // Reload live-flag flipping, end-to-end middleware.
    ObservabilityManagerTests::RunAllTests();

    // W3C Trace Context propagator tests — pure value-type tests for
    // traceparent / tracestate parse + serialize + Inject / Extract.
    ObservabilityPropagatorTests::RunAllTests();

    // Jaeger uber-trace-id propagator tests — parse 128/64-bit ids,
    // sampled flag, malformed-input rejection.
    ObservabilityJaegerPropagatorTests::RunAllTests();

    // Export pipeline tests — BatchSpanProcessor (worker thread + queue
    // overflow + shutdown propagation), PeriodicMetricReader (interval
    // worker), OtlpHttpExporter (OTLP/JSON serialization + lifecycle
    // hooks + controlled-merge reload).
    ObservabilityExportPipelineTests::RunAllTests();

    // Prometheus exporter rendering — sanitization, content-type, format
    // selection, counter / gauge / histogram exposition + OpenMetrics.
    ObservabilityPrometheusTests::RunAllTests();

    // Observability config schema — JSON load, Validate /
    // ValidateHotReloadable splits, MakeMetricsHandler runtime gate.
    ObservabilityConfigTests::RunAllTests();

    // Shutdown drain — finalize CAS gate, KillOutstandingSnapshots
    // counter drain, BeginShutdown idempotency.
    ObservabilityShutdownTests::RunAllTests();

    // Link/kill protocol — ProxyTransaction implements
    // UpstreamTransactionLink; the kill loop reaches linked txs.
    ObservabilityLinkKillTests::RunAllTests();

    // IssueTraceContext outbound injection (JWKS / OIDC / introspection
    // / OTLP) — strip-and-replace W3C contract.
    ObservabilityIssueInjectTests::RunAllTests();

    // Cross-cutting stress / lifecycle / race tests — concurrent
    // finalize CAS, register/finalize churn, kill loop tolerance,
    // concurrent counter add, reload + read race, manager cycle.
    ObservabilityStressTests::RunAllTests();

    // Observability end-to-end tests — boot a real HttpServer, install
    // the observability manager + middleware, send TCP-level HTTP
    // requests, assert spans are captured by the InMemorySpanProcessor.
    ObservabilityE2ETests::RunAllTests();

    // Self-handler shutdown helper — `ScheduleStopAfterCurrentResponse`
    // delivers the response then schedules `Stop()` on the conn dispatcher
    // without deadlocking the calling handler.
    ObservabilitySelfHandlerTests::RunAllTests();

    // Per-attempt CLIENT span on the proxy path — fresh span_id per
    // attempt, status_code attribute, error.type on retry-rejecting
    // outcomes, observability-disabled passthrough.
    ObservabilityProxyClientTests::RunAllTests();

    // Auth-path observability — `traceparent` injection on the IdP
    // hop and `auth.idp_check` INTERNAL span (or `auth.pending_*`
    // events on the SERVER span when the feature flag is off).
    ObservabilityAuthTraceTests::RunAllTests();

    // Catalogued metrics — every instrument is registered at Init(),
    // HTTP server emit sites surface body sizes + active_requests,
    // kill loop bumps the self-metric.
    ObservabilityCatalogTests::RunAllTests();

    // Kill-loop invariant guards — kill_marshals_in_flight_ bump /
    // decrement on cross-thread marshal, FinalizeFromSnapshot CAS
    // resolves multi-thread races, snapshots_killed_on_timeout
    // counter accuracy.
    ObservabilityKillMarshalTests::RunAllTests();

    // Per-message WS observability — `traces.websocket_messages` gate,
    // control-frame skip, fragmented-message single span, install-once
    // rebind reject.
    ObservabilityWsMessagesTests::RunAllTests();

    // Self-metric emit — `reactor.otel.cardinality_overflow` slow + fast
    // path counter bumps, null-manager safety, `reactor.otel.export.duration`
    // {signal} label wiring.
    ObservabilitySelfMetricsTests::RunAllTests();

    // Connection-level transport / protocol metrics — net.connections.*,
    // http.connections.active{protocol} latches at accept / H1-first-parse /
    // H2-preface / WS-upgrade, dtor decrement symmetry.
    ObservabilityConnectionMetricsTests::RunAllTests();

    // Upstream pool gauge / histogram emits — connections.idle/active
    // UpDownCounters across every transition site, checkout.wait.duration
    // outcomes (immediate / created / queued_satisfied / rejected /
    // cancelled / queue_timeout), and shutdown / eviction drain-to-zero
    // invariants.
    ObservabilityPoolGaugesTests::RunAllTests();

    // Middleware-layer emit (DNS resolver + rate-limit manager) —
    // reactor.dns.resolves{outcome} closed-set enum, rate-limit
    // decisions {admit/reject/dry_run_reject}, tokens histogram,
    // null-manager safety.
    ObservabilityMiddlewareMetricsTests::RunAllTests();

    // Streaming request body — ChunkQueueBodyStream unit tests, watermark
    // callbacks, RetryPolicy idempotency gate, and integration tests
    // exercising Streaming-mode route handlers with real HTTP/1.1 clients.
    StreamingRequestTests::RunAllStreamingRequestTests();

    // HTTP/2 trailer sanitizer — IsForbiddenH2TrailerName, per-field
    // classification, outbound emit filtering, and integration tests
    // verifying trailing HEADERS frames reach a real H2 client.
    H2TrailerTests::RunAllH2TrailerTests();

    // gRPC pure-logic unit tests — status / timeout / synthesis /
    // classifier helpers. No I/O, no fixtures.
    GrpcTests::RunAllTests();

    // gRPC proxy wire-level tests — buffered-trailer emit, Trailers-Only
    // synthesis, classifier sentinel short-circuit, grpc-web non-
    // classification. Real H2 sockets via TrailerAwareHttp2Client.
    GrpcProxyTests::RunAllTests();

    // gRPC observability + trailer-status retry tests — OTel rpc.*
    // attribute / histogram emission, rpc.method cardinality cap,
    // GRPC UNAVAILABLE trailer-driven retry, pushback semantics.
    GrpcObsTests::RunAllTests();

    // gRPC-Web bridge tests — per-request fields, HttpResponse helpers
    // (ClearTrailerState / ClearPreservedContentLength / MarkGrpcWebRewritten),
    // base64 DecodeStandard, classifier + bridge body behaviour.
    GrpcWebTests::RunAllTests();

    // gRPC-Web edge cases, race conditions, memory-safety, and performance
    // tests — boundary conditions, concurrent requests, cleanup validation,
    // and throughput benchmarks NOT covered by grpc_web_test.h.
    GrpcWebEdgeTests::RunAllTests();

    std::cout << "====================================\n" << std::endl;
}

void PrintUsage(const char* program_name) {
    std::cout << "Usage: " << program_name << " [OPTIONS]" << std::endl;
    std::cout << "\nOptions:" << std::endl;
    std::cout << "  basic,   -b    Run basic functional tests only" << std::endl;
    std::cout << "  stress,  -s    Run stress tests only (100 concurrent clients)" << std::endl;
    std::cout << "  race,    -r    Run race condition tests only" << std::endl;
    std::cout << "  timeout, -t    Run timeout/idle connection tests only" << std::endl;
    std::cout << "  config,  -c    Run configuration tests only" << std::endl;
    std::cout << "  http,    -H    Run HTTP layer tests only" << std::endl;
    std::cout << "  ws,      -w    Run WebSocket layer tests only" << std::endl;
    std::cout << "  tls,     -T    Run TLS/SSL tests only" << std::endl;
    std::cout << "  cli,     -C    Run CLI entry point tests only" << std::endl;
    std::cout << "  http2,   -2    Run HTTP/2 tests only" << std::endl;
    std::cout << "  route,   -R    Run route trie/router pattern tests only" << std::endl;
    std::cout << "  kqueue,   -K    Run kqueue platform tests only (macOS; skipped on Linux)" << std::endl;
    std::cout << "  upstream, -U    Run upstream connection pool tests only" << std::endl;
    std::cout << "  proxy,    -P    Run the full proxy feature family (internal regressions + engine)" << std::endl;
    std::cout << "  rate_limit, -L  Run rate limit tests only" << std::endl;
    std::cout << std::endl;
    std::cout << "  circuit_breaker, -B  Run the full circuit-breaker feature family" << std::endl;
    std::cout << "                       (state machine + components + integration +" << std::endl;
    std::cout << "                        retry budget + drain + observability + reload)" << std::endl;
    std::cout << std::endl;
    std::cout << "  auth,        -A    Run the full auth feature family (umbrella —" << std::endl;
    std::cout << "                     runs every auth-related sub-suite). Use the" << std::endl;
    std::cout << "                     sub-flags below to drill into one aspect." << std::endl;
    std::cout << "  auth_foundation    Auth foundation sub-suite (token_hasher / claims /" << std::endl;
    std::cout << "                     policy matcher / config validation)" << std::endl;
    std::cout << "  jwt,         -J    JWT verifier unit tests" << std::endl;
    std::cout << "  jwks,        -j    JWKS cache unit tests" << std::endl;
    std::cout << "  oidc,        -O    OIDC discovery unit tests" << std::endl;
    std::cout << "  hrauth,      -W    Header rewriter auth overlay tests" << std::endl;
    std::cout << "  auth_mgr,    -M    AuthManager unit tests" << std::endl;
    std::cout << "  auth2,       -V    Auth integration tests (HttpServer + middleware)" << std::endl;
    std::cout << "  auth_fail,   -F    Auth failure mode tests" << std::endl;
    std::cout << "  auth_reload, -X    Auth reload tests" << std::endl;
    std::cout << "  auth_multi,  -I    Auth multi-issuer tests" << std::endl;
    std::cout << "  auth_ws,     -G    Auth WebSocket upgrade tests" << std::endl;
    std::cout << "  auth_race,   -Q    Auth race condition tests" << std::endl;
    std::cout << "  router_async,-N    Router async-middleware tests" << std::endl;
    std::cout << "  introspection_cache, -Y  Introspection cache unit tests" << std::endl;
    std::cout << "  lru_cache          ShardedLruCache utility tests" << std::endl;
    std::cout << "  intro_client, -y   Introspection client static-helper + AsyncPendingState tests" << std::endl;
    std::cout << "  auth_intro,  -Z    Introspection integration tests" << std::endl;
    std::cout << "  auth_observability, -o    Auth observability tests" << std::endl;
    std::cout << std::endl;
    std::cout << "  obs_foundation     Observability foundation value-type tests" << std::endl;
    std::cout << "                     (TraceId / SpanId / TraceFlags / TraceState /" << std::endl;
    std::cout << "                      SpanContext / LabelSet / AttrValue)" << std::endl;
    std::cout << "  obs_tracer         Observability tracer / sampler / span lifecycle" << std::endl;
    std::cout << "                     tests (Tracer / TracerProvider / Span / Sampler)" << std::endl;
    std::cout << "  obs_metrics        Observability metrics tests (Counter /" << std::endl;
    std::cout << "                     Histogram / Meter / MeterProvider + cardinality" << std::endl;
    std::cout << "                     registry)" << std::endl;
    std::cout << "  obs_mgr            Observability manager + middleware tests" << std::endl;
    std::cout << "                     (snapshot lifecycle, finalize CAS gate, kill" << std::endl;
    std::cout << "                      loop, Reload, end-to-end middleware)" << std::endl;
    std::cout << "  obs_e2e            Observability end-to-end tests (boot real" << std::endl;
    std::cout << "                     HttpServer, send HTTP requests, verify spans)" << std::endl;
    std::cout << "  obs_propagator     W3C Trace Context propagator tests" << std::endl;
    std::cout << "  obs_jaeger_propagator  Jaeger uber-trace-id propagator tests" << std::endl;
    std::cout << "                     (traceparent / tracestate parse + Inject)" << std::endl;
    std::cout << "  obs_export         Export pipeline tests (BatchSpanProcessor /" << std::endl;
    std::cout << "                     PeriodicMetricReader / OtlpHttpExporter)" << std::endl;
    std::cout << "  obs_prom           PrometheusExporter rendering tests (sanitize," << std::endl;
    std::cout << "                     counter / gauge / histogram exposition, OpenMetrics)" << std::endl;
    std::cout << "  obs_config         Observability config schema tests (JSON load," << std::endl;
    std::cout << "                     Validate, ValidateHotReloadable, MetricsHandler)" << std::endl;
    std::cout << "  obs_shutdown       Shutdown drain tests (CAS gate," << std::endl;
    std::cout << "                     KillOutstandingSnapshots drain, BeginShutdown idempotency)" << std::endl;
    std::cout << "  obs_linkkill       Observability link/kill protocol tests" << std::endl;
    std::cout << "                     (ProxyTransaction link, KillOutstandingSnapshots wiring)" << std::endl;
    std::cout << "  obs_issue          IssueTraceContext outbound injection tests" << std::endl;
    std::cout << "                     (JWKS / OIDC / introspection / OTLP traceparent strip+inject)" << std::endl;
    std::cout << "  obs_stress         Cross-cutting stress / race / lifecycle tests" << std::endl;
    std::cout << "                     (concurrent finalize CAS, churn drain, reload+read)" << std::endl;
    std::cout << "  obs_self_handler   Self-handler shutdown — `ScheduleStopAfterCurrentResponse`" << std::endl;
    std::cout << "                     delivers response then defers `Stop()` to conn dispatcher" << std::endl;
    std::cout << "  obs_proxy_client   Per-attempt CLIENT span on the proxy path —" << std::endl;
    std::cout << "                     fresh span_id per attempt, status / error.type, retry tree" << std::endl;
    std::cout << "  obs_auth_trace     Auth-path observability — traceparent injected on IdP" << std::endl;
    std::cout << "                     hop, auth.idp_check INTERNAL span (or pending_* events)" << std::endl;
    std::cout << "  obs_catalog        Catalogued metrics — instrument registration, HTTP" << std::endl;
    std::cout << "                     server body / active_requests emit, kill-loop self-metric" << std::endl;
    std::cout << "  obs_kill_marshal   Kill-loop invariant guards — inline vs cross-thread marshal" << std::endl;
    std::cout << "                     on kill_marshals_in_flight, finalize CAS race, kill counter" << std::endl;
    std::cout << "  obs_ws_messages    WebSocket per-message tracing — websocket_messages opt-in" << std::endl;
    std::cout << "                     gate, control-frame span skip, fragmented-message single" << std::endl;
    std::cout << "                     span, install-once rebind reject" << std::endl;
    std::cout << "  obs_self_metrics   OTel pipeline self-metrics — cardinality_overflow slow/" << std::endl;
    std::cout << "                     fast path emit, null-manager safety, export.duration" << std::endl;
    std::cout << "                     {signal} label wiring" << std::endl;
    std::cout << "  obs_connection_metrics  Connection transport / protocol gauges — net.connections.*" << std::endl;
    std::cout << "                          accept/close symmetry, http.connections.active{protocol}" << std::endl;
    std::cout << "                          latches at H1 first parse / H2 preface / WS handoff" << std::endl;
    std::cout << "  obs_pool_gauges    Upstream pool gauges — connections.idle/active UpDownCounters" << std::endl;
    std::cout << "                     across every transition site, checkout.wait.duration outcomes" << std::endl;
    std::cout << "                     (immediate / created / queued_satisfied / rejected /" << std::endl;
    std::cout << "                      cancelled / queue_timeout)" << std::endl;
    std::cout << "  obs_middleware_metrics  DNS resolves{outcome} closed-set enum, rate-limit" << std::endl;
    std::cout << "                          decisions{zone, decision} (admit/reject/dry_run_reject)," << std::endl;
    std::cout << "                          tokens histogram, null-manager safety guards" << std::endl;
    std::cout << std::endl;
    std::cout << "  streaming_request      Streaming request body tests — ChunkQueueBodyStream" << std::endl;
    std::cout << "                         unit tests (Push/Read, watermarks, WaitForData, Abort)," << std::endl;
    std::cout << "                         RetryPolicy idempotency gate, and Streaming-mode" << std::endl;
    std::cout << "                         route handler integration tests (H1 client)" << std::endl;
    std::cout << "  grpc                   gRPC pure-logic unit tests — status mapping /" << std::endl;
    std::cout << "                         timeout parser / synthesis helpers / classifier" << std::endl;
    std::cout << "  grpc_proxy             gRPC wire-level tests — buffered-trailer emit," << std::endl;
    std::cout << "                         Trailers-Only synthesis, classifier sentinel," << std::endl;
    std::cout << "                         grpc-web non-classification" << std::endl;
    std::cout << "  grpc_web               gRPC-Web bridge tests — per-request fields," << std::endl;
    std::cout << "                         HttpResponse helpers, base64 DecodeStandard," << std::endl;
    std::cout << "                         classifier + bridge body behaviour." << std::endl;
    std::cout << "  grpc_web_edge          gRPC-Web edge/race/memory/perf tests — boundary" << std::endl;
    std::cout << "                         conditions, concurrent requests, cleanup validation," << std::endl;
    std::cout << "                         and throughput benchmarks (GWE1–GWE24)." << std::endl;
    std::cout << "  grpc_obs               gRPC observability + trailer-status retry tests —" << std::endl;
    std::cout << "                         rpc.* OTel attribute / histogram emission," << std::endl;
    std::cout << "                         GRPC UNAVAILABLE retry, pushback semantics" << std::endl;
    std::cout << "  h2_trailer             H2 trailer sanitizer tests — IsForbiddenH2TrailerName," << std::endl;
    std::cout << "                         SanitizeHttp2TrailerField, outbound emit filtering," << std::endl;
    std::cout << "                         and trailing HEADERS integration (real H2 client)" << std::endl;
    std::cout << std::endl;
    std::cout << "  dns,         -D    Run the full DNS / dual-stack feature family" << std::endl;
    std::cout << "                     (DnsResolver primitives + dual-stack integration)" << std::endl;
    std::cout << "  dual_stack         Sub-suite — dual-stack integration only (OS-sensitive)" << std::endl;
    std::cout << "  dns_resolver       Sub-suite — DnsResolver primitives only (timing-sensitive)" << std::endl;
    std::cout << "  h2_upstream        H2 upstream client path — codec, H2ConnectionTable," << std::endl;
    std::cout << "                     pool snapshots, wire-level nghttp2 session tests" << std::endl;
    std::cout << "  help,        -h    Show this help message" << std::endl;
    std::cout << "\nNo arguments: Run all tests (full sweep — every suite above plus the dual_stack and DnsResolver suites)." << std::endl;
}

int main(int argc, char* argv[]) {
    RaiseFdLimit();
    std::cout << "Reactor Network Server - Test Suite" << std::endl;
    std::cout << "====================================\n" << std::endl;

    if(argc == 2){
        std::string mode = argv[1];

        // Run basic functional tests only
        if(mode == "basic" || mode == "-b"){
            BasicTests::RunAllTests();
        // Run stress tests
        }else if(mode == "stress" || mode == "-s"){
            StressTests::RunStressTests();
        // Run race condition tests
        }else if(mode == "race" || mode == "-r"){
            RaceConditionTests::RunRaceConditionTests();
        // Run timeout tests
        }else if(mode == "timeout" || mode == "-t"){
            TimeoutTests::RunAllTests();
        // Run config tests
        }else if(mode == "config" || mode == "-c"){
            ConfigTests::RunAllTests();
        // Run HTTP tests
        }else if(mode == "http" || mode == "-H"){
            HttpInternalTests::RunAllTests();
            HttpTests::RunAllTests();
        // Run WebSocket tests
        }else if(mode == "ws" || mode == "-w"){
            WebSocketTests::RunAllTests();
        // Run TLS tests
        }else if(mode == "tls" || mode == "-T"){
            TlsTests::RunAllTests();
        // Run CLI tests
        }else if(mode == "cli" || mode == "-C"){
            CliTests::RunAllTests();
        // Run HTTP/2 tests
        }else if(mode == "http2" || mode == "-2"){
            Http2InternalTests::RunAllTests();
            Http2Tests::RunAllTests();
        // Run route trie / router pattern tests
        }else if(mode == "route" || mode == "-R"){
            RouteTests::RunAllTests();
        // Run kqueue platform tests
        }else if(mode == "kqueue" || mode == "-K"){
            KqueueTests::RunAllTests();
        // Run upstream connection pool tests
        }else if(mode == "upstream" || mode == "-U"){
            UpstreamPoolTests::RunAllTests();
        // Run the full proxy feature family (internal proxy-transaction
        // regressions + end-to-end proxy engine tests).
        }else if(mode == "proxy" || mode == "-P"){
            RunAllProxyFamily();
        // Run rate limit tests
        }else if(mode == "rate_limit" || mode == "-L"){
            RateLimitTests::RunAllTests();
        // Run the full circuit-breaker feature family — calls every CB
        // sub-suite via RunAllCircuitBreakerFamily(). Sub-suites stay
        // accessible by name through the no-arg full sweep; individual
        // CLI flags for sub-suites are not currently exposed.
        }else if(mode == "circuit_breaker" || mode == "-B"){
            RunAllCircuitBreakerFamily();
        // Run the full auth feature family — calls every auth-related
        // sub-suite via RunAllAuthFamily(). Use the sub-flags below
        // (auth_foundation, jwt, jwks, oidc, hrauth, auth_mgr, auth2,
        // auth_fail, auth_reload, auth_multi, auth_ws, auth_race,
        // router_async, introspection_cache, intro_client, auth_intro,
        // auth_observability) to drill into a specific aspect.
        }else if(mode == "auth" || mode == "-A"){
            RunAllAuthFamily();
        // Run only the auth foundation sub-suite (token_hasher + base64url env
        // auto-detect + scope extractors). Was previously the `auth` flag —
        // the umbrella now lives under `auth`.
        }else if(mode == "auth_foundation"){
            AuthFoundationTests::RunAllTests();
        // Run JWT verifier unit tests
        }else if(mode == "jwt" || mode == "-J"){
            JwtVerifierTests::RunAllTests();
        // Run JWKS cache unit tests
        }else if(mode == "jwks" || mode == "-j"){
            JwksCacheTests::RunAllTests();
        // Run OIDC discovery unit tests
        }else if(mode == "oidc" || mode == "-O"){
            OidcDiscoveryTests::RunAllTests();
        // Run header rewriter auth overlay tests
        }else if(mode == "hrauth" || mode == "-W"){
            HeaderRewriterAuthTests::RunAllTests();
        // Run AuthManager unit tests
        }else if(mode == "auth_mgr" || mode == "-M"){
            AuthManagerTests::RunAllTests();
        // Run auth integration tests
        }else if(mode == "auth2" || mode == "-V"){
            AuthIntegrationTests::RunAllTests();
        // Run auth failure mode tests
        }else if(mode == "auth_fail" || mode == "-F"){
            AuthFailureModeTests::RunAllTests();
        // Run auth reload tests
        }else if(mode == "auth_reload" || mode == "-X"){
            AuthReloadTests::RunAllTests();
        // Run auth multi-issuer tests
        }else if(mode == "auth_multi" || mode == "-I"){
            AuthMultiIssuerTests::RunAllTests();
        // Run auth WebSocket upgrade tests
        }else if(mode == "auth_ws" || mode == "-G"){
            AuthWebSocketUpgradeTests::RunAllTests();
        // Run auth race condition tests
        }else if(mode == "auth_race" || mode == "-Q"){
            AuthRaceTests::RunAllTests();
        // Run router async-middleware tests
        }else if(mode == "router_async" || mode == "-N"){
            RouterAsyncMiddlewareTests::RunAllTests();
        // Run introspection cache unit tests
        }else if(mode == "introspection_cache" || mode == "-Y"){
            IntrospectionCacheTests::RunAllTests();
        // Run ShardedLruCache utility tests
        }else if(mode == "lru_cache"){
            ShardedLruCacheTests::RunAllTests();
        // Run introspection client static-helper + AsyncPendingState unit tests
        }else if(mode == "intro_client" || mode == "-y"){
            IntrospectionClientTests::RunAllTests();
        // Run introspection integration tests
        }else if(mode == "auth_intro" || mode == "-Z"){
            AuthIntrospectionIntegrationTests::RunAllTests();
        // Run the full DNS / dual-stack feature family — DnsResolver
        // primitives + dual-stack integration via RunAllDnsFamily().
        }else if(mode == "dns" || mode == "-D"){
            RunAllDnsFamily();
        // Run only the dual-stack integration sub-suite (sockets / IPv6
        // bind / hostname rejection / Reload integration). OS-sensitive;
        // exercised on the macOS CI subset. The DnsResolver primitives
        // are pure-logic + timing-sensitive — flaky on shared runners,
        // so they live behind the `dns` umbrella for the no-arg full
        // sweep (Linux) and the `dns_resolver` sub-flag for local dev.
        }else if(mode == "dual_stack"){
            DualStackTests::RunAllTests();
        // Run only the DnsResolver primitives sub-suite.
        }else if(mode == "dns_resolver"){
            DnsResolverTests::RunAllTests();
        // Run only TSAN-instrumented dual-stack stop/reload/destruction tests
        }else if(mode == "dual_stack_tsan"){
            DualStackTests::RunTSANTests();
        // Run auth observability tests
        }else if(mode == "auth_observability" || mode == "-o"){
            AuthObservabilityTests::RunAllTests();
        // Run H2 upstream client path tests (codec, connection table, pool
        // snapshots, wire-level nghttp2 session tests).
        }else if(mode == "h2_upstream"){
            H2UpstreamTests::RunAllH2UpstreamTests();
        // Run observability foundation value-type tests (TraceId / SpanId /
        // TraceFlags / TraceState / SpanContext / LabelSet / AttrValue).
        }else if(mode == "obs_foundation"){
            ObservabilityFoundationTests::RunAllTests();
        // Run observability tracer / sampler / span lifecycle tests.
        }else if(mode == "obs_tracer"){
            ObservabilityTracerTests::RunAllTests();
        // Run observability metrics tests (Counter / Histogram /
        // Meter / MeterProvider + cardinality registry).
        }else if(mode == "obs_metrics"){
            ObservabilityMetricsTests::RunAllTests();
        // Run observability manager + middleware tests (snapshot
        // lifecycle, FinalizeFromSnapshot CAS gate, kill loop,
        // Reload, middleware end-to-end).
        }else if(mode == "obs_mgr"){
            ObservabilityManagerTests::RunAllTests();
        // Run observability end-to-end tests (boot real HttpServer,
        // install observability manager + middleware, send real HTTP
        // requests, assert spans captured).
        }else if(mode == "obs_e2e"){
            ObservabilityE2ETests::RunAllTests();
        // Run W3C Trace Context propagator tests (traceparent /
        // tracestate parse + serialize + Inject / Extract).
        }else if(mode == "obs_propagator"){
            ObservabilityPropagatorTests::RunAllTests();
        // Run Jaeger uber-trace-id propagator tests.
        }else if(mode == "obs_jaeger_propagator"){
            ObservabilityJaegerPropagatorTests::RunAllTests();
        // Run export pipeline tests (BatchSpanProcessor /
        // PeriodicMetricReader / OtlpHttpExporter).
        }else if(mode == "obs_export"){
            ObservabilityExportPipelineTests::RunAllTests();
        // Run PrometheusExporter rendering tests (sanitization,
        // counter / gauge / histogram exposition + OpenMetrics).
        }else if(mode == "obs_prom"){
            ObservabilityPrometheusTests::RunAllTests();
        // Run observability config schema + MakeMetricsHandler tests.
        }else if(mode == "obs_config"){
            ObservabilityConfigTests::RunAllTests();
        // Run observability shutdown drain / kill loop tests.
        }else if(mode == "obs_shutdown"){
            ObservabilityShutdownTests::RunAllTests();
        // Run observability link/kill protocol tests.
        }else if(mode == "obs_linkkill"){
            ObservabilityLinkKillTests::RunAllTests();
        // Run IssueTraceContext outbound injection tests.
        }else if(mode == "obs_issue"){
            ObservabilityIssueInjectTests::RunAllTests();
        // Run observability cross-cutting stress / race tests.
        }else if(mode == "obs_stress"){
            ObservabilityStressTests::RunAllTests();
        // Self-handler shutdown helper tests.
        }else if(mode == "obs_self_handler"){
            ObservabilitySelfHandlerTests::RunAllTests();
        // Per-attempt CLIENT span on the proxy path.
        }else if(mode == "obs_proxy_client"){
            ObservabilityProxyClientTests::RunAllTests();
        // Auth-path observability — traceparent + auth.idp_check span.
        }else if(mode == "obs_auth_trace"){
            ObservabilityAuthTraceTests::RunAllTests();
        // Catalogued metrics — instrument registration + HTTP server
        // emit + kill-loop self-metric.
        }else if(mode == "obs_catalog"){
            ObservabilityCatalogTests::RunAllTests();
        // Kill-loop invariant guards — kill_marshals_in_flight_
        // bump / decrement + FinalizeFromSnapshot CAS +
        // snapshots_killed_on_timeout.
        }else if(mode == "obs_kill_marshal"){
            ObservabilityKillMarshalTests::RunAllTests();
        // Per-message WS observability.
        }else if(mode == "obs_ws_messages"){
            ObservabilityWsMessagesTests::RunAllTests();
        // Self-metric emit — cardinality_overflow + export.duration{signal}.
        }else if(mode == "obs_self_metrics"){
            ObservabilitySelfMetricsTests::RunAllTests();
        // Connection-level transport + protocol gauges + accepted counter.
        }else if(mode == "obs_connection_metrics"){
            ObservabilityConnectionMetricsTests::RunAllTests();
        // Upstream pool gauge + checkout-wait histogram emits.
        }else if(mode == "obs_pool_gauges"){
            ObservabilityPoolGaugesTests::RunAllTests();
        // Middleware-layer emit: DNS resolves + rate-limit decisions/tokens.
        }else if(mode == "obs_middleware_metrics"){
            ObservabilityMiddlewareMetricsTests::RunAllTests();
        // Streaming request body — ChunkQueueBodyStream unit tests + integration.
        }else if(mode == "streaming_request"){
            StreamingRequestTests::RunAllStreamingRequestTests();
        // H2 trailer sanitizer — per-field classification + integration.
        }else if(mode == "h2_trailer"){
            H2TrailerTests::RunAllH2TrailerTests();
        // gRPC pure-logic unit tests.
        }else if(mode == "grpc"){
            GrpcTests::RunAllTests();
        // gRPC wire-level integration tests.
        }else if(mode == "grpc_proxy"){
            GrpcProxyTests::RunAllTests();
        // gRPC observability + trailer-status retry tests.
        }else if(mode == "grpc_obs"){
            GrpcObsTests::RunAllTests();
        // gRPC-Web bridge tests.
        }else if(mode == "grpc_web"){
            GrpcWebTests::RunAllTests();
        // gRPC-Web edge cases, race conditions, memory safety, and performance.
        }else if(mode == "grpc_web_edge"){
            GrpcWebEdgeTests::RunAllTests();
        // Show help
        }else if(mode == "help" || mode == "-h" || mode == "--help"){
            PrintUsage(argv[0]);
            return 0;
        }else{
            std::cout << "Error: Unknown option '" << mode << "'\n" << std::endl;
            PrintUsage(argv[0]);
            return 1;
        }
    }else if(argc > 2){
        std::cout << "Error: Too many arguments\n" << std::endl;
        PrintUsage(argv[0]);
        return 1;
    }else{
        RunAllTest();
    }


    // Print test summary
    TestFramework::PrintResults();

    auto passed_count = std::count_if(TestFramework::results.begin(),
                                      TestFramework::results.end(),
                                      [](const TestFramework::TestResult& r) { return r.passed; });
    return (static_cast<size_t>(passed_count) == TestFramework::results.size()) ? 0 : 1;
}
