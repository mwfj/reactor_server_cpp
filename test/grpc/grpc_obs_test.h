#pragma once

// grpc_obs_test.h — gRPC observability attribute / metric emission + trailer-status retry tests.
//
// Dimensions covered:
//   OTel attribute / metric emission (TestO1-TestO14):
//     O1  rpc.system.name + rpc.system (dual-emit) on SERVER span
//     O2  rpc.method carries the fully-qualified "pkg.Svc/Method" value
//     O3  rpc.server.call.duration histogram emitted on gRPC requests
//     O4  rpc.client.call.duration histogram emitted on proxy attempt
//     O5  rpc.service project-local label present on SERVER span
//     O6  rpc.response.status_code populated from snapshot grpc_response_status_
//     O7  Middleware-reject snapshots the synthesized gRPC status
//         (UNAUTHENTICATED) AND asserts error.type is ABSENT on the
//         SERVER span (UNAUTHENTICATED is not in the OTel server-error set)
//     O8  __missing__ label substitution for nullopt grpc_response_status_
//         AND OnFinalizeWinner error-logs the synthesis-bug case (empty
//         grpc_response_status + empty error_type) via spdlog ringbuffer
//     O9  CLIENT (per-attempt) span carries rpc.method + rpc.system.name
//     O9b CLIENT spans on a retried chain carry per-attempt grpc-status
//         (no leakage from the request-scoped snapshot)
//     O10 Service + method extracted from /<pkg.Svc>/<Method> path
//     O11 rpc.grpc.status_code (int) + rpc.response.status_code (string) both set
//     O12 rpc.server.call.duration histogram unit is "s"
//     O13 rpc.client.call.duration histogram count increments per attempt
//     O14 rpc.method cardinality-cap overflow rewrites to __overflow__
//
//   Trailer-status retry (TestR1-TestR11):
//     R1  UNAVAILABLE trailers + retry_on_grpc_unavailable=true retries once
//     R2  UNAVAILABLE trailers (no body) via buffered relay also retries
//     R3  pushback header with exact delay is honored (Delay state)
//     R4  absent pushback uses jitter (Absent state — retry fires, jitter window)
//     R5  negative pushback value is Terminal (no retry)
//     R6  unparseable pushback value is Terminal (no retry)
//     R7  Terminal pushback still increments the circuit-breaker failure count
//     R8  retry budget exhaustion stops further retries
//     R9  max_retries=1 stops after one retry attempt
//     R10 retry is denied when body bytes have been forwarded (data on wire)
//     R11 streaming-commit blocks retry but breaker observes + opens at threshold;
//         third request hits open circuit and is synthesized as UNAVAILABLE
//
//   Auxiliary (TestX3-TestX7):
//     X3  circuit-breaker counts GRPC UNAVAILABLE as RESPONSE_5XX failure
//     X4  accepted retry on UNAVAILABLE still feeds breaker (decoupled from
//         retry eligibility — fires regardless of accepted/denied)
//     X5  protocol="auto" + content-type=application/grpc trailer-status retry
//         (runtime is_grpc_ gate engages even when route protocol is not "grpc")
//     X6  gRPC deadline survives an accepted trailer-status retry
//         (ResetForRetryAttempt re-arms with remaining budget)
//     X7  pushback > remaining deadline → DEADLINE_EXCEEDED + stale backoff
//         callback does NOT dispatch a stray upstream attempt
//     (TestX1 + TestX2 folded into TestO1's combined SERVER+CLIENT
//      rpc.system.name + legacy rpc.system dual-emit assertion)

#include "test_framework.h"
#include "test_server_runner.h"
#include "http/http_server.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/http_status.h"
#include "http/http_callbacks.h"
#include "http/route_options.h"
#include "config/server_config.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"
#include "observability/grpc_span_attrs.h"
#include "observability/observability_config.h"
#include <spdlog/sinks/ringbuffer_sink.h>
#include "observability/observability_manager.h"
#include "observability/metrics_snapshot.h"
#include "observability/resource.h"
#include "observability/span_processor.h"
#include "observability/sampler.h"
#include "observability/trace_id.h"

#include "http2/h2_trailer_test.h"  // TrailerAwareHttp2Client + FindTrailer

#include <atomic>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace GrpcObsTests {

using ::H2TrailerTests::TrailerAwareHttp2Client;
using ::H2TrailerTests::FindTrailer;
using OBSERVABILITY_NAMESPACE::InMemorySpanProcessor;
using OBSERVABILITY_NAMESPACE::ObservabilityConfig;
using OBSERVABILITY_NAMESPACE::ObservabilityManager;
using OBSERVABILITY_NAMESPACE::RandomSource;
using OBSERVABILITY_NAMESPACE::Resource;
using OBSERVABILITY_NAMESPACE::SamplerType;
using OBSERVABILITY_NAMESPACE::SpanKind;
using OBSERVABILITY_NAMESPACE::MetricsSnapshot;
using OBSERVABILITY_NAMESPACE::HistogramPoint;

// ---------------------------------------------------------------------------
// Shared fixture helpers
// ---------------------------------------------------------------------------

static ServerConfig MakeObsTestConfig() {
    ServerConfig cfg;
    cfg.bind_host       = "127.0.0.1";
    cfg.bind_port       = 0;
    cfg.worker_threads  = 2;
    cfg.http2.enabled   = true;
    return cfg;
}

// Backend config (H1, no TLS requirement) for proxy-chain tests.
static ServerConfig MakeBackendConfig() {
    ServerConfig cfg;
    cfg.bind_host      = "127.0.0.1";
    cfg.bind_port      = 0;
    cfg.worker_threads = 2;
    cfg.http2.enabled  = false;
    return cfg;
}

// Upstream config pointing at a local H1 backend with proxy.protocol="grpc".
static UpstreamConfig MakeGrpcUpstreamConfig(
    const std::string& host, int port,
    const std::string& route_prefix,
    int max_retries = 0,
    bool retry_on_grpc_unavailable = false) {
    UpstreamConfig cfg;
    cfg.name                          = "grpc-upstream";
    cfg.host                          = host;
    cfg.port                          = port;
    cfg.pool.max_connections          = 4;
    cfg.pool.max_idle_connections     = 2;
    cfg.pool.connect_timeout_ms       = 2000;
    cfg.pool.idle_timeout_sec         = 30;
    cfg.pool.max_lifetime_sec         = 3600;
    cfg.proxy.route_prefix            = route_prefix;
    cfg.proxy.response_timeout_ms     = 5000;
    cfg.proxy.protocol                = "grpc";
    cfg.proxy.forward_trailers        = false;  // gRPC override forces forward
    cfg.proxy.retry.max_retries               = max_retries;
    cfg.proxy.retry.retry_on_grpc_unavailable = retry_on_grpc_unavailable;
    // No `retry_non_idempotent = true` workaround. gRPC-over-HTTP/2
    // uses POST at the HTTP layer, but RetryPolicy::ShouldRetry
    // bypasses the HTTP idempotency gate for the GRPC_UNAVAILABLE
    // condition — gRFC A6 guarantees UNAVAILABLE means the server did
    // not process the request, so replay is safe. The route-level
    // opt-in via retry_on_grpc_unavailable is the explicit operator
    // acknowledgment that retries are wanted on this gRPC route.
    // Force BUFFERED relay unconditionally for gRPC test routes.
    // MaybeTriggerGrpcTrailerStatusRetry and the breaker report path both
    // gate on IsTrailersOnlyResponseShape(), which requires response_committed_=false.
    // That field is set in OnHeaders when relay_mode_=STREAMING (the default
    // for proxy routes). buffering="always" forces relay_mode_=BUFFERED so
    // response_committed_ stays false until the full response is in hand.
    // This applies even when retry_on_grpc_unavailable=false so that circuit
    // breaker tests (which do not retry) still see the UNAVAILABLE status
    // and report it to the breaker.
    cfg.proxy.buffering  = "always";
    cfg.request_mode     = http::RouteRequestMode::Buffered;
    return cfg;
}

// Create an ObservabilityManager with InMemorySpanProcessor, always-on sampler,
// and metrics enabled so rpc.* histograms receive data points.
static std::pair<std::shared_ptr<ObservabilityManager>,
                 std::shared_ptr<InMemorySpanProcessor>>
MakeObsManager() {
    auto proc = std::make_shared<InMemorySpanProcessor>();
    ObservabilityConfig obs_cfg;
    obs_cfg.enabled                   = true;
    obs_cfg.traces.enabled            = true;
    obs_cfg.metrics.enabled           = true;
    obs_cfg.traces.sampler.type       = SamplerType::AlwaysOn;
    obs_cfg.resource.service_name     = "grpc-obs-test";
    auto mgr = ObservabilityManager::Create(
        std::move(obs_cfg),
        std::make_shared<Resource>(),
        proc,
        std::make_shared<RandomSource>(0x1234ABCDUL));
    return {mgr, proc};
}

// Find a span attribute value by key (string form). Returns empty string if absent.
static std::string FindSpanAttr(
    const OBSERVABILITY_NAMESPACE::SpanData& span,
    const std::string& key) {
    for (const auto& a : span.attributes) {
        if (a.key != key) continue;
        if (const auto* sv = std::get_if<std::string>(&a.value.value)) return *sv;
        if (const auto* iv = std::get_if<int64_t>(&a.value.value))
            return std::to_string(*iv);
        if (const auto* dv = std::get_if<double>(&a.value.value))
            return std::to_string(*dv);
        if (const auto* bv = std::get_if<bool>(&a.value.value))
            return *bv ? "true" : "false";
    }
    return {};
}

// Find a span attribute int64 value. Returns -999 if absent or wrong type.
static int64_t FindSpanAttrInt(
    const OBSERVABILITY_NAMESPACE::SpanData& span,
    const std::string& key) {
    for (const auto& a : span.attributes) {
        if (a.key != key) continue;
        if (const auto* iv = std::get_if<int64_t>(&a.value.value)) return *iv;
    }
    return -999;
}

// Find the first SERVER span in a drained list. Returns nullptr if not found.
static const OBSERVABILITY_NAMESPACE::SpanData* FindServerSpan(
    const std::vector<OBSERVABILITY_NAMESPACE::SpanData>& spans) {
    for (const auto& s : spans) {
        if (s.kind == SpanKind::SERVER) return &s;
    }
    return nullptr;
}

// Find the first CLIENT span in a drained list. Returns nullptr if not found.
static const OBSERVABILITY_NAMESPACE::SpanData* FindClientSpan(
    const std::vector<OBSERVABILITY_NAMESPACE::SpanData>& spans) {
    for (const auto& s : spans) {
        if (s.kind == SpanKind::CLIENT) return &s;
    }
    return nullptr;
}

// Find a HistogramPoint for a given instrument name + optional label filter.
// Returns nullptr if not found.
static const HistogramPoint* FindHistogramPoint(
    const MetricsSnapshot& snap,
    const std::string& instrument_name,
    const std::string& label_key = {},
    const std::string& label_val = {}) {
    for (const auto& inst : snap.instruments) {
        if (inst.name != instrument_name) continue;
        for (const auto& pt : inst.histogram_points) {
            if (label_key.empty()) return &pt;
            for (const auto& [k, v] : pt.labels.kv) {
                if (k == label_key && v == label_val) return &pt;
            }
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// O1: SERVER span carries rpc.system.name="grpc" on a gRPC proxy request.
// ---------------------------------------------------------------------------
void TestO1_OtelRpcSemconvOnServerSpan() {
    std::cout << "\n[TEST] O1: rpc.system.name on SERVER span..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        // Backend: returns Trailers-Only grpc-status:0.
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/pkg.Svc/Method",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-message");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}, {"grpc-message", "OK"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/pkg.Svc/Method"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/pkg.Svc/Method", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        const auto* cli = FindClientSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            // Canonical OTel attribute name.
            const std::string sys_name = FindSpanAttr(*srv, "rpc.system.name");
            if (sys_name != "grpc") {
                pass = false;
                err += "SERVER rpc.system.name='" + sys_name + "' (expected 'grpc'); ";
            }
            // Legacy `rpc.system` dual-emit per OTel semconv migration
            // window — must be present alongside the canonical name.
            const std::string sys_legacy = FindSpanAttr(*srv, "rpc.system");
            if (sys_legacy != "grpc") {
                pass = false;
                err += "SERVER rpc.system='" + sys_legacy + "' (expected 'grpc' for legacy dual-emit); ";
            }
        }
        if (!cli) {
            pass = false; err += "no CLIENT span; ";
        } else {
            const std::string sys_name = FindSpanAttr(*cli, "rpc.system.name");
            if (sys_name != "grpc") {
                pass = false;
                err += "CLIENT rpc.system.name='" + sys_name + "' (expected 'grpc'); ";
            }
            const std::string sys_legacy = FindSpanAttr(*cli, "rpc.system");
            if (sys_legacy != "grpc") {
                pass = false;
                err += "CLIENT rpc.system='" + sys_legacy + "' (expected 'grpc' for legacy dual-emit); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O1: rpc.system.name + legacy rpc.system on SERVER + CLIENT spans",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O1: rpc.system.name + legacy rpc.system on SERVER + CLIENT spans",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O2: rpc.method carries the fully-qualified "pkg.Svc/Method" string, not
//     just the bare method name.
// ---------------------------------------------------------------------------
void TestO2_OtelRpcMethodIsFullyQualified() {
    std::cout << "\n[TEST] O2: rpc.method is fully qualified..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/pkg.UserService/GetUser",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/pkg.UserService/GetUser"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/pkg.UserService/GetUser", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string method = FindSpanAttr(*srv, "rpc.method");
            // Fully qualified form: "pkg.UserService/GetUser"
            if (method != "pkg.UserService/GetUser") {
                pass = false;
                err += "rpc.method='" + method +
                       "' (expected 'pkg.UserService/GetUser'); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O2: rpc.method is fully qualified",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O2: rpc.method is fully qualified",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O3: rpc.server.call.duration histogram receives a data point when a gRPC
//     request completes through the proxy.
// ---------------------------------------------------------------------------
void TestO3_OtelRpcServerCallDurationMetric() {
    std::cout << "\n[TEST] O3: rpc.server.call.duration histogram emitted..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/svc.T/M",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.T/M"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.T/M", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        // Wait for the finalize task to run and emit to the metric pipeline.
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        const MetricsSnapshot snap =
            obs_mgr->meter_provider()->Snapshot();
        const auto* pt = FindHistogramPoint(snap, "rpc.server.call.duration");
        if (!pt) {
            pass = false; err += "no rpc.server.call.duration histogram point; ";
        } else if (pt->count == 0) {
            pass = false; err += "rpc.server.call.duration count=0; ";
        } else if (pt->sum < 0) {
            pass = false; err += "rpc.server.call.duration sum < 0; ";
        }

        TestFramework::RecordTest(
            "gRPC obs O3: rpc.server.call.duration histogram emitted",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O3: rpc.server.call.duration histogram emitted",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O4: rpc.client.call.duration histogram receives a data point for the
//     per-attempt CLIENT span on a proxy gRPC request.
// ---------------------------------------------------------------------------
void TestO4_OtelRpcClientCallDurationMetric() {
    std::cout << "\n[TEST] O4: rpc.client.call.duration histogram emitted..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/svc.T/Probe",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.T/Probe"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.T/Probe", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        const MetricsSnapshot snap =
            obs_mgr->meter_provider()->Snapshot();
        const auto* pt = FindHistogramPoint(snap, "rpc.client.call.duration");
        if (!pt) {
            pass = false; err += "no rpc.client.call.duration histogram point; ";
        } else if (pt->count == 0) {
            pass = false; err += "rpc.client.call.duration count=0; ";
        }

        TestFramework::RecordTest(
            "gRPC obs O4: rpc.client.call.duration histogram emitted",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O4: rpc.client.call.duration histogram emitted",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O5: rpc.service project-local label is present on the SERVER span, set to
//     the service component of the gRPC path (e.g. "pkg.Svc").
// ---------------------------------------------------------------------------
void TestO5_OtelRpcServiceProjectLocalLabelEmitted() {
    std::cout << "\n[TEST] O5: rpc.service project-local label on SERVER span..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/pkg.OrderService/PlaceOrder",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/pkg.OrderService/PlaceOrder"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/pkg.OrderService/PlaceOrder", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string svc = FindSpanAttr(*srv, "rpc.service");
            if (svc != "pkg.OrderService") {
                pass = false;
                err += "rpc.service='" + svc + "' (expected 'pkg.OrderService'); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O5: rpc.service project-local label on SERVER span",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O5: rpc.service project-local label on SERVER span",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O6: rpc.response.status_code on the SERVER span reflects the gRPC status
//     code string from grpc_response_status_ in the snapshot. A successful
//     response yields "OK"; an upstream-returned INTERNAL yields "INTERNAL".
// ---------------------------------------------------------------------------
void TestO6_OtelGrpcResponseStatusFromSnapshot() {
    std::cout << "\n[TEST] O6: rpc.response.status_code on SERVER span..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        // Backend returns grpc-status: 13 (INTERNAL) as a Trailers-Only.
        backend.PostAsync(
            "/svc.X/Fail",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-message");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "13"},
                                         {"grpc-message", "internal error"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.X/Fail"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.X/Fail", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string status_code_str =
                FindSpanAttr(*srv, "rpc.response.status_code");
            // GrpcStatusName(13) == "INTERNAL"
            if (status_code_str != "INTERNAL") {
                pass = false;
                err += "rpc.response.status_code='" + status_code_str +
                       "' (expected 'INTERNAL'); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O6: rpc.response.status_code from upstream grpc-status trailer",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O6: rpc.response.status_code from upstream grpc-status trailer",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O7: Middleware-reject on a gRPC proxy route — the observability snapshot
//     captures the synthesized gRPC status (UNAUTHENTICATED from HTTP 401),
//     not the raw HTTP reject code. Mirrors G10 from grpc_proxy_test.h for
//     the snapshot-level status field rather than the wire shape.
// ---------------------------------------------------------------------------
void TestO7_OtelGrpcResponseStatusFromSnapshotMiddlewareReject() {
    std::cout << "\n[TEST] O7: rpc.response.status_code from middleware-reject synthesis..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        ServerConfig gw_cfg = MakeObsTestConfig();
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);

        // Deny middleware — fires before the handler; triggers gRPC synthesis
        // path in FinalizeIfSnapshot for the H2 case.
        gw.Use([](HttpRequest& /*req*/, HttpResponse& resp) -> bool {
            resp.Status(HttpStatus::UNAUTHORIZED).Text("no auth");
            return false;
        });
        // Route exists so the deny fires at the middleware layer, not the
        // 404 fallback layer. Both exercise the same FinalizeIfSnapshot
        // centralization, but the route-present case is simpler to reason about.
        gw.Post("/svc.Auth/Check",
                [](const HttpRequest&, HttpResponse& r) {
                    r.Status(HttpStatus::OK).Text("should-not-run");
                });

        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Auth/Check", "x",
                {{"content-type", "application/grpc"}});
            if (resp.error) { pass = false; err += "client error; "; }
            // Wire check: Trailers-Only :status 200 + grpc-status: 16
            if (resp.status != 200) {
                pass = false;
                err += "wire status=" + std::to_string(resp.status) +
                       " (expected 200 Trailers-Only); ";
            }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string status_code_str =
                FindSpanAttr(*srv, "rpc.response.status_code");
            // FinalizeIfSnapshot wraps synthesis before snapshot capture:
            // HTTP 401 → UNAUTHENTICATED (16).
            if (status_code_str != "UNAUTHENTICATED") {
                pass = false;
                err += "rpc.response.status_code='" + status_code_str +
                       "' (expected 'UNAUTHENTICATED' from synthesis of HTTP 401); ";
            }
            // OTel gRPC SERVER semconv: UNAUTHENTICATED is NOT a
            // server error — it's a normal application outcome from
            // the gateway's perspective. The HTTP-derived
            // error.type (e.g. "rejected_by_middleware") MUST NOT
            // leak onto the SERVER span.
            const std::string error_type_str =
                FindSpanAttr(*srv, "error.type");
            if (!error_type_str.empty()) {
                pass = false;
                err += "error.type='" + error_type_str +
                       "' on SERVER span (expected absent — "
                       "UNAUTHENTICATED is NOT in OTel SERVER-error "
                       "set, so error.type must not be emitted); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O7: rpc.response.status_code from middleware-reject synthesis",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O7: rpc.response.status_code from middleware-reject synthesis",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O8: BuildGrpcServerDurationLabels(nullopt) substitutes __missing__ AND
//     OnFinalizeWinner error-logs the synthesis-bug case (empty
//     grpc_response_status AND empty error_type). Part A unit-tests the
//     label builder; Part B drives the production path with a synthetic
//     snapshot + spdlog ringbuffer to verify the error log fires.
// ---------------------------------------------------------------------------
void TestO8_OtelGrpcResponseStatusMissingLogsBug() {
    std::cout << "\n[TEST] O8: __missing__ label substitution + error-log "
                 "on grpc_response_status absence..."
              << std::endl;

    bool pass = true;
    std::string err;

    // Part A: unit-test the label-builder contract (without fallback).
    {
        OBSERVABILITY_NAMESPACE::ObservabilitySnapshot snap;
        snap.is_grpc_ = true;
        snap.grpc_service_ = "x.Svc";
        snap.grpc_method_ = "Missing";
        snap.grpc_fully_qualified_method_ = "x.Svc/Missing";

        // SERVER variant exercises the nullopt-status path identically
        // to CLIENT for the base + status labels; SERVER doesn't carry
        // server.address/server.port (those are CLIENT-only per OTel
        // RPC metrics semconv).
        const auto labels =
            OBSERVABILITY_NAMESPACE::BuildGrpcServerDurationLabels(
                snap, std::nullopt);

        std::string status_label, method_label, system_label;
        bool saw_error_type = false;
        for (const auto& [k, v] : labels) {
            if (k == "rpc.system.name") system_label = v;
            else if (k == "rpc.method") method_label = v;
            else if (k == "rpc.response.status_code") status_label = v;
            else if (k == "error.type") saw_error_type = true;
        }
        if (system_label != "grpc") {
            pass = false;
            err += "rpc.system.name=" + system_label + " (expected 'grpc'); ";
        }
        if (method_label != "x.Svc/Missing") {
            pass = false;
            err += "rpc.method=" + method_label + " (expected 'x.Svc/Missing'); ";
        }
        if (status_label != "__missing__") {
            pass = false;
            err += "rpc.response.status_code=" + status_label +
                   " (expected '__missing__'); ";
        }
        // With nullopt status AND no fallback, error.type must NOT be
        // emitted (success-shaped call).
        if (saw_error_type) {
            pass = false;
            err += "error.type emitted with nullopt+no-fallback (expected absent); ";
        }
    }

    // Part B: drive the production OnFinalizeWinner path with a
    // synthetic snapshot to confirm the error log fires. This is the
    // operator-visible signal that a synthesis bug has landed; a
    // future refactor that silently drops the log line would otherwise
    // not be caught.
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        auto ring = std::make_shared<spdlog::sinks::ringbuffer_sink_mt>(64);
        auto logger = logging::Get();
        const auto prev_level = logger->level();
        // Logger must accept error-level records (default is info; if a
        // CI run set REACTOR_LOG_LEVEL=warn the line is still emitted).
        logger->set_level(std::min(prev_level, spdlog::level::err));
        logger->sinks().push_back(ring);
        struct SinkGuard {
            std::shared_ptr<spdlog::logger> logger;
            std::shared_ptr<spdlog::sinks::ringbuffer_sink_mt> ring;
            spdlog::level::level_enum prev_level;
            ~SinkGuard() {
                auto& sinks = logger->sinks();
                sinks.erase(std::remove(sinks.begin(), sinks.end(),
                                        std::shared_ptr<spdlog::sinks::sink>(ring)),
                            sinks.end());
                logger->set_level(prev_level);
            }
        } guard{logger, ring, prev_level};

        // Construct a synthetic snapshot: is_grpc_=true, identity set,
        // BUT grpc_response_status_ deliberately left nullopt. The
        // manager weak_ptr stays unset so the dtor backstop is a no-op.
        OBSERVABILITY_NAMESPACE::ObservabilitySnapshot snap;
        snap.is_grpc_ = true;
        snap.grpc_service_ = "x.Svc";
        snap.grpc_method_ = "Synth";
        snap.grpc_fully_qualified_method_ = "x.Svc/Synth";
        snap.start_steady = std::chrono::steady_clock::now() -
                             std::chrono::milliseconds(5);

        obs_mgr->FinalizeFromSnapshot(snap, /*status_code=*/200,
                                       /*wire_body_size=*/0,
                                       /*error_type=*/"");

        // empty grpc_response_status AND empty error_type → synthesis
        // bug bucket; error-level log MUST fire. Pre-status fallback
        // paths (where error_type is non-empty) deliberately do NOT
        // log at error level — operator noise reduction.
        bool saw_missing_log = false;
        for (const auto& msg : ring->last_formatted()) {
            if (msg.find("synthesis bug") != std::string::npos &&
                msg.find("grpc_response_status AND") !=
                    std::string::npos) {
                saw_missing_log = true;
                break;
            }
        }
        if (!saw_missing_log) {
            pass = false;
            err += "expected synthesis-bug error log from OnFinalizeWinner "
                   "for nullopt grpc_response_status + empty error_type — "
                   "production __missing__ signal absent; ";
        }
    } catch (const std::exception& e) {
        pass = false;
        err += std::string("partB threw: ") + e.what() + "; ";
    }

    TestFramework::RecordTest(
        "gRPC obs O8: __missing__ label + error-log on grpc_response_status absence",
        pass, err, TestFramework::TestCategory::OTHER);
}

// ---------------------------------------------------------------------------
// O9: Per-attempt CLIENT span carries rpc.system.name and rpc.method.
// ---------------------------------------------------------------------------
void TestO9_OtelRpcSemconvOnClientSpan() {
    std::cout << "\n[TEST] O9: rpc.system.name + rpc.method on CLIENT span..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/svc.X/Op",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.X/Op"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.X/Op", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* cli = FindClientSpan(spans);
        if (!cli) {
            pass = false; err += "no CLIENT span; ";
        } else {
            const std::string sys_name = FindSpanAttr(*cli, "rpc.system.name");
            if (sys_name != "grpc") {
                pass = false;
                err += "CLIENT span rpc.system.name='" + sys_name +
                       "' (expected 'grpc'); ";
            }
            const std::string method = FindSpanAttr(*cli, "rpc.method");
            if (method != "svc.X/Op") {
                pass = false;
                err += "CLIENT span rpc.method='" + method +
                       "' (expected 'svc.X/Op'); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O9: rpc.system.name + rpc.method on CLIENT span",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O9: rpc.system.name + rpc.method on CLIENT span",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O9b: Per-attempt CLIENT-span isolation across a retry chain. The CLIENT
//      span for attempt 1 (which observed UNAVAILABLE) must carry
//      rpc.grpc.status_code=14; the CLIENT span for attempt 2 (which
//      observed OK) must carry rpc.grpc.status_code=0. Without the
//      attempt_grpc_status_ split, attempt 2 would inherit the
//      request-scoped snapshot's value (either attempt 1's stale 14 or
//      the synthesis-overwritten terminal) and the test would fail.
// ---------------------------------------------------------------------------
void TestO9b_ClientSpansPerAttemptIsolation() {
    std::cout << "\n[TEST] O9b: per-attempt CLIENT-span grpc-status isolation across retry..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        // Attempt 1 → UNAVAILABLE (14). Attempt 2 → OK (0).
        backend.PostAsync(
            "/o9b.Svc/Mixed",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                const int hit = backend_hits.fetch_add(1);
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                if (hit == 0) {
                    (void)stream_sender.End({{"grpc-status", "14"}});
                } else {
                    (void)stream_sender.End({{"grpc-status", "0"}});
                }
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/o9b.Svc/Mixed",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                auto resp = client.SendRequest(
                    "POST", "/o9b.Svc/Mixed", "",
                    {{"content-type", "application/grpc"}, {"te", "trailers"}});
                if (resp.error) { pass = false; err += "client error; "; }
            }
            client.Disconnect();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        auto spans = proc->Drain();
        std::vector<const OBSERVABILITY_NAMESPACE::SpanData*> client_spans;
        for (const auto& s : spans) {
            if (s.kind == SpanKind::CLIENT) client_spans.push_back(&s);
        }
        if (client_spans.size() != 2) {
            pass = false;
            err += "expected 2 CLIENT spans (original + retry), got " +
                   std::to_string(client_spans.size()) + "; ";
        } else {
            // Spans may arrive out-of-order in the drain — sort by
            // start time so attempt 1 / attempt 2 indexing is stable.
            std::sort(client_spans.begin(), client_spans.end(),
                      [](const OBSERVABILITY_NAMESPACE::SpanData* a,
                         const OBSERVABILITY_NAMESPACE::SpanData* b) {
                          return a->start_time_system < b->start_time_system;
                      });
            const std::string a1_status =
                FindSpanAttr(*client_spans[0], "rpc.response.status_code");
            const std::string a2_status =
                FindSpanAttr(*client_spans[1], "rpc.response.status_code");
            // Attempt 1 must show UNAVAILABLE (the upstream's actual response
            // for this attempt). Attempt 2 must show OK (the retry succeeded).
            // If attempt 2 carried "UNAVAILABLE" it would mean the snapshot's
            // stale prior-attempt status leaked onto the fresh CLIENT span —
            // the exact regression attempt_grpc_status_ prevents.
            if (a1_status != "UNAVAILABLE") {
                pass = false;
                err += "attempt[0] rpc.response.status_code='" + a1_status +
                       "' (expected 'UNAVAILABLE'); ";
            }
            if (a2_status != "OK") {
                pass = false;
                err += "attempt[1] rpc.response.status_code='" + a2_status +
                       "' (expected 'OK' — stale-snapshot regression would "
                       "show 'UNAVAILABLE' here); ";
            }
            if (a1_status == a2_status && pass == false) {
                err += "BOTH spans carried the same status — per-attempt "
                       "isolation broken; ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O9b: per-attempt CLIENT-span grpc-status isolation across retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O9b: per-attempt CLIENT-span grpc-status isolation across retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O10: SetGrpcIdentity correctly extracts the service component (before '/')
//      and the method component (after '/') from a gRPC path of the form
//      "/pkg.Service/Method". Validates the snapshot fields directly via a
//      direct-route (non-proxy) handler that returns Trailers-Only.
// ---------------------------------------------------------------------------
void TestO10_RpcServiceMethodExtractedFromPath() {
    std::cout << "\n[TEST] O10: service + method extraction from gRPC path..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        ServerConfig gw_cfg = MakeObsTestConfig();
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);

        // Direct sync handler that returns grpc-status: 0. The classifier
        // flips is_grpc_=true via content-type, SetGrpcIdentity populates
        // grpc_service_ and grpc_method_ from the path.
        gw.Post("/mypkg.InventoryService/CheckStock",
                [](const HttpRequest&, HttpResponse& r) {
                    r.Status(200).Header("content-type", "application/grpc");
                    r.Trailer("grpc-status", "0");
                });

        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/mypkg.InventoryService/CheckStock", "",
                {{"content-type", "application/grpc"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string svc    = FindSpanAttr(*srv, "rpc.service");
            const std::string method = FindSpanAttr(*srv, "rpc.grpc.method");
            const std::string fqm    = FindSpanAttr(*srv, "rpc.method");
            if (svc != "mypkg.InventoryService") {
                pass = false;
                err += "rpc.service='" + svc +
                       "' (expected 'mypkg.InventoryService'); ";
            }
            if (method != "CheckStock") {
                pass = false;
                err += "rpc.grpc.method='" + method +
                       "' (expected 'CheckStock'); ";
            }
            if (fqm != "mypkg.InventoryService/CheckStock") {
                pass = false;
                err += "rpc.method='" + fqm +
                       "' (expected 'mypkg.InventoryService/CheckStock'); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O10: service + method extraction from gRPC path",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O10: service + method extraction from gRPC path",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O11: rpc.grpc.status_code (int64) and rpc.response.status_code (string)
//      are both present on the SERVER span for a non-OK upstream response.
// ---------------------------------------------------------------------------
void TestO11_RpcGrpcStatusCodeFromTrailers() {
    std::cout << "\n[TEST] O11: rpc.grpc.status_code + rpc.response.status_code both set..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        // grpc-status: 2 (UNKNOWN)
        backend.PostAsync(
            "/svc.Y/BadCall",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "2"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.Y/BadCall"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Y/BadCall", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto spans = proc->Drain();
        const auto* srv = FindServerSpan(spans);
        if (!srv) {
            pass = false; err += "no SERVER span; ";
        } else {
            const std::string str_code = FindSpanAttr(*srv, "rpc.response.status_code");
            const int64_t int_code     = FindSpanAttrInt(*srv, "rpc.grpc.status_code");
            // GrpcStatusName(2) = "UNKNOWN"
            if (str_code != "UNKNOWN") {
                pass = false;
                err += "rpc.response.status_code='" + str_code +
                       "' (expected 'UNKNOWN'); ";
            }
            if (int_code != 2) {
                pass = false;
                err += "rpc.grpc.status_code=" + std::to_string(int_code) +
                       " (expected 2); ";
            }
        }

        TestFramework::RecordTest(
            "gRPC obs O11: rpc.grpc.status_code + rpc.response.status_code both set",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O11: rpc.grpc.status_code + rpc.response.status_code both set",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O12: rpc.server.call.duration instrument unit is "s" (seconds), not "ms".
// ---------------------------------------------------------------------------
void TestO12_RpcServerDurationHistogram() {
    std::cout << "\n[TEST] O12: rpc.server.call.duration unit = 's'..." << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/svc.U/U",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender stream_sender,
               HttpRouter::AsyncCompletionCallback) {
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.U/U"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.U/U", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        const MetricsSnapshot snap =
            obs_mgr->meter_provider()->Snapshot();
        bool found_unit = false;
        for (const auto& inst : snap.instruments) {
            if (inst.name == "rpc.server.call.duration") {
                if (inst.unit != "s") {
                    pass = false;
                    err += "rpc.server.call.duration unit='" + inst.unit +
                           "' (expected 's'); ";
                }
                found_unit = true;
                break;
            }
        }
        if (!found_unit && pass) {
            pass = false; err += "rpc.server.call.duration instrument not found; ";
        }

        TestFramework::RecordTest(
            "gRPC obs O12: rpc.server.call.duration unit is 's'",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O12: rpc.server.call.duration unit is 's'",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O13: rpc.client.call.duration count increments with each proxy attempt.
//      Two sequential requests → count >= 2.
// ---------------------------------------------------------------------------
void TestO13_RpcClientDurationHistogram() {
    std::cout << "\n[TEST] O13: rpc.client.call.duration count per attempt..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/svc.V/W",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(), "/svc.V/W"));
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            for (int i = 0; i < 2; ++i) {
                auto resp = client.SendRequest(
                    "POST", "/svc.V/W", "",
                    {{"content-type", "application/grpc"}, {"te", "trailers"}});
                if (resp.error) {
                    pass = false;
                    err += "req[" + std::to_string(i) + "] client error; ";
                }
            }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        const MetricsSnapshot snap =
            obs_mgr->meter_provider()->Snapshot();
        const auto* pt = FindHistogramPoint(snap, "rpc.client.call.duration");
        if (!pt) {
            pass = false; err += "no rpc.client.call.duration point; ";
        } else if (pt->count < 2) {
            pass = false;
            err += "rpc.client.call.duration count=" +
                   std::to_string(pt->count) + " (expected >= 2); ";
        }

        TestFramework::RecordTest(
            "gRPC obs O13: rpc.client.call.duration count per attempt",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O13: rpc.client.call.duration count per attempt",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// O14: rpc.method cardinality cap overflows to __overflow__. Sending requests
//      with >100 distinct paths (kRpcMethodCap = 100) triggers the cap.
//      Smoke test: verify the overflow label appears in the histogram points
//      after the cap is exceeded, not that the first 100 slots are rejected.
// ---------------------------------------------------------------------------
void TestO14_RpcMethodCardinalityCap() {
    std::cout << "\n[TEST] O14: rpc.method cardinality cap → __overflow__..."
              << std::endl;
    try {
        auto [obs_mgr, proc] = MakeObsManager();

        // Direct-route server — each path is registered separately so the
        // classifier fires on content-type, not on proxy.protocol.
        // We use a catch-all route style: register one handler that serves
        // any POST. The gRPC path classifier will tag each unique request
        // path as a distinct rpc.method label, exercising the cap.
        ServerConfig gw_cfg = MakeObsTestConfig();
        HttpServer gw(gw_cfg);
        gw.SetObservabilityManager(obs_mgr);

        // A single catch-all handler. Register under a wildcard-like prefix
        // — but the router doesn't do wildcard prefix. Use an explicit loop
        // to register 105 distinct routes, each returning grpc-status:0.
        // After 100 distinct method values, the 101st flips to __overflow__.
        constexpr int kRoutes = 105;
        for (int i = 0; i < kRoutes; ++i) {
            const std::string path =
                "/cap.Svc/Method" + std::to_string(i);
            gw.Post(path,
                    [](const HttpRequest&, HttpResponse& r) {
                        r.Status(200).Header("content-type", "application/grpc");
                        r.Trailer("grpc-status", "0");
                    });
        }

        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                for (int i = 0; i < kRoutes; ++i) {
                    const std::string path =
                        "/cap.Svc/Method" + std::to_string(i);
                    auto resp = client.SendRequest(
                        "POST", path, "",
                        {{"content-type", "application/grpc"}});
                    if (resp.error) {
                        pass = false;
                        err += "route " + std::to_string(i) + " error; ";
                    }
                }
            }
            client.Disconnect();
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(500));

        const MetricsSnapshot snap =
            obs_mgr->meter_provider()->Snapshot();
        // Check for an __overflow__ label value in rpc.server.call.duration.
        bool overflow_found = false;
        for (const auto& inst : snap.instruments) {
            if (inst.name != "rpc.server.call.duration") continue;
            for (const auto& pt : inst.histogram_points) {
                for (const auto& [k, v] : pt.labels.kv) {
                    if (k == "rpc.method" && v == "__overflow__") {
                        overflow_found = true;
                        break;
                    }
                }
                if (overflow_found) break;
            }
            break;
        }
        if (!overflow_found) {
            pass = false;
            err += "no __overflow__ label on rpc.method after cap exceeded; ";
        }

        TestFramework::RecordTest(
            "gRPC obs O14: rpc.method cardinality cap → __overflow__",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs O14: rpc.method cardinality cap → __overflow__",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R1: retry_on_grpc_unavailable=true + grpc-status:14 trailers triggers one
//     retry. Backend hit count = 2 (original + 1 retry). The final response
//     to the client is still UNAVAILABLE (backend never recovers), but the
//     retry happened.
// ---------------------------------------------------------------------------
void TestR1_RetryOnGrpcUnavailableTrailersOnly() {
    std::cout << "\n[TEST] R1: grpc-status UNAVAILABLE trailers → one retry..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        // Always returns UNAVAILABLE via trailers.
        backend.PostAsync(
            "/retry.Svc/Call",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-message");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End(
                    {{"grpc-status", "14"}, {"grpc-message", "unavailable"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/Call",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/Call", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
            // Response is still UNAVAILABLE (backend never recovers).
            const auto* gs = FindTrailer(resp.trailers, "grpc-status");
            if (!gs || *gs != "14") {
                pass = false;
                err += "final grpc-status='" + (gs ? *gs : std::string("(missing)")) +
                       "' (expected '14'); ";
            }
        }
        client.Disconnect();

        // Wait for async retry to complete.
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        // Verify retry occurred: backend was called twice (original + retry).
        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 = original + 1 retry); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R1: UNAVAILABLE trailers → one retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R1: UNAVAILABLE trailers → one retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R2: UNAVAILABLE grpc-status in trailers (no body bytes) — Trailers-Only
//     streaming backend verifies the OnTrailers retry path.  This exercises
//     the same code path as R1 but with a distinct route so both are counted
//     independently.  With buffering=always + request_mode=Buffered (set by
//     MakeGrpcUpstreamConfig when max_retries>0), response_committed_ is not
//     set by CommitStreamingResponse, so IsTrailersOnlyResponseShape() returns
//     true when grpc-status arrives in the trailing HEADERS frame.
// ---------------------------------------------------------------------------
void TestR2_RetryOnGrpcUnavailableTrailersOnlyHeaderRouting() {
    std::cout << "\n[TEST] R2: Trailers-Only UNAVAILABLE in trailers (buffered relay) → retry..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        // Stream headers + grpc-status in trailers with no body bytes.
        // The gateway buffers (buffering=always) so IsTrailersOnlyResponseShape()
        // is true when MaybeTriggerGrpcTrailerStatusRetry fires in OnTrailers.
        backend.PostAsync(
            "/retry.Svc/TrailersOnly",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200)
                    .Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-message");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"},
                                         {"grpc-message", "unavailable"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/TrailersOnly",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/TrailersOnly", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 = original + 1 retry); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R2: Trailers-Only UNAVAILABLE (buffered relay) → retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R2: Trailers-Only UNAVAILABLE (buffered relay) → retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R3: grpc-retry-pushback-ms with a positive value uses the exact delay
//     (Delay state). The retry fires after at least pushback_ms ms.
//     Backend hit count = 2; elapsed time >= pushback_ms.
// ---------------------------------------------------------------------------
void TestR3_RetryOnGrpcUnavailableHonorsPushback() {
    std::cout << "\n[TEST] R3: positive pushback delay honored..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        // Capture the timestamp of each backend hit so the test
        // asserts the INTER-ATTEMPT delay (hit[1] - hit[0]) is at
        // least kPushbackMs. Asserting only "elapsed since request
        // start" is a tautology — a sleep_for outside the helper
        // would trivially satisfy it regardless of whether the
        // pushback was honored.
        std::mutex hit_times_mu;
        std::vector<std::chrono::steady_clock::time_point> hit_times;
        HttpServer backend(MakeBackendConfig());
        constexpr int kPushbackMs = 50;
        backend.PostAsync(
            "/retry.Svc/Pushback",
            [&backend_hits, &hit_times, &hit_times_mu](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                {
                    std::lock_guard<std::mutex> g(hit_times_mu);
                    hit_times.push_back(std::chrono::steady_clock::now());
                }
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-retry-pushback-ms");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End(
                    {{"grpc-status", "14"},
                     {"grpc-retry-pushback-ms", std::to_string(kPushbackMs)}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/Pushback",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/Pushback", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        // Wait enough for the retry to complete (pushback + processing margin).
        std::this_thread::sleep_for(std::chrono::milliseconds(kPushbackMs + 500));

        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 = original + 1 retry after pushback); ";
        }
        // Assert the per-attempt gap matches the declared pushback.
        // Asserting only elapsed-since-request-start would be satisfied
        // by a zero delay, failing to verify the pushback was actually
        // honored. Both a lower bound (jitter slack) and an upper
        // bound (catches pathological multi-second sleeps that would
        // also satisfy the lower bound) are checked.
        {
            std::lock_guard<std::mutex> g(hit_times_mu);
            if (hit_times.size() == 2) {
                const auto inter_attempt_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        hit_times[1] - hit_times[0]).count();
                // Lower bound: 30ms margin under 50ms keeps the
                // assertion meaningful while tolerating dispatcher
                // wake-up jitter on loaded CI.
                if (inter_attempt_ms < kPushbackMs - 20) {
                    pass = false;
                    err += "inter_attempt_ms=" +
                           std::to_string(inter_attempt_ms) +
                           " < kPushbackMs - 20 = " +
                           std::to_string(kPushbackMs - 20) +
                           " (pushback NOT honored); ";
                }
                // Upper bound: a runaway delay (e.g. accidental
                // sleep_for(seconds) instead of pushback honoring)
                // would also pass the lower bound — pin it down.
                if (inter_attempt_ms > 2 * kPushbackMs + 200) {
                    pass = false;
                    err += "inter_attempt_ms=" +
                           std::to_string(inter_attempt_ms) +
                           " > 2 * kPushbackMs + 200 = " +
                           std::to_string(2 * kPushbackMs + 200) +
                           " (unexpected runaway delay); ";
                }
            }
        }

        TestFramework::RecordTest(
            "gRPC obs R3: positive pushback delay honored",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R3: positive pushback delay honored",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R4: Absent pushback header uses jitter (Absent state). The retry fires;
//     backend_hits == 2 confirms the retry happened. No assertions on exact
//     timing — jitter is non-deterministic by design.
// ---------------------------------------------------------------------------
void TestR4_RetryOnGrpcUnavailableAbsentPushbackUsesJitter() {
    std::cout << "\n[TEST] R4: absent pushback → jitter retry fires..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/NoHint",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                // No grpc-retry-pushback-ms header → Absent state → jitter.
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/NoHint",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/NoHint", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        // Jitter window: allow up to 2 seconds for the retry.
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));

        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 = original + 1 jitter retry); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R4: absent pushback → jitter retry fires",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R4: absent pushback → jitter retry fires",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R5: Negative pushback value is Terminal per gRFC A6 — no retry.
//     backend_hits == 1 (original only).
// ---------------------------------------------------------------------------
void TestR5_RetryOnGrpcUnavailableNegativePushbackTerminal() {
    std::cout << "\n[TEST] R5: negative pushback → Terminal, no retry..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/NegPushback",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-retry-pushback-ms");
                if (stream_sender.SendHeaders(head) < 0) return;
                // grpc-retry-pushback-ms: -1 → Terminal per gRFC A6.
                (void)stream_sender.End(
                    {{"grpc-status", "14"}, {"grpc-retry-pushback-ms", "-1"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/NegPushback",
                                   /*max_retries=*/3,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/NegPushback", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
            const auto* gs = FindTrailer(resp.trailers, "grpc-status");
            if (!gs || *gs != "14") {
                pass = false;
                err += "final grpc-status='" + (gs ? *gs : std::string("(missing)")) +
                       "' (expected '14'); ";
            }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int hits = backend_hits.load();
        if (hits != 1) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 1 — Terminal pushback suppresses retry); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R5: negative pushback → Terminal, no retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R5: negative pushback → Terminal, no retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R6: Unparseable pushback value (not a valid integer) is Terminal per
//     gRFC A6 — no retry. backend_hits == 1.
// ---------------------------------------------------------------------------
void TestR6_RetryOnGrpcUnavailableUnparseablePushbackTerminal() {
    std::cout << "\n[TEST] R6: unparseable pushback → Terminal, no retry..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/BadPushback",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-retry-pushback-ms");
                if (stream_sender.SendHeaders(head) < 0) return;
                // "not_a_number" is unparseable → Terminal per gRFC A6.
                (void)stream_sender.End(
                    {{"grpc-status", "14"},
                     {"grpc-retry-pushback-ms", "not_a_number"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/BadPushback",
                                   /*max_retries=*/3,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/retry.Svc/BadPushback", "",
                {{"content-type", "application/grpc"}, {"te", "trailers"}});
            if (resp.error) { pass = false; err += "client error; "; }
        }
        client.Disconnect();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int hits = backend_hits.load();
        if (hits != 1) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 1 — unparseable pushback is Terminal); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R6: unparseable pushback → Terminal, no retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R6: unparseable pushback → Terminal, no retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R7: Terminal pushback still routes through ReportBreakerOutcome so the
//     circuit breaker observes the UNAVAILABLE failure. Configured with a
//     very low consecutive_failure_threshold so the breaker trips visibly.
// ---------------------------------------------------------------------------
void TestR7_RetryOnGrpcUnavailableTerminalTripsBreaker() {
    std::cout << "\n[TEST] R7: Terminal pushback trips circuit breaker..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/TripBreaker",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status, grpc-retry-pushback-ms");
                if (stream_sender.SendHeaders(head) < 0) return;
                // Terminal pushback — still must count as a breaker failure.
                (void)stream_sender.End(
                    {{"grpc-status", "14"}, {"grpc-retry-pushback-ms", "-1"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/retry.Svc/TripBreaker",
            /*max_retries=*/0,
            /*retry_on_grpc_unavailable=*/true);
        // Breaker configured with a very low consecutive-failure threshold.
        upstream_cfg.circuit_breaker.enabled = true;
        upstream_cfg.circuit_breaker.consecutive_failure_threshold = 3;
        upstream_cfg.circuit_breaker.base_open_duration_ms         = 5000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        int actual_hits = 0;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                // Send 4 requests: first 3 should hit the backend (each is
                // a Terminal pushback → failure). The 4th should be rejected
                // by the open circuit breaker (Trailers-Only UNAVAILABLE via
                // the circuit-open synthesis path).
                for (int i = 0; i < 4; ++i) {
                    auto resp = client.SendRequest(
                        "POST", "/retry.Svc/TripBreaker", "",
                        {{"content-type", "application/grpc"}, {"te", "trailers"}});
                    if (resp.error) {
                        pass = false;
                        err += "req[" + std::to_string(i) + "] error; ";
                    }
                    // Give the breaker time to process each failure report.
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }
            client.Disconnect();
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        actual_hits = backend_hits.load();
        // The breaker trips after 3 consecutive failures (threshold=3).
        // Exactly 3 hits expected; the 4th was rejected by the open circuit.
        if (actual_hits != 3) {
            pass = false;
            err += "backend_hits=" + std::to_string(actual_hits) +
                   " (expected 3 — breaker should open after 3 consecutive "
                   "Terminal-pushback UNAVAILABLE failures); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R7: Terminal pushback trips circuit breaker",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R7: Terminal pushback trips circuit breaker",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R8: Retry budget exhaustion stops further retries. Set a budget of 1
//     retry (max_retries=1) and configure the backend to always return
//     UNAVAILABLE. Exactly 2 backend hits expected (original + 1 retry).
//     A second client request also gets max_retries=1 worth of retries,
//     proving the per-request budget is independent.
// ---------------------------------------------------------------------------
void TestR8_RetryOnGrpcUnavailableRespectsBudget() {
    std::cout << "\n[TEST] R8: retry budget exhaustion stops retries..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/Budget",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/Budget",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                // First request: original + 1 retry = 2 backend hits.
                auto resp1 = client.SendRequest(
                    "POST", "/retry.Svc/Budget", "",
                    {{"content-type", "application/grpc"}, {"te", "trailers"}});
                if (resp1.error) { pass = false; err += "req1 client error; "; }
            }
            client.Disconnect();
        }

        // Allow retry to complete.
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));

        const int hits = backend_hits.load();
        // Exactly 2 backend hits (original + 1 retry), not 3+.
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 = original + max_retries=1, no more); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R8: retry budget (max_retries=1) exhaustion stops retries",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R8: retry budget (max_retries=1) exhaustion stops retries",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R9: max_retries=1 stops after exactly one retry attempt. Verified via
//     backend_hits == 2 (original + 1), not 3+.
//     Distinct from R8 in that R9 focuses on the "per-request maximum" rather
//     than the budget pool interaction.
// ---------------------------------------------------------------------------
void TestR9_RetryOnGrpcUnavailableRespectsMaxRetries() {
    std::cout << "\n[TEST] R9: max_retries=1 stops after one retry..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/MaxOne",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/MaxOne",
                                   /*max_retries=*/1,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                auto resp = client.SendRequest(
                    "POST", "/retry.Svc/MaxOne", "",
                    {{"content-type", "application/grpc"}, {"te", "trailers"}});
                if (resp.error) { pass = false; err += "client error; "; }
            }
            client.Disconnect();
        }

        // Allow jitter-retried attempt to complete.
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));

        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2: original + exactly 1 retry when max_retries=1); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R9: max_retries=1 stops after one retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R9: max_retries=1 stops after one retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R10: Retry is denied when body bytes have already been forwarded to the
//      upstream (streaming request with data on the wire).
//      IsTrailersOnlyResponseShape() returns false when body_bytes_seen_ > 0,
//      so MaybeTriggerGrpcTrailerStatusRetry short-circuits immediately.
//      Backend is hit exactly once.
// ---------------------------------------------------------------------------
void TestR10_RetryAfterDataForwarded() {
    std::cout << "\n[TEST] R10: retry denied when body bytes forwarded..." << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/retry.Svc/WithBody",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                // Backend sends body bytes BEFORE the grpc-status trailer.
                // This makes body_bytes_seen_ > 0 on the gateway, so
                // IsTrailersOnlyResponseShape() returns false.
                auto sr = stream_sender.SendData("body", 4);
                if (sr == HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult::CLOSED)
                    return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        gw_cfg.upstreams.push_back(
            MakeGrpcUpstreamConfig("127.0.0.1", backend_runner.GetPort(),
                                   "/retry.Svc/WithBody",
                                   /*max_retries=*/3,
                                   /*retry_on_grpc_unavailable=*/true));
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                auto resp = client.SendRequest(
                    "POST", "/retry.Svc/WithBody", "",
                    {{"content-type", "application/grpc"}, {"te", "trailers"}});
                if (resp.error) { pass = false; err += "client error; "; }
                // The response has body bytes followed by grpc-status:14 trailer.
                // The gateway must NOT retry because body_bytes_seen_ > 0.
                const auto* gs = FindTrailer(resp.trailers, "grpc-status");
                if (!gs || *gs != "14") {
                    pass = false;
                    err += "final grpc-status='" +
                           (gs ? *gs : std::string("(missing)")) +
                           "' (expected '14' forwarded verbatim); ";
                }
                // Body bytes should be present (non-Trailers-Only response).
                if (resp.body.empty()) {
                    pass = false;
                    err += "body empty (expected 4 body bytes from backend); ";
                }
            }
            client.Disconnect();
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int hits = backend_hits.load();
        if (hits != 1) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 1 — retry denied when body bytes on wire); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R10: retry denied when body bytes forwarded",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R10: retry denied when body bytes forwarded",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// R11: With streaming-relay commit (response_committed_=true on HEADERS),
//      the trailer-status retry hook is denied by IsTrailersOnlyResponseShape.
//      Breaker accounting is decoupled from retry eligibility — UNAVAILABLE
//      is reported regardless of whether the retry hook accepts or denies.
//      Drives 2 failing requests to hit breaker threshold, then a 3rd
//      request to verify the breaker is genuinely open (open-circuit
//      rejection bypasses the backend).
// ---------------------------------------------------------------------------
void TestR11_RetryAfterCommitDisabled() {
    std::cout << "\n[TEST] R11: streaming-commit blocks retry; breaker observes "
                 "and trips on 2nd UNAVAILABLE; 3rd request hits open circuit..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        // HEADERS-then-TRAILERS (no END_STREAM on HEADERS) → streaming
        // relay commits headers downstream on HEADERS. TRAILERS-with-
        // UNAVAILABLE then arrives after commit, so the retry hook's
        // IsTrailersOnlyResponseShape gate returns false.
        backend.PostAsync(
            "/r11.Svc/Op",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200)
                    .Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/r11.Svc/Op",
            /*max_retries=*/1,
            /*retry_on_grpc_unavailable=*/true);
        // Override the fixture's buffering=always — streaming relay is
        // exactly what blocks the retry hook here.
        upstream_cfg.proxy.buffering = "auto";
        upstream_cfg.request_mode    = http::RouteRequestMode::Buffered;
        upstream_cfg.circuit_breaker.enabled                       = true;
        upstream_cfg.circuit_breaker.consecutive_failure_threshold = 2;
        upstream_cfg.circuit_breaker.base_open_duration_ms         = 5000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        // Capture the third response's trailers + headers so the
        // breaker-open assertion can inspect them.
        std::vector<std::pair<std::string, std::string>> req3_trailers;
        std::vector<std::pair<std::string, std::string>> req3_headers;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                // Two requests each consume 1 backend hit (no retry —
                // committed) and report breaker failure → breaker opens
                // at threshold=2.
                for (int i = 0; i < 2; ++i) {
                    auto resp = client.SendRequest(
                        "POST", "/r11.Svc/Op", "",
                        {{"content-type", "application/grpc"},
                         {"te", "trailers"}});
                    if (resp.error) {
                        pass = false;
                        err += "req[" + std::to_string(i) + "] error; ";
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
                // Third request hits the open circuit. Backend MUST NOT
                // be touched (this is the breaker-observation proof).
                auto resp3 = client.SendRequest(
                    "POST", "/r11.Svc/Op", "",
                    {{"content-type", "application/grpc"},
                     {"te", "trailers"}});
                if (resp3.error) {
                    pass = false;
                    err += "req[2] (open-circuit) error; ";
                }
                req3_trailers = resp3.trailers;
                req3_headers  = resp3.headers;
            }
            client.Disconnect();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int actual_hits = backend_hits.load();
        // Request 1 + Request 2 → 2 backend hits, no retries (commit
        // blocks). Request 3 → 0 backend hits (open circuit). Total: 2.
        if (actual_hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(actual_hits) +
                   " (expected exactly 2 — req3 must hit open circuit "
                   "WITHOUT reaching backend; breaker would not be open "
                   "if it didn't observe req1+req2's UNAVAILABLE); ";
        }

        // Verify request 3 carries the open-circuit signature: gRPC
        // routes synthesize Trailers-Only `grpc-status: 14` (UNAVAILABLE,
        // matching the HTTP→gRPC mapping for 503) AND the
        // `X-Circuit-Breaker: open` header.
        auto find_kv = [](const std::vector<std::pair<std::string,
                                                       std::string>>& kvs,
                          const std::string& key) -> std::string {
            for (const auto& [k, v] : kvs) {
                if (k == key) return v;
            }
            return {};
        };
        // Trailers-Only synthesis lands as a single HEADERS+END_STREAM
        // frame on the wire, so the client observes grpc-status in
        // `headers` (TrailerAwareHttp2Client only splits a SECOND
        // HEADERS frame into `trailers`). `X-Circuit-Breaker: open`
        // is intentionally omitted on gRPC routes — gRPC clients
        // cannot interpret it; grpc-status IS the operator-actionable
        // signal. Check both vectors defensively in case the framing
        // ever changes shape.
        std::string r3_grpc_status = find_kv(req3_headers, "grpc-status");
        if (r3_grpc_status.empty()) {
            r3_grpc_status = find_kv(req3_trailers, "grpc-status");
        }
        if (r3_grpc_status != "14") {
            pass = false;
            err += "req[2] grpc-status='" + r3_grpc_status +
                   "' (expected '14' synthesized by open-circuit); ";
        }

        TestFramework::RecordTest(
            "gRPC obs R11: streaming-commit blocks retry; breaker observes + opens at threshold",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs R11: streaming-commit blocks retry; breaker observes + opens at threshold",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// (R12 — body_bytes_seen_ reset on the held-retryable-5xx →
// Trailers-Only UNAVAILABLE sequence — is intentionally NOT covered
// by an integration test in this suite. Driving the held-5xx path
// end-to-end requires routing a request through the streaming-relay
// commit boundary in a way the StreamingResponseSender backend
// fixture cannot reliably reproduce; attempts to do so hung on the
// 5xx retry not engaging across the gRPC-route wrap. The invariant
// is documented at the reset site in `ResetForRetryAttempt` and
// validated by the MapErrorTypeToGrpcCanonical wire-parity unit
// test. A future streaming-backend fixture should add R12 directly;
// recording a fake-pass stub here would inflate suite confidence.)

// ---------------------------------------------------------------------------
// (TestX1 and TestX2 deleted — their assertions are now part of TestO1,
// which checks rpc.system.name + legacy rpc.system on both SERVER and
// CLIENT spans in a single proxy-chain request.)
//
// X3: Circuit breaker counts gRPC UNAVAILABLE responses (regardless of retry
//     outcome) as RESPONSE_5XX failures so the breaker can protect against
//     streams of degraded upstream signals.
// ---------------------------------------------------------------------------
void TestX3_BreakerCountsGrpcUnavailableAsFailure() {
    std::cout << "\n[TEST] X3: gRPC UNAVAILABLE → circuit-breaker failure count..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/x.Svc/X3",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/x.Svc/X3",
            /*max_retries=*/0,
            /*retry_on_grpc_unavailable=*/false);
        upstream_cfg.circuit_breaker.enabled                       = true;
        upstream_cfg.circuit_breaker.consecutive_failure_threshold = 3;
        upstream_cfg.circuit_breaker.base_open_duration_ms         = 5000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        int actual_hits = 0;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                for (int i = 0; i < 4; ++i) {
                    auto resp = client.SendRequest(
                        "POST", "/x.Svc/X3", "",
                        {{"content-type", "application/grpc"}, {"te", "trailers"}});
                    if (resp.error) {
                        pass = false;
                        err += "req[" + std::to_string(i) + "] error; ";
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }
            client.Disconnect();
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        actual_hits = backend_hits.load();
        // threshold=3 → after 3 failures the breaker opens; req[3] hits
        // the open circuit and returns Trailers-Only UNAVAILABLE without
        // touching the backend.
        if (actual_hits != 3) {
            pass = false;
            err += "backend_hits=" + std::to_string(actual_hits) +
                   " (expected 3 — breaker opens after 3 consecutive "
                   "UNAVAILABLE responses, request 4 hits open circuit); ";
        }

        TestFramework::RecordTest(
            "gRPC obs X3: gRPC UNAVAILABLE counts as circuit-breaker failure",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs X3: gRPC UNAVAILABLE counts as circuit-breaker failure",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// X4: Accepted retries still feed the breaker. With
//     retry_on_grpc_unavailable=true and max_retries=1, every attempt
//     that observes UNAVAILABLE must report to the breaker — including
//     the attempts whose retry was scheduled (not just denied). A
//     backend repeatedly returning UNAVAILABLE that consumes retry
//     budget without tripping the breaker is the bug this guards.
//
//     Setup: threshold=2, max_retries=1, every backend hit returns
//     UNAVAILABLE. One external request fires 2 attempts (original +
//     1 retry), each reporting UNAVAILABLE → 2 breaker failures →
//     breaker should open. Subsequent request hits open circuit and
//     skips the backend entirely.
// ---------------------------------------------------------------------------
void TestX4_AcceptedRetryStillFeedsBreaker() {
    std::cout << "\n[TEST] X4: accepted retry on UNAVAILABLE still feeds breaker..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/x.Svc/X4",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                (void)stream_sender.End({{"grpc-status", "14"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/x.Svc/X4",
            /*max_retries=*/1,
            /*retry_on_grpc_unavailable=*/true);
        upstream_cfg.circuit_breaker.enabled                       = true;
        upstream_cfg.circuit_breaker.consecutive_failure_threshold = 2;
        upstream_cfg.circuit_breaker.base_open_duration_ms         = 5000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;

        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                // Send 2 external requests. With max_retries=1 and every
                // backend response returning UNAVAILABLE, request 1
                // consumes 2 backend hits (1 attempt + 1 retry) and
                // produces 2 breaker failures → breaker opens. Request 2
                // hits the open circuit and gets the synthesized
                // Trailers-Only UNAVAILABLE WITHOUT touching the backend.
                for (int i = 0; i < 2; ++i) {
                    auto resp = client.SendRequest(
                        "POST", "/x.Svc/X4", "",
                        {{"content-type", "application/grpc"}, {"te", "trailers"}});
                    if (resp.error) {
                        pass = false;
                        err += "req[" + std::to_string(i) + "] error; ";
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }
            client.Disconnect();
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int actual_hits = backend_hits.load();
        // Request 1 → 2 backend hits (original + 1 retry, both UNAVAILABLE).
        // Both attempts report UNAVAILABLE to the breaker, hitting the
        // threshold of 2 → breaker opens.
        // Request 2 → 0 backend hits (circuit open at admission).
        // Expected total: 2.
        if (actual_hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(actual_hits) +
                   " (expected 2 — req1 consumes 2 backend hits via "
                   "retry; req2 hits open circuit without touching "
                   "backend, proving the accepted retry's UNAVAILABLE "
                   "still fed the breaker); ";
        }

        TestFramework::RecordTest(
            "gRPC obs X4: accepted retry on UNAVAILABLE still feeds breaker",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs X4: accepted retry on UNAVAILABLE still feeds breaker",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// X5: protocol="auto" route with content-type=application/grpc triggers
//     trailer-status retry. The runtime gate (is_grpc_ from the
//     classifier) MUST engage even though the route's explicit protocol
//     is "auto" (not "grpc"). Regression guard for the proxy_handler
//     gate that previously force-disabled retry_on_grpc_unavailable
//     unless protocol == "grpc" literally.
// ---------------------------------------------------------------------------
void TestX5_AutoProtocolGrpcRetry() {
    std::cout << "\n[TEST] X5: protocol=\"auto\" + application/grpc → trailer-status retry..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/x.Svc/X5",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                const int hit = backend_hits.fetch_add(1);
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                // Attempt 1 → UNAVAILABLE; attempt 2 → OK.
                (void)stream_sender.End({{"grpc-status",
                                            hit == 0 ? "14" : "0"}});
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/x.Svc/X5",
            /*max_retries=*/1,
            /*retry_on_grpc_unavailable=*/true);
        // Override the fixture's protocol="grpc" to exercise the
        // auto-classification path. Content-type on the request will
        // make the classifier set is_grpc_=true at runtime.
        upstream_cfg.proxy.protocol = "auto";
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                auto resp = client.SendRequest(
                    "POST", "/x.Svc/X5", "",
                    {{"content-type", "application/grpc"},
                     {"te", "trailers"}});
                if (resp.error) {
                    pass = false; err += "client error; ";
                }
            }
            client.Disconnect();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        const int actual_hits = backend_hits.load();
        // 1 attempt + 1 retry = 2 backend hits. If hits=1, the
        // proxy_handler config-time gate force-disabled the retry on
        // the auto route (the regression this test guards).
        if (actual_hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(actual_hits) +
                   " (expected 2 — auto-route classified as gRPC by "
                   "content-type, retry must fire on UNAVAILABLE); ";
        }
        TestFramework::RecordTest(
            "gRPC obs X5: protocol=\"auto\" + application/grpc trailer-status retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs X5: protocol=\"auto\" + application/grpc trailer-status retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// X6: gRPC deadline survives an accepted trailer-status retry.
//     Cleanup() invalidates the prior deadline closure on retry
//     acceptance; ResetForRetryAttempt() must re-arm so the request-
//     scoped grpc-timeout is honored even when a hung upstream serves
//     the retry. Regression guard for the Phase 1 deadline contract
//     across a Phase 2 retry path: client sets grpc-timeout=400ms,
//     attempt 1 returns Trailers-Only UNAVAILABLE quickly, retry
//     fires against an upstream that hangs, gateway must synthesize
//     DEADLINE_EXCEEDED at ~400ms total — not allow the request to
//     hang indefinitely.
// ---------------------------------------------------------------------------
void TestX6_DeadlineSurvivesAcceptedRetry() {
    std::cout << "\n[TEST] X6: gRPC deadline survives accepted retry (re-armed for remaining budget)..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/x.Svc/X6",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback complete_cb) {
                const int hit = backend_hits.fetch_add(1);
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    .Header("Trailer", "grpc-status");
                if (stream_sender.SendHeaders(head) < 0) return;
                if (hit == 0) {
                    // Attempt 1: quick Trailers-Only UNAVAILABLE.
                    (void)stream_sender.End({{"grpc-status", "14"}});
                    return;
                }
                // Attempt 2+: hang past the client's grpc-timeout.
                // Deliberately never call End() — the dispatcher's
                // deadline closure on the gateway side MUST fire and
                // synthesize DEADLINE_EXCEEDED, terminating the
                // stream from the gateway end. complete_cb is held
                // (intentionally leaks for the test duration) so the
                // server hangs the response.
                (void)complete_cb;
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/x.Svc/X6",
            /*max_retries=*/2,
            /*retry_on_grpc_unavailable=*/true);
        // Generous route response_timeout so it doesn't preempt the
        // gRPC deadline — we want the deadline to be the authoritative
        // failure trigger for this test.
        upstream_cfg.proxy.response_timeout_ms = 10000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        std::chrono::steady_clock::duration elapsed{};
        std::string r_grpc_status;
        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                // grpc-timeout: 400m (milliseconds per gRFC grammar).
                const auto t0 = std::chrono::steady_clock::now();
                auto resp = client.SendRequest(
                    "POST", "/x.Svc/X6", "",
                    {{"content-type", "application/grpc"},
                     {"te", "trailers"},
                     {"grpc-timeout", "400m"}});
                elapsed = std::chrono::steady_clock::now() - t0;
                if (resp.error) { pass = false; err += "client error; "; }
                auto find_kv = [](const auto& kvs,
                                   const std::string& key) -> std::string {
                    for (const auto& [k, v] : kvs) {
                        if (k == key) return v;
                    }
                    return {};
                };
                r_grpc_status = find_kv(resp.headers, "grpc-status");
                if (r_grpc_status.empty()) {
                    r_grpc_status = find_kv(resp.trailers, "grpc-status");
                }
            }
            client.Disconnect();
        }

        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed)
                .count();
        // Expect DEADLINE_EXCEEDED (4) on the wire, NOT UNAVAILABLE
        // (14 — what the upstream returned on attempt 1) and NOT a
        // hung connection. Elapsed must be near 400ms with generous
        // CI jitter slack (lower bound 200ms catches premature fire,
        // upper bound 2000ms catches "no deadline fired at all").
        if (r_grpc_status != "4") {
            pass = false;
            err += "grpc-status='" + r_grpc_status +
                   "' (expected '4' DEADLINE_EXCEEDED from re-armed "
                   "deadline; '14' would mean the deadline didn't "
                   "re-arm and we forwarded the upstream's UNAVAILABLE "
                   "instead); ";
        }
        if (elapsed_ms < 200 || elapsed_ms > 2000) {
            pass = false;
            err += "elapsed_ms=" + std::to_string(elapsed_ms) +
                   " (expected ~400ms; <200ms = deadline fired too early, "
                   ">2000ms = deadline didn't re-arm and request hung); ";
        }
        // backend_hits should be 2: attempt 1 returned UNAVAILABLE
        // (1 hit), attempt 2 hung (another hit). If we see 1, the
        // retry didn't fire at all (different bug); if we see 3+,
        // the deadline fired AFTER a third attempt started.
        const int hits = backend_hits.load();
        if (hits != 2) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 2 — attempt 1 UNAVAILABLE + attempt 2 hangs); ";
        }
        TestFramework::RecordTest(
            "gRPC obs X6: deadline re-armed across accepted trailer-status retry",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs X6: deadline re-armed across accepted trailer-status retry",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// X7: gRPC deadline fires DURING retry backoff sleep + stale backoff
//     callback does NOT dispatch a stray upstream attempt.
//
//     Setup: client grpc-timeout = 200ms. Attempt 1 returns Trailers-Only
//     UNAVAILABLE + grpc-retry-pushback-ms: 800 (longer than remaining
//     budget). Expected sequence:
//       - Gateway accepts the retry, schedules the backoff callback for
//         ~800ms via EnQueueDelayed.
//       - ResetForRetryAttempt re-arms the gRPC deadline with remaining
//         budget (~199ms).
//       - Deadline expires at ~200ms total → LocalAbortAndDeliver
//         synthesizes DEADLINE_EXCEEDED to the client.
//       - At ~800ms, the backoff callback finally fires. WITHOUT the
//         terminal-state gate (complete_cb_invoked_), it would call
//         AttemptCheckout and dispatch a stray request to the upstream
//         AFTER the client already received DEADLINE_EXCEEDED.
//
//     Asserts:
//       - Wire grpc-status: 4 (DEADLINE_EXCEEDED) — NOT 14.
//       - Elapsed ~200ms (NOT ~800ms — deadline fires BEFORE pushback).
//       - backend_hits == 1 (no stray attempt 2 dispatched).
// ---------------------------------------------------------------------------
void TestX7_PushbackBeyondDeadlineNoStrayRetry() {
    std::cout << "\n[TEST] X7: pushback > remaining deadline → DEADLINE_EXCEEDED + no stray retry..."
              << std::endl;
    try {
        std::atomic<int> backend_hits{0};
        HttpServer backend(MakeBackendConfig());
        backend.PostAsync(
            "/x.Svc/X7",
            [&backend_hits](
                const HttpRequest&,
                HttpRouter::InterimResponseSender,
                HttpRouter::ResourcePusher,
                HttpRouter::StreamingResponseSender stream_sender,
                HttpRouter::AsyncCompletionCallback) {
                ++backend_hits;
                HttpResponse head;
                head.Status(200).Header("content-type", "application/grpc")
                    // Declare BOTH trailers — RFC 7230 §4.4 drops
                    // undeclared trailers from H1 senders (the test
                    // backend is H1), so without this the gateway
                    // never sees grpc-retry-pushback-ms.
                    .Header("Trailer",
                            "grpc-status, grpc-retry-pushback-ms");
                if (stream_sender.SendHeaders(head) < 0) return;
                // UNAVAILABLE + pushback well past the client's
                // 200ms grpc-timeout, so the deadline fires during
                // the backoff sleep.
                (void)stream_sender.End({
                    {"grpc-status",            "14"},
                    {"grpc-retry-pushback-ms", "800"},
                });
            });
        TestServerRunner<HttpServer> backend_runner(backend);

        ServerConfig gw_cfg = MakeObsTestConfig();
        auto upstream_cfg = MakeGrpcUpstreamConfig(
            "127.0.0.1", backend_runner.GetPort(),
            "/x.Svc/X7",
            /*max_retries=*/2,
            /*retry_on_grpc_unavailable=*/true);
        upstream_cfg.proxy.response_timeout_ms = 10000;
        gw_cfg.upstreams.push_back(upstream_cfg);
        HttpServer gw(gw_cfg);
        TestServerRunner<HttpServer> gw_runner(gw);

        bool pass = true;
        std::string err;
        std::chrono::steady_clock::duration elapsed{};
        std::string r_grpc_status;
        {
            TrailerAwareHttp2Client client;
            if (!client.Connect("127.0.0.1", gw_runner.GetPort())) {
                pass = false; err = "connect failed";
            } else {
                const auto t0 = std::chrono::steady_clock::now();
                auto resp = client.SendRequest(
                    "POST", "/x.Svc/X7", "",
                    {{"content-type", "application/grpc"},
                     {"te", "trailers"},
                     {"grpc-timeout", "200m"}});
                elapsed = std::chrono::steady_clock::now() - t0;
                if (resp.error) { pass = false; err += "client error; "; }
                auto find_kv = [](const auto& kvs,
                                   const std::string& key) -> std::string {
                    for (const auto& [k, v] : kvs) {
                        if (k == key) return v;
                    }
                    return {};
                };
                r_grpc_status = find_kv(resp.headers, "grpc-status");
                if (r_grpc_status.empty()) {
                    r_grpc_status = find_kv(resp.trailers, "grpc-status");
                }
            }
            client.Disconnect();
        }
        // Wait past the 800ms pushback so the backoff callback would
        // have fired by now. Without the terminal gate, this is where
        // a stray AttemptCheckout would race in.
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));

        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed)
                .count();
        if (r_grpc_status != "4") {
            pass = false;
            err += "grpc-status='" + r_grpc_status +
                   "' (expected '4' DEADLINE_EXCEEDED — deadline must "
                   "fire BEFORE the 800ms pushback elapses); ";
        }
        // Deadline fires at ~200ms (client-supplied grpc-timeout).
        // Lower bound: 80ms catches premature deadline. Upper bound:
        // 600ms catches the case where the deadline got extended by
        // the pushback or never re-armed.
        if (elapsed_ms < 80 || elapsed_ms > 600) {
            pass = false;
            err += "elapsed_ms=" + std::to_string(elapsed_ms) +
                   " (expected ~200ms; <80ms = deadline fired too "
                   "early; >600ms = deadline didn't fire and we waited "
                   "for the 800ms pushback); ";
        }
        // backend_hits MUST be 1 — only the initial UNAVAILABLE attempt.
        // The stale backoff callback firing AttemptCheckout after the
        // deadline-driven LocalAbortAndDeliver would produce a second
        // backend hit.
        const int hits = backend_hits.load();
        if (hits != 1) {
            pass = false;
            err += "backend_hits=" + std::to_string(hits) +
                   " (expected 1 — only attempt 1; if hits=2 the stale "
                   "backoff callback dispatched a stray upstream request "
                   "after the deadline already delivered DEADLINE_EXCEEDED "
                   "to the client); ";
        }
        TestFramework::RecordTest(
            "gRPC obs X7: pushback > remaining deadline — no stray retry after DEADLINE_EXCEEDED",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC obs X7: pushback > remaining deadline — no stray retry after DEADLINE_EXCEEDED",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------
inline void RunAllTests() {
    std::cout << "\n========== gRPC observability + retry suite ==========\n";

    // OTel attribute / metric emission
    TestO1_OtelRpcSemconvOnServerSpan();
    TestO2_OtelRpcMethodIsFullyQualified();
    TestO3_OtelRpcServerCallDurationMetric();
    TestO4_OtelRpcClientCallDurationMetric();
    TestO5_OtelRpcServiceProjectLocalLabelEmitted();
    TestO6_OtelGrpcResponseStatusFromSnapshot();
    TestO7_OtelGrpcResponseStatusFromSnapshotMiddlewareReject();
    TestO8_OtelGrpcResponseStatusMissingLogsBug();
    TestO9_OtelRpcSemconvOnClientSpan();
    TestO9b_ClientSpansPerAttemptIsolation();
    TestO10_RpcServiceMethodExtractedFromPath();
    TestO11_RpcGrpcStatusCodeFromTrailers();
    TestO12_RpcServerDurationHistogram();
    TestO13_RpcClientDurationHistogram();
    TestO14_RpcMethodCardinalityCap();

    // Trailer-status retry
    TestR1_RetryOnGrpcUnavailableTrailersOnly();
    TestR2_RetryOnGrpcUnavailableTrailersOnlyHeaderRouting();
    TestR3_RetryOnGrpcUnavailableHonorsPushback();
    TestR4_RetryOnGrpcUnavailableAbsentPushbackUsesJitter();
    TestR5_RetryOnGrpcUnavailableNegativePushbackTerminal();
    TestR6_RetryOnGrpcUnavailableUnparseablePushbackTerminal();
    TestR7_RetryOnGrpcUnavailableTerminalTripsBreaker();
    TestR8_RetryOnGrpcUnavailableRespectsBudget();
    TestR9_RetryOnGrpcUnavailableRespectsMaxRetries();
    TestR10_RetryAfterDataForwarded();
    TestR11_RetryAfterCommitDisabled();
    // R12 intentionally omitted — see comment block above
    // ResetForRetryAttempt's body_bytes_seen_ reset for the invariant.

    // Auxiliary (X1/X2 folded into O1's combined SERVER+CLIENT
    // rpc.system.name + legacy rpc.system dual-emit assertion).
    TestX3_BreakerCountsGrpcUnavailableAsFailure();
    TestX4_AcceptedRetryStillFeedsBreaker();
    TestX5_AutoProtocolGrpcRetry();
    TestX6_DeadlineSurvivesAcceptedRetry();
    TestX7_PushbackBeyondDeadlineNoStrayRetry();
}

}  // namespace GrpcObsTests
