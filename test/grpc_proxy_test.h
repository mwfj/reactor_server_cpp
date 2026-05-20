#pragma once

// grpc_proxy_test.h — wire-level integration coverage for the gRPC
// passthrough policy.
//
// Helper-suite coverage (test/grpc_test.h) verifies the pure-logic surface
// (status mapping, timeout parsing, percent-encoding, classifier, synthesis
// helpers). This suite exercises the H2 wire path through HttpServer so the
// emit-site wrappers, Trailers-Only synthesis, buffered-trailer forwarding,
// and the BufferedResponseDataSource trailer-submit timing are actually
// observed on the socket.
//
// Test dimensions (focused on what helper-only tests cannot catch):
//   G1 Buffered response with trailers — H2 client receives a trailing
//      HEADERS frame after the body. Regression guard for the
//      BufferedResponseDataSource trailer-submit-from-EOF timing fix
//      (an eager submit_trailer before the data source pumped left the
//      trailer frame queued against a non-ready stream).
//   G2 Trailers-Only synthesis from middleware-reject — a 404 on a gRPC
//      route produces :status 200 + grpc-status: 12 (UNIMPLEMENTED) in
//      a single HEADERS frame, NOT a 404 HTTP response.
//   G3 Non-POST gRPC method short-circuits via classifier sentinel —
//      GET on a route with `application/grpc` content-type produces
//      :status 200 + grpc-status: 3 (INVALID_ARGUMENT) without the
//      handler running.
//   G4 application/grpc-web is NOT classified as gRPC — the handler
//      runs normally and the response is plain HTTP.

#include "test_framework.h"
#include "test_server_runner.h"
#include "http/http_server.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/http_callbacks.h"
#include "http/route_options.h"
#include "config/server_config.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"

#include "h2_trailer_test.h"  // reuse TrailerAwareHttp2Client + FindTrailer

#include <chrono>
#include <iostream>
#include <string>
#include <vector>

namespace GrpcProxyTests {

using ::H2TrailerTests::TrailerAwareHttp2Client;

static ServerConfig MakeGrpcProxyTestConfig() {
    ServerConfig cfg;
    cfg.bind_host       = "127.0.0.1";
    cfg.bind_port       = 0;
    cfg.worker_threads  = 2;
    cfg.http2.enabled   = true;
    return cfg;
}

// Find a header / trailer entry by name (already-lowercased input).
static const std::string* FindKV(
    const std::vector<std::pair<std::string, std::string>>& kv,
    const std::string& name) {
    for (const auto& [k, v] : kv) {
        if (k == name) return &v;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// G1: Buffered gRPC response with trailers — client receives trailing
//     HEADERS frame carrying grpc-status + grpc-message after the body.
//
//     This is the regression guard for the BufferedResponseDataSource
//     trailer-submit timing fix. Without the fix, the trailer HEADERS
//     frame is queued against a stream nghttp2 hasn't transitioned to
//     the trailers phase — and the frame is silently dropped at send
//     time. The client would receive headers + body + END_STREAM but
//     NO grpc-status, treating the response as a transport-level
//     failure.
// ---------------------------------------------------------------------------
void TestG1_BufferedGrpcResponseEmitsTrailerFrame() {
    std::cout << "\n[TEST] G1: Buffered gRPC response emits trailer HEADERS frame..."
              << std::endl;
    try {
        HttpServer server(MakeGrpcProxyTestConfig());

        // Plain GetAsync — when the handler returns a response with
        // trailers attached, Http2Session::SubmitResponse must wire the
        // BufferedResponseDataSource with the trailer-submit hook.
        server.GetAsync(
            "/svc.Test/UnaryRpc",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender /*interim*/,
               HttpRouter::ResourcePusher /*push*/,
               HttpRouter::StreamingResponseSender /*stream_sender*/,
               HttpRouter::AsyncCompletionCallback complete) {
                HttpResponse resp;
                resp.Status(200)
                    .Header("content-type", "application/grpc")
                    .Body(std::string(8, 'x'));  // synthetic gRPC message frame
                resp.Trailer("grpc-status",  "0");
                resp.Trailer("grpc-message", "OK");
                complete(std::move(resp));
            });

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false;
            err  = "connect failed";
        } else {
            auto resp = client.Get("/svc.Test/UnaryRpc");
            if (resp.error) {
                pass = false; err += "client error; ";
            }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            // Body bytes must have arrived
            if (resp.body.size() != 8) {
                pass = false;
                err += "body_size=" + std::to_string(resp.body.size()) + "; ";
            }
            // Trailing HEADERS frame must carry the grpc-status pair
            auto* gs = FindKV(resp.trailers, "grpc-status");
            if (!gs || *gs != "0") {
                pass = false;
                err += "grpc-status trailer ";
                err += (gs ? std::string("='") + *gs + "'" : std::string("missing"));
                err += "; ";
            }
            auto* gm = FindKV(resp.trailers, "grpc-message");
            if (!gm || *gm != "OK") {
                pass = false;
                err += "grpc-message trailer ";
                err += (gm ? std::string("='") + *gm + "'" : std::string("missing"));
                err += "; ";
            }
        }
        client.Disconnect();

        TestFramework::RecordTest(
            "gRPC buffered response emits trailer HEADERS frame",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC buffered response emits trailer HEADERS frame",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// G2: A 404 on a gRPC-content-type request synthesizes a Trailers-Only
//     response — the client sees :status 200 + grpc-status: 12
//     (UNIMPLEMENTED) in a single HEADERS frame, NOT an HTTP 404.
//
//     Exercises HandleClassifierReject's sibling path:
//     MaybeSynthesizeGrpcRejectFromHttpStatus on the actual emit site.
// ---------------------------------------------------------------------------
void TestG2_NotFoundOnGrpcRouteIsTrailersOnly() {
    std::cout << "\n[TEST] G2: 404 on gRPC content-type → Trailers-Only UNIMPLEMENTED..."
              << std::endl;
    try {
        HttpServer server(MakeGrpcProxyTestConfig());
        // No route registered for /unknown — H2 dispatch falls through
        // to the 404 path; the post-handler emit-wrap converts to
        // Trailers-Only because the request was classified as gRPC.

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false;
            err  = "connect failed";
        } else {
            // POST with application/grpc content-type so the classifier
            // flips is_grpc_=true via the auto-detect path.
            auto resp = client.SendRequest(
                "POST", "/unknown.Svc/M", "",
                {{"content-type", "application/grpc"}});
            if (resp.error) {
                pass = false; err += "client error; ";
            }
            // Trailers-Only carries `:status 200` — the wire shape that
            // gRPC clients understand. A plain 404 here would be the
            // unconverted HTTP-not-found path.
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) +
                       " (expected 200 Trailers-Only); ";
            }
            // grpc-status MUST be present (UNIMPLEMENTED = 12).
            // Trailers-Only carries grpc-status in the initial HEADERS
            // frame, NOT as a trailing HEADERS frame — but
            // TrailerAwareHttp2Client puts both the response headers
            // and the post-END_STREAM trailers into separate vectors.
            // For Trailers-Only (single HEADERS+END_STREAM frame), the
            // grpc-status ends up in `resp.headers`.
            auto* gs = FindKV(resp.headers, "grpc-status");
            if (!gs) {
                pass = false;
                err += "grpc-status header missing on Trailers-Only; ";
            } else if (*gs != std::to_string(GRPC_NAMESPACE::GrpcStatus::UNIMPLEMENTED)) {
                pass = false;
                err += "grpc-status=" + *gs +
                       " (expected " +
                       std::to_string(GRPC_NAMESPACE::GrpcStatus::UNIMPLEMENTED) +
                       "); ";
            }
            // No body — Trailers-Only is a single HEADERS frame with
            // END_STREAM.
            if (!resp.body.empty()) {
                pass = false;
                err += "body_size=" + std::to_string(resp.body.size()) +
                       " (expected empty Trailers-Only body); ";
            }
        }
        client.Disconnect();

        TestFramework::RecordTest(
            "gRPC 404 → Trailers-Only UNIMPLEMENTED",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC 404 → Trailers-Only UNIMPLEMENTED",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// G3: GET method on a gRPC content-type request triggers the classifier
//     sentinel — non-POST is INVALID_ARGUMENT pre-dispatch (the registered
//     handler is never invoked). Exercises HandleClassifierReject's
//     short-circuit path through Http2Session::DispatchStreamRequest.
// ---------------------------------------------------------------------------
void TestG3_NonPostGrpcSentinelInvalidArgument() {
    std::cout << "\n[TEST] G3: GET on gRPC content-type → classifier reject INVALID_ARGUMENT..."
              << std::endl;
    try {
        HttpServer server(MakeGrpcProxyTestConfig());

        std::atomic<bool> handler_ran{false};
        server.Get("/svc.Test/M",
                   [&handler_ran](const HttpRequest&, HttpResponse& r) {
                       handler_ran = true;
                       r.Status(200).Body("should-not-be-reached");
                   });

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false;
            err  = "connect failed";
        } else {
            // GET with gRPC content-type — classifier sets
            // grpc_reject_kind_ = InvalidArgument, dispatch short-circuits.
            auto resp = client.SendRequest(
                "GET", "/svc.Test/M", "",
                {{"content-type", "application/grpc"}});
            if (resp.error) {
                pass = false; err += "client error; ";
            }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) +
                       " (expected 200 Trailers-Only); ";
            }
            auto* gs = FindKV(resp.headers, "grpc-status");
            if (!gs) {
                pass = false;
                err += "grpc-status header missing; ";
            } else if (*gs != std::to_string(GRPC_NAMESPACE::GrpcStatus::INVALID_ARGUMENT)) {
                pass = false;
                err += "grpc-status=" + *gs +
                       " (expected " +
                       std::to_string(GRPC_NAMESPACE::GrpcStatus::INVALID_ARGUMENT) +
                       "); ";
            }
            // Handler MUST NOT have run — the sentinel skips it.
            if (handler_ran.load()) {
                pass = false;
                err += "handler ran despite classifier short-circuit; ";
            }
        }
        client.Disconnect();

        TestFramework::RecordTest(
            "gRPC non-POST → classifier INVALID_ARGUMENT, handler skipped",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "gRPC non-POST → classifier INVALID_ARGUMENT, handler skipped",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// G4: application/grpc-web is NOT classified as gRPC. The handler runs
//     normally; the response is plain HTTP (no Trailers-Only synthesis).
//     Regression guard for the `is_grpc_by_ct && !is_grpc_web` classifier
//     gate — a copy-paste regression here would turn every Web RPC into
//     a stripped-down Trailers-Only response.
// ---------------------------------------------------------------------------
void TestG4_GrpcWebNotClassifiedAsGrpc() {
    std::cout << "\n[TEST] G4: application/grpc-web is NOT classified as gRPC..."
              << std::endl;
    try {
        HttpServer server(MakeGrpcProxyTestConfig());

        std::atomic<bool> handler_ran{false};
        server.Get("/web.Svc/M",
                   [&handler_ran](const HttpRequest& req, HttpResponse& r) {
                       handler_ran = true;
                       // The classifier should NOT have flipped is_grpc_
                       // for a grpc-web content-type.
                       r.Status(req.is_grpc_ ? 599 : 200)
                        .Header("content-type", "text/plain")
                        .Body("web-response");
                   });

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false;
            err  = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "GET", "/web.Svc/M", "",
                {{"content-type", "application/grpc-web"}});
            if (resp.error) {
                pass = false; err += "client error; ";
            }
            if (!handler_ran.load()) {
                pass = false;
                err += "handler did not run (classifier may have short-circuited); ";
            }
            // 599 sentinel means handler observed is_grpc_=true — wrong.
            if (resp.status == 599) {
                pass = false;
                err += "handler saw is_grpc_=true on grpc-web request; ";
            }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            // Response should be a plain HTTP response — body present,
            // no grpc-status in headers OR trailers.
            if (resp.body != "web-response") {
                pass = false;
                err += "body='" + resp.body + "' (expected 'web-response'); ";
            }
            if (FindKV(resp.headers, "grpc-status")) {
                pass = false;
                err += "grpc-status header leaked onto non-gRPC response; ";
            }
            if (FindKV(resp.trailers, "grpc-status")) {
                pass = false;
                err += "grpc-status trailer leaked onto non-gRPC response; ";
            }
        }
        client.Disconnect();

        TestFramework::RecordTest(
            "application/grpc-web NOT classified as gRPC",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "application/grpc-web NOT classified as gRPC",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

inline void RunAllTests() {
    std::cout << "\n========== gRPC proxy wire-level suite ==========\n";
    TestG1_BufferedGrpcResponseEmitsTrailerFrame();
    TestG2_NotFoundOnGrpcRouteIsTrailersOnly();
    TestG3_NonPostGrpcSentinelInvalidArgument();
    TestG4_GrpcWebNotClassifiedAsGrpc();
}

}  // namespace GrpcProxyTests
