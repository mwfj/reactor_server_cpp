#pragma once

// grpc_web_edge_test.h — Edge cases, race conditions, memory-safety, and
// performance tests for the gRPC-Web bridge.
//
// Coverage dimensions NOT exercised by grpc_web_test.h (67 unit tests +
// GW1 integration):
//
//   EDGE CASES (GWE1–GWE10)
//     GWE1  Text-mode content-type with charset parameter is classified as
//           binary gRPC-Web (param parsed but does not set text flag).
//     GWE2  BuildTrailerFrame with empty grpc-message value includes the
//           key with an empty value (not silently omitted).
//     GWE3  DecodeBufferedTextBody on an empty body string succeeds.
//     GWE4  grpc-message with spaces and punctuation passes through the
//           trailer frame payload verbatim.
//     GWE5  RewriteTrailersOnlyForGrpcWeb is idempotent: calling twice on
//           the same response does not double-encode the body.
//     GWE6  BuildTrailerFrame with an empty trailer list produces a legal
//           5-byte frame (flag 0x80 + four zero-length bytes, no payload).
//     GWE7  TranslateOutboundData preserves the 3-byte alignment invariant
//           across two non-aligned calls (first 6 bytes encoded, 1 held).
//     GWE8  FlushAndBuildTrailerFrame in text mode emits a non-empty result
//           after accumulating a 1-byte residue from TranslateOutboundData.
//     GWE9  GrpcWebInboundBodyStream (text): 1-byte-at-a-time Push
//           accumulates until 4 bytes available, then decodes; never
//           returns OK with 0 bytes.
//     GWE10 GrpcWebInboundBodyStream: inner stream Push then Abort
//           propagates abort before any remaining bytes are decoded.
//
//   INTEGRATION EDGE CASES (GWE11–GWE14)
//     GWE11 H2 binary gRPC-Web Trailers-Only rewrite: flag byte 0x80
//           present, body equals BuildTrailerFrame binary, no H2 trailer
//           HEADERS frame leaked.
//     GWE12 H2 text-mode gRPC-Web Trailers-Only rewrite: body is valid
//           base64 that decodes to the binary BuildTrailerFrame output.
//     GWE13 +proto suffix on request content-type propagates to response
//           content-type (application/grpc-web+proto).
//     GWE14 64 KB binary body on a gRPC-Web route passes through intact
//           (bridge does not corrupt data frames in binary mode).
//
//   RACE CONDITIONS (GWE15–GWE18)
//     GWE15 Concurrent binary gRPC-Web requests (4 threads × 10 reqs) on
//           separate H2 connections: all succeed with correct body.
//     GWE16 Server stops while a handler is running in the gRPC-Web path:
//           clean teardown, no hang, no crash.
//     GWE17 Concurrent text-mode gRPC-Web requests (4 threads × 8 reqs):
//           all bodies decode to the same binary frame.
//     GWE18 20 rapid sequential binary gRPC-Web requests on one connection:
//           all produce identical bodies (no cross-request residue bleed).
//
//   MEMORY SAFETY (GWE19–GWE21)
//     GWE19 1000 sequential binary Trailers-Only rewrites: each body equals
//           the canonical BuildTrailerFrame result (no growing residue).
//     GWE20 1000 sequential text-mode rewrites: each body decodes to the
//           same binary frame (no accumulating state).
//     GWE21 GrpcWebInboundBodyStream: after the wrapper destructs, the
//           inner ChunkQueueBodyStream weak_ptr is expired.
//
//   PERFORMANCE (GWE22–GWE24)
//     GWE22 BuildTrailerFrame 100k iterations under 500 ms.
//     GWE23 IsGrpcWebMediaType 500k parse calls under 500 ms.
//     GWE24 TranslateOutboundData 1 MB in text mode under 50 ms.

#include "test_framework.h"
#include "test_server_runner.h"
#include "http/http_server.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/http_status.h"
#include "http/http_callbacks.h"
#include "http/route_options.h"
#include "http/body_stream_impl.h"
#include "config/server_config.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_web_bridge.h"
#include "upstream/grpc_web_inbound_body_stream.h"
#include "base64.h"

#include "http2/h2_trailer_test.h"   // TrailerAwareHttp2Client, FindTrailer

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

// Returns true when the binary was compiled with ASan, TSan, MSan, or UBSan,
// OR when the VALGRIND_TEST environment variable is set (weekly-valgrind CI
// job sets this before running ./test_runner). Perf tests skip under all of
// these because sanitizers impose a 5–50× slowdown that makes wall-clock
// limits meaningless. The logic / memory-safety tests in GWE1–GWE21 run
// unconditionally.
inline bool IsSanitizerOrValgrindBuild() noexcept {
#if defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer) || \
    __has_feature(memory_sanitizer)
    return true;
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    return true;
#endif
    return std::getenv("VALGRIND_TEST") != nullptr;
}

}  // namespace

namespace GrpcWebEdgeTests {

using ::H2TrailerTests::TrailerAwareHttp2Client;
using ::H2TrailerTests::FindTrailer;

// ---------------------------------------------------------------------------
// Test infrastructure helpers
// ---------------------------------------------------------------------------

static ServerConfig MakeGwEdgeTestConfig() {
    ServerConfig cfg;
    cfg.bind_host      = "127.0.0.1";
    cfg.bind_port      = 0;
    cfg.worker_threads = 2;
    cfg.http2.enabled  = true;
    return cfg;
}

// Build a fresh ChunkQueueBodyStream matching the pattern in grpc_web_test.h.
static std::shared_ptr<http::ChunkQueueBodyStream> MakeInnerStream() {
    http::ChunkQueueBodyStream::Config cfg;
    cfg.high_water_bytes = 65536;
    cfg.low_water_bytes  = 32768;
    return std::make_shared<http::ChunkQueueBodyStream>(std::move(cfg));
}

// ---------------------------------------------------------------------------
// EDGE CASES — pure logic, no server
// ---------------------------------------------------------------------------

// GWE1: content-type with charset parameter is classified as binary gRPC-Web,
// not text (the parameter does not affect the text/binary flag).
inline void TestGWE1_CharsetParamClassifiedAsBinary() {
    bool is_text = true;      // sentinel — must be cleared to false
    std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web; charset=utf-8", &is_text, &suffix);
    TestFramework::RecordTest(
        "GWE1: grpc-web with charset param: binary (not text), empty suffix",
        ok && !is_text && suffix.empty(),
        "ok=" + std::to_string(ok) +
        " is_text=" + std::to_string(is_text) +
        " suffix='" + suffix + "'");
}

// GWE2: BuildTrailerFrame preserves a key whose value is empty string.
inline void TestGWE2_EmptyGrpcMessageKeyPresent() {
    auto frame = GRPC_NAMESPACE::BuildTrailerFrame(
        {{"grpc-status", "0"}, {"grpc-message", ""}},
        /*text_mode=*/false);
    bool has_flag        = !frame.empty() &&
                           static_cast<uint8_t>(frame[0]) == 0x80u;
    bool has_status      = frame.find("grpc-status: 0")   != std::string::npos;
    bool has_message_key = frame.find("grpc-message: ")   != std::string::npos;
    TestFramework::RecordTest(
        "GWE2: BuildTrailerFrame with empty grpc-message keeps the key",
        has_flag && has_status && has_message_key,
        "frame.size=" + std::to_string(frame.size()));
}

// GWE3: DecodeBufferedTextBody on an empty body string must succeed and
// leave the body empty (base64 of "" is "").
inline void TestGWE3_DecodeBufferedTextBodyOnEmpty() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    std::string err;
    std::string body;  // empty
    bool ok = bridge.DecodeBufferedTextBody(body, &err);
    TestFramework::RecordTest(
        "GWE3: DecodeBufferedTextBody empty body succeeds, body stays empty",
        ok && err.empty() && body.empty(),
        "ok=" + std::to_string(ok) + " err='" + err + "'");
}

// GWE4: grpc-message with spaces and punctuation passes through verbatim
// in the raw trailer-frame payload bytes.
inline void TestGWE4_GrpcMessageWithSpacesPreserved() {
    const std::string msg = "connection reset by peer";
    auto frame = GRPC_NAMESPACE::BuildTrailerFrame(
        {{"grpc-status", "2"}, {"grpc-message", msg}},
        /*text_mode=*/false);
    bool has_flag    = !frame.empty() &&
                       static_cast<uint8_t>(frame[0]) == 0x80u;
    bool found_msg   = frame.find(msg) != std::string::npos;
    TestFramework::RecordTest(
        "GWE4: grpc-message with spaces/punctuation preserved in trailer frame",
        has_flag && found_msg,
        "found_msg=" + std::to_string(found_msg) +
        " frame.size=" + std::to_string(frame.size()));
}

// GWE5: RewriteTrailersOnlyForGrpcWeb is idempotent — calling it twice on
// the same response must produce an identical body and not double-encode.
inline void TestGWE5_RewriteTrailersOnlyIdempotent() {
    HttpRequest req;
    req.is_grpc_web_      = true;
    req.is_grpc_web_text_ = false;
    req.grpc_web_suffix_  = "";

    HttpResponse resp = GRPC_NAMESPACE::MakeTrailersOnlyResponse(
        GRPC_NAMESPACE::GrpcStatus::OK, "OK");

    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    const std::string body_first = resp.GetBody();

    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);  // second call
    const std::string body_second = resp.GetBody();

    TestFramework::RecordTest(
        "GWE5: RewriteTrailersOnlyForGrpcWeb idempotent (body unchanged on 2nd call)",
        !body_first.empty() && body_first == body_second,
        "first.size=" + std::to_string(body_first.size()) +
        " second.size=" + std::to_string(body_second.size()));
}

// GWE6: BuildTrailerFrame with an empty trailer list produces exactly 5 bytes:
// flag byte 0x80 followed by four zero-length bytes (big-endian 0).
inline void TestGWE6_BuildTrailerFrameEmptyListFiveByte() {
    auto frame = GRPC_NAMESPACE::BuildTrailerFrame({}, /*text_mode=*/false);
    bool correct_size = frame.size() == 5;
    bool flag_byte    = correct_size &&
                        static_cast<uint8_t>(frame[0]) == 0x80u;
    bool zero_len     = correct_size &&
                        frame[1] == '\x00' && frame[2] == '\x00' &&
                        frame[3] == '\x00' && frame[4] == '\x00';
    TestFramework::RecordTest(
        "GWE6: BuildTrailerFrame empty list → 5-byte header-only frame",
        correct_size && flag_byte && zero_len,
        "frame.size=" + std::to_string(frame.size()));
}

// GWE7: TranslateOutboundData 3-byte alignment invariant across two calls.
// Push 5 bytes (ABCDE): first 3 are encoded (base64 output == 4 chars),
// 2 bytes held as residue.  Push 2 more bytes (FG): residue is now 4 bytes;
// 3 are encoded (4 more chars), 1 byte remains.  Total encoded == 6 bytes.
inline void TestGWE7_TranslateOutboundDataResidueAlignment() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");

    auto out1 = bridge.TranslateOutboundData("ABCDE", 5);  // 3 → "QUJD" (4)
    auto out2 = bridge.TranslateOutboundData("FG",    2);  // residue 2+2=4 → 3 → "REVG" (4)

    // out1 + out2 must decode to exactly "ABCDEF" (6 bytes).
    std::string decoded;
    bool decode_ok = UTIL_NAMESPACE::DecodeStandard(out1 + out2, &decoded);

    TestFramework::RecordTest(
        "GWE7: TranslateOutboundData 5+2 bytes: first 6 encoded, 1 held in residue",
        decode_ok && decoded == "ABCDEF",
        "decoded='" + decoded + "' out1.size=" + std::to_string(out1.size()) +
        " out2.size=" + std::to_string(out2.size()));
}

// GWE8: FlushAndBuildTrailerFrame (text mode) emits non-empty output after
// a 1-byte residue has accumulated via TranslateOutboundData.
inline void TestGWE8_FlushIncludesResidueAndTrailer() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    (void)bridge.TranslateOutboundData("X", 1);  // 1 byte held as residue
    auto flushed = bridge.FlushAndBuildTrailerFrame({});
    // Must be non-empty: residue base64 + trailer-frame base64.
    TestFramework::RecordTest(
        "GWE8: FlushAndBuildTrailerFrame (text) non-empty after 1-byte residue",
        !flushed.empty(),
        "flushed.size=" + std::to_string(flushed.size()));
}

// GWE9: GrpcWebInboundBodyStream (text mode) — Push one base64 char at a
// time; the wrapper must accumulate until it has 4 chars, then decode.
// Critically, Read must never return OK with 0 bytes.
inline void TestGWE9_InboundStreamAccumulatesBeforeDecode() {
    auto inner   = MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);

    // Push "AAAA" one byte at a time (four separate Push calls).
    inner->Push("A");
    inner->Push("A");
    inner->Push("A");
    inner->Push("A");
    inner->CloseEmpty();

    static constexpr size_t kReadChunkBytes = 64;
    char buf[kReadChunkBytes] = {};
    size_t bytes_read = 0;

    // Read calls until EOS or ABORTED.
    int ok_with_zero    = 0;
    std::string decoded;
    for (int i = 0; i < 20; ++i) {
        bytes_read = 0;
        auto rc = wrapper->Read(buf, sizeof(buf), &bytes_read);
        if (rc == http::BodyStreamResult::OK) {
            if (bytes_read == 0) ++ok_with_zero;
            decoded.append(buf, bytes_read);
        } else if (rc == http::BodyStreamResult::END_OF_STREAM ||
                   rc == http::BodyStreamResult::ABORTED) {
            break;
        }
        // WOULD_BLOCK: continue iterating
    }
    // "AAAA" (base64) decodes to 3 zero bytes.
    bool correct = decoded == std::string(3, '\0');
    TestFramework::RecordTest(
        "GWE9: InboundBodyStream (text) 1-byte pushes: never OK+0, decodes correctly",
        ok_with_zero == 0 && correct,
        "ok_with_zero=" + std::to_string(ok_with_zero) +
        " decoded.size=" + std::to_string(decoded.size()));
}

// GWE10: GrpcWebInboundBodyStream (binary) — Push bytes then Abort the
// inner stream; subsequent Read must return ABORTED.
inline void TestGWE10_InboundStreamAbortedAfterPush() {
    auto inner   = MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Binary);

    inner->Push("data");
    inner->Abort("inner_transport_error");

    static constexpr size_t kReadChunkBytes = 64;
    char buf[kReadChunkBytes] = {};
    size_t bytes_read = 0;
    // Drain whatever was pushed before the abort.
    http::BodyStreamResult last_rc = http::BodyStreamResult::WOULD_BLOCK;
    for (int i = 0; i < 20; ++i) {
        last_rc = wrapper->Read(buf, sizeof(buf), &bytes_read);
        if (last_rc == http::BodyStreamResult::ABORTED ||
            last_rc == http::BodyStreamResult::END_OF_STREAM) {
            break;
        }
    }
    TestFramework::RecordTest(
        "GWE10: InboundBodyStream (binary) propagates ABORTED after inner Abort",
        last_rc == http::BodyStreamResult::ABORTED,
        "last_rc=" + std::to_string(static_cast<int>(last_rc)));
}

// ---------------------------------------------------------------------------
// INTEGRATION EDGE CASES — live HttpServer
// ---------------------------------------------------------------------------

// GWE11: Binary gRPC-Web Trailers-Only rewrite via live H2 server.
// Body must start with 0x80 and equal BuildTrailerFrame binary output.
// No grpc-status must appear in H2 trailer HEADERS.
inline void TestGWE11_BinaryTrailersOnlyRewriteLiveServer() {
    std::cout << "\n[TEST] GWE11: live H2 binary gRPC-Web Trailers-Only rewrite..." << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol       = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Edge/Binary",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "binary-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Edge/Binary", "",
                {{"content-type", "application/grpc-web"}});
            if (resp.error) { pass = false; err += "client error; "; }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            // Flag byte 0x80 must be present.
            if (resp.body.empty() ||
                static_cast<uint8_t>(resp.body[0]) != 0x80u) {
                pass = false;
                err += "missing 0x80 flag byte; ";
            }
            const std::string expected = GRPC_NAMESPACE::BuildTrailerFrame(
                {{"grpc-status", "0"}, {"grpc-message", "binary-ok"}}, false);
            if (resp.body != expected) {
                pass = false;
                err += "body mismatch expected.size=" +
                       std::to_string(expected.size()) +
                       " got.size=" + std::to_string(resp.body.size()) + "; ";
            }
            // grpc-status must NOT appear in H2 trailer HEADERS frame.
            if (FindTrailer(resp.trailers, "grpc-status")) {
                pass = false;
                err += "grpc-status leaked into H2 trailer HEADERS; ";
            }
            // content-type must be application/grpc-web.
            auto* ct = FindTrailer(resp.headers, "content-type");
            if (!ct || *ct != "application/grpc-web") {
                pass = false;
                err += "content-type=" + std::string(ct ? *ct : "missing") + "; ";
            }
        }
        client.Disconnect();
        TestFramework::RecordTest(
            "GWE11: binary gRPC-Web Trailers-Only: 0x80 flag, no H2 trailer HEADERS",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE11: binary gRPC-Web Trailers-Only: 0x80 flag, no H2 trailer HEADERS",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// GWE12: Text-mode gRPC-Web Trailers-Only rewrite via live H2 server.
// Body must be valid base64 that decodes to the binary BuildTrailerFrame.
//
// Regression guard: GrpcWebBridge must be constructed BEFORE the buffered
// text-mode decode gate in Start() so DecodeBufferedTextBody sees the body.
inline void TestGWE12_TextModeTrailersOnlyRewriteLiveServer() {
    std::cout << "\n[TEST] GWE12: live H2 text-mode gRPC-Web Trailers-Only..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Edge/Text",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "text-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Edge/Text", "",
                {{"content-type", "application/grpc-web-text"}});
            if (resp.error) { pass = false; err += "client error; "; }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            if (resp.body.empty()) {
                pass = false;
                err += "text-mode body is empty; ";
            } else {
                std::string decoded;
                bool decode_ok = UTIL_NAMESPACE::DecodeStandard(resp.body, &decoded);
                if (!decode_ok) {
                    pass = false;
                    err += "text-mode body not valid base64; ";
                } else {
                    const std::string expected_binary = GRPC_NAMESPACE::BuildTrailerFrame(
                        {{"grpc-status", "0"}, {"grpc-message", "text-ok"}},
                        /*text_mode=*/false);
                    if (decoded != expected_binary) {
                        pass = false;
                        err += "decoded body mismatch: decoded.size=" +
                               std::to_string(decoded.size()) +
                               " expected=" + std::to_string(expected_binary.size()) + "; ";
                    }
                }
            }
            // grpc-status must NOT appear in H2 trailer HEADERS.
            if (FindTrailer(resp.trailers, "grpc-status")) {
                pass = false;
                err += "grpc-status leaked into H2 trailer HEADERS; ";
            }
            // content-type must be application/grpc-web-text.
            auto* ct = FindTrailer(resp.headers, "content-type");
            if (!ct || *ct != "application/grpc-web-text") {
                pass = false;
                err += "content-type=" + std::string(ct ? *ct : "missing") +
                       " (expected application/grpc-web-text); ";
            }
        }
        client.Disconnect();
        TestFramework::RecordTest(
            "GWE12: text-mode gRPC-Web: body is valid base64 of binary trailer frame",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE12: text-mode gRPC-Web: body is valid base64 of binary trailer frame",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// GWE13: +proto suffix on request content-type propagates to the response
// content-type header.
inline void TestGWE13_SuffixPropagatesInResponseContentType() {
    std::cout << "\n[TEST] GWE13: +proto suffix propagates to response content-type..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Edge/Suffix",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "suffix-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Edge/Suffix", "",
                {{"content-type", "application/grpc-web+proto"}});
            if (resp.error) { pass = false; err += "client error; "; }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            auto* ct = FindTrailer(resp.headers, "content-type");
            const std::string expected_ct = "application/grpc-web+proto";
            if (!ct || *ct != expected_ct) {
                pass = false;
                err += "content-type='" + std::string(ct ? *ct : "missing") +
                       "' expected='" + expected_ct + "'; ";
            }
        }
        client.Disconnect();
        TestFramework::RecordTest(
            "GWE13: +proto suffix propagates to response content-type",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE13: +proto suffix propagates to response content-type",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// GWE14: 64 KB binary body on a gRPC-Web route passes through intact.
// Binary mode does not encode/decode data frames — verifies the pass-through
// contract for non-Trailers-Only responses.
inline void TestGWE14_LargeBodyBinaryPassThrough() {
    std::cout << "\n[TEST] GWE14: 64 KB binary gRPC-Web body passes through unchanged..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        static constexpr size_t BODY_SIZE = 65536;
        const std::string body_data(BODY_SIZE, 'Z');

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Edge/Large",
            [&body_data](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                HttpResponse resp;
                resp.Status(200)
                    .Header("content-type", "application/grpc-web")
                    .Body(body_data);
                resp.Trailer("grpc-status",  "0");
                resp.Trailer("grpc-message", "large-ok");
                complete(std::move(resp));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false; err = "connect failed";
        } else {
            auto resp = client.SendRequest(
                "POST", "/svc.Edge/Large", "",
                {{"content-type", "application/grpc-web"}});
            if (resp.error) { pass = false; err += "client error; "; }
            if (resp.status != 200) {
                pass = false;
                err += "status=" + std::to_string(resp.status) + "; ";
            }
            if (resp.body.size() != BODY_SIZE) {
                pass = false;
                err += "body_size=" + std::to_string(resp.body.size()) +
                       " (expected " + std::to_string(BODY_SIZE) + "); ";
            } else if (resp.body != body_data) {
                pass = false;
                err += "body content corrupted; ";
            }
        }
        client.Disconnect();
        TestFramework::RecordTest(
            "GWE14: 64 KB binary gRPC-Web body arrives intact",
            pass, err, TestFramework::TestCategory::OTHER);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE14: 64 KB binary gRPC-Web body arrives intact",
            false, e.what(), TestFramework::TestCategory::OTHER);
    }
}

// ---------------------------------------------------------------------------
// RACE CONDITIONS
// ---------------------------------------------------------------------------

// GWE15: 4 threads × 10 requests, each on a separate H2 connection,
// all sending binary gRPC-Web Trailers-Only requests concurrently.
inline void TestGWE15_ConcurrentBinaryRequestsNoCorruption() {
    std::cout << "\n[TEST] GWE15: Concurrent binary gRPC-Web requests (4×10)..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Race/Concurrent",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "concurrent-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        const std::string expected = GRPC_NAMESPACE::BuildTrailerFrame(
            {{"grpc-status", "0"}, {"grpc-message", "concurrent-ok"}}, false);

        static constexpr int NUM_THREADS     = 4;
        static constexpr int REQS_PER_THREAD = 10;

        std::atomic<int> success_count{0};
        std::atomic<int> fail_count{0};

        std::vector<std::thread> threads;
        threads.reserve(NUM_THREADS);
        for (int t = 0; t < NUM_THREADS; ++t) {
            threads.emplace_back([&]() {
                TrailerAwareHttp2Client client;
                if (!client.Connect("127.0.0.1", port)) {
                    fail_count.fetch_add(REQS_PER_THREAD,
                                        std::memory_order_relaxed);
                    return;
                }
                for (int r = 0; r < REQS_PER_THREAD; ++r) {
                    auto resp = client.SendRequest(
                        "POST", "/svc.Race/Concurrent", "",
                        {{"content-type", "application/grpc-web"}});
                    if (!resp.error && resp.status == 200 &&
                        resp.body == expected) {
                        success_count.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        fail_count.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                client.Disconnect();
            });
        }
        for (auto& th : threads) th.join();

        const int expected_total = NUM_THREADS * REQS_PER_THREAD;
        TestFramework::RecordTest(
            "GWE15: Concurrent binary gRPC-Web: all succeed with correct body",
            success_count.load() == expected_total && fail_count.load() == 0,
            "success=" + std::to_string(success_count.load()) +
            " fail=" + std::to_string(fail_count.load()),
            TestFramework::TestCategory::RACE_CONDITION);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE15: Concurrent binary gRPC-Web: all succeed with correct body",
            false, e.what(), TestFramework::TestCategory::RACE_CONDITION);
    }
}

// GWE16: Server stops while a gRPC-Web handler is in flight (truly async).
//
// The key invariant: HttpServer::Stop() must complete within its drain
// timeout even when an async handler has captured `complete` and has not
// yet called it. The handler lambda must return immediately (dispatcher
// is not blocked) — a background thread holds `complete` and calls it
// AFTER Stop() returns. This exercises the teardown-vs-in-flight race
// without blocking the dispatcher thread.
//
// Regression contract: Stop() returns within 15 s (drain budget 2 s +
// multi-phase overhead). After Stop() returns, the background thread
// calls `complete` harmlessly — no crash, no sanitizer report.
inline void TestGWE16_ServerStopWithInFlightRequest() {
    std::cout << "\n[TEST] GWE16: Server stop with in-flight gRPC-Web request..."
              << std::endl;
    try {
        // Short drain timeout: Stop() returns quickly once the H2 drain
        // phase force-closes the stalled connection.
        ServerConfig cfg = MakeGwEdgeTestConfig();
        cfg.shutdown_drain_timeout_sec = 2;
        HttpServer server(cfg);

        // Shared control between the async handler background thread and the
        // test driver. The background thread holds `complete`; the test driver
        // signals it to call (or drop) complete after Stop() returns.
        std::atomic<bool> handler_started{false};
        std::atomic<bool> allow_complete{false};

        http::RouteOptions opts;
        opts.protocol         = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;

        // Detached background threads created by the handler that outlive the
        // server are joined here so the test does not exit with live threads.
        std::vector<std::thread> bg_threads;
        std::mutex bg_threads_mtx;

        server.RouteAsync(
            "POST", "/svc.Race/Slow",
            [&](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                // Return immediately from the dispatcher thread — the
                // background thread holds `complete` and delays the reply.
                handler_started.store(true, std::memory_order_release);
                auto complete_ptr =
                    std::make_shared<HttpRouter::AsyncCompletionCallback>(
                        std::move(complete));
                std::lock_guard<std::mutex> lck(bg_threads_mtx);
                bg_threads.emplace_back([&allow_complete, complete_ptr]() {
                    while (!allow_complete.load(std::memory_order_acquire)) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    }
                    // Server may already be stopped — complete() is a no-op
                    // after teardown (connection already closed).
                    (*complete_ptr)(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                        GRPC_NAMESPACE::GrpcStatus::OK, "late-ok"));
                });
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        // Send a request; the handler will return immediately to the
        // dispatcher while the background thread holds `complete`.
        std::thread client_thread([&]() {
            TrailerAwareHttp2Client client;
            if (client.Connect("127.0.0.1", port)) {
                client.SendRequest(
                    "POST", "/svc.Race/Slow", "",
                    {{"content-type", "application/grpc-web"}});
                client.Disconnect();
            }
        });

        // Wait for the handler to fire (max 3 s).
        auto t0 = std::chrono::steady_clock::now();
        while (!handler_started.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            if (std::chrono::steady_clock::now() - t0 > std::chrono::seconds(3))
                break;
        }

        // Stop the server WHILE the background thread still holds `complete`.
        // Stop() must return within its drain budget — the H2 drain phase
        // will force-close the stalled session after the 2 s timeout.
        std::atomic<bool> stop_done{false};
        std::thread stop_thread([&]() {
            server.Stop();
            stop_done.store(true, std::memory_order_release);
        });

        // Poll for up to 15 s — 2 s drain × ~3 sequential phases + margin.
        auto t1 = std::chrono::steady_clock::now();
        bool stop_returned_in_time = false;
        while (std::chrono::steady_clock::now() - t1 < std::chrono::seconds(15)) {
            if (stop_done.load(std::memory_order_acquire)) {
                stop_returned_in_time = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        // Unblock everything for clean join.
        allow_complete.store(true, std::memory_order_release);
        // If Stop() is genuinely hung (test infrastructure bug, not server
        // bug), detach so the test runner itself doesn't hang. The poll above
        // already asserts correctness via stop_returned_in_time.
        if (stop_done.load(std::memory_order_acquire)) {
            stop_thread.join();
        } else {
            stop_thread.detach();
        }
        client_thread.join();
        {
            std::lock_guard<std::mutex> lck(bg_threads_mtx);
            for (auto& t : bg_threads) {
                if (t.joinable()) t.join();
            }
        }

        TestFramework::RecordTest(
            "GWE16: Server stop with in-flight gRPC-Web: drain completes within deadline",
            stop_returned_in_time,
            stop_returned_in_time
                ? ""
                : "Stop() did not return within 15 s — drain may be blocked",
            TestFramework::TestCategory::RACE_CONDITION);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE16: Server stop with in-flight gRPC-Web: drain completes within deadline",
            false, e.what(), TestFramework::TestCategory::RACE_CONDITION);
    }
}

// GWE17: 4 threads × 8 requests, text-mode gRPC-Web on separate H2
// connections.  Each body must decode to the same binary trailer frame.
inline void TestGWE17_ConcurrentTextModeRequests() {
    std::cout << "\n[TEST] GWE17: Concurrent text-mode gRPC-Web requests (4×8)..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Race/Text",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "text-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        const std::string expected_binary = GRPC_NAMESPACE::BuildTrailerFrame(
            {{"grpc-status", "0"}, {"grpc-message", "text-ok"}}, false);

        static constexpr int NUM_THREADS     = 4;
        static constexpr int REQS_PER_THREAD = 8;

        std::atomic<int> success_count{0};
        std::atomic<int> fail_count{0};

        std::vector<std::thread> threads;
        threads.reserve(NUM_THREADS);
        for (int t = 0; t < NUM_THREADS; ++t) {
            threads.emplace_back([&]() {
                TrailerAwareHttp2Client client;
                if (!client.Connect("127.0.0.1", port)) {
                    fail_count.fetch_add(REQS_PER_THREAD,
                                        std::memory_order_relaxed);
                    return;
                }
                for (int r = 0; r < REQS_PER_THREAD; ++r) {
                    auto resp = client.SendRequest(
                        "POST", "/svc.Race/Text", "",
                        {{"content-type", "application/grpc-web-text"}});
                    if (resp.error || resp.status != 200 || resp.body.empty()) {
                        fail_count.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    std::string decoded;
                    if (!UTIL_NAMESPACE::DecodeStandard(resp.body, &decoded) ||
                        decoded != expected_binary) {
                        fail_count.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        success_count.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                client.Disconnect();
            });
        }
        for (auto& th : threads) th.join();

        const int expected_total = NUM_THREADS * REQS_PER_THREAD;
        TestFramework::RecordTest(
            "GWE17: Concurrent text-mode gRPC-Web: all bodies decode correctly",
            success_count.load() == expected_total && fail_count.load() == 0,
            "success=" + std::to_string(success_count.load()) +
            " fail=" + std::to_string(fail_count.load()),
            TestFramework::TestCategory::RACE_CONDITION);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE17: Concurrent text-mode gRPC-Web: all bodies decode correctly",
            false, e.what(), TestFramework::TestCategory::RACE_CONDITION);
    }
}

// GWE18: 20 rapid sequential binary gRPC-Web requests on one H2 connection.
// Each response body must equal the canonical BuildTrailerFrame output —
// verifying no cross-request residue bleed.
inline void TestGWE18_SequentialNoResidueBleed() {
    std::cout << "\n[TEST] GWE18: Sequential binary gRPC-Web (20 reqs): no residue bleed..."
              << std::endl;
    try {
        HttpServer server(MakeGwEdgeTestConfig());

        http::RouteOptions opts;
        opts.protocol        = http::RouteProtocol::Grpc;
        opts.grpc_web_enabled = true;
        server.RouteAsync(
            "POST", "/svc.Race/Sequential",
            [](const HttpRequest&,
               HttpRouter::InterimResponseSender,
               HttpRouter::ResourcePusher,
               HttpRouter::StreamingResponseSender,
               HttpRouter::AsyncCompletionCallback complete) {
                complete(GRPC_NAMESPACE::MakeTrailersOnlyResponse(
                    GRPC_NAMESPACE::GrpcStatus::OK, "seq-ok"));
            },
            opts);

        TestServerRunner<HttpServer> runner(server);
        const int port = runner.GetPort();

        TrailerAwareHttp2Client client;
        bool pass = true;
        std::string err;

        if (!client.Connect("127.0.0.1", port)) {
            pass = false; err = "connect failed";
        } else {
            const std::string expected = GRPC_NAMESPACE::BuildTrailerFrame(
                {{"grpc-status", "0"}, {"grpc-message", "seq-ok"}}, false);

            for (int i = 0; i < 20 && pass; ++i) {
                auto resp = client.SendRequest(
                    "POST", "/svc.Race/Sequential", "",
                    {{"content-type", "application/grpc-web"}});
                if (resp.error || resp.status != 200 || resp.body != expected) {
                    pass = false;
                    err += "req[" + std::to_string(i) + "]"
                           " error=" + std::to_string(resp.error) +
                           " status=" + std::to_string(resp.status) +
                           " body.size=" + std::to_string(resp.body.size()) + "; ";
                }
            }
        }
        client.Disconnect();
        TestFramework::RecordTest(
            "GWE18: 20 sequential binary gRPC-Web: no residue bleed, all bodies correct",
            pass, err, TestFramework::TestCategory::RACE_CONDITION);
    } catch (const std::exception& e) {
        TestFramework::RecordTest(
            "GWE18: 20 sequential binary gRPC-Web: no residue bleed, all bodies correct",
            false, e.what(), TestFramework::TestCategory::RACE_CONDITION);
    }
}

// ---------------------------------------------------------------------------
// MEMORY SAFETY
// ---------------------------------------------------------------------------

// GWE19: 1000 binary Trailers-Only rewrites in a loop — each creates its
// own GrpcWebBridge; body must equal the canonical frame every iteration.
inline void TestGWE19_BinaryRewrite1000Iterations() {
    const std::string expected = GRPC_NAMESPACE::BuildTrailerFrame(
        {{"grpc-status", "0"}, {"grpc-message", "mem-ok"}}, false);

    bool pass = true;
    std::string err;
    for (int i = 0; i < 1000; ++i) {
        HttpRequest req;
        req.is_grpc_web_      = true;
        req.is_grpc_web_text_ = false;
        req.grpc_web_suffix_  = "";

        HttpResponse resp = GRPC_NAMESPACE::MakeTrailersOnlyResponse(
            GRPC_NAMESPACE::GrpcStatus::OK, "mem-ok");
        GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);

        if (resp.GetBody() != expected) {
            pass = false;
            err  = "iter=" + std::to_string(i) +
                   " body.size=" + std::to_string(resp.GetBody().size());
            break;
        }
    }
    TestFramework::RecordTest(
        "GWE19: 1000 binary Trailers-Only rewrites: identical body each time",
        pass, err);
}

// GWE20: 1000 text-mode Trailers-Only rewrites — each body must decode to
// the same binary frame (no cross-iteration state accumulation).
inline void TestGWE20_TextModeRewrite1000Iterations() {
    const std::string expected_binary = GRPC_NAMESPACE::BuildTrailerFrame(
        {{"grpc-status", "0"}, {"grpc-message", "mem-ok"}}, false);

    bool pass = true;
    std::string err;
    for (int i = 0; i < 1000; ++i) {
        HttpRequest req;
        req.is_grpc_web_      = true;
        req.is_grpc_web_text_ = true;
        req.grpc_web_suffix_  = "";

        HttpResponse resp = GRPC_NAMESPACE::MakeTrailersOnlyResponse(
            GRPC_NAMESPACE::GrpcStatus::OK, "mem-ok");
        GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);

        const std::string& body = resp.GetBody();
        std::string decoded;
        if (!UTIL_NAMESPACE::DecodeStandard(body, &decoded) ||
            decoded != expected_binary) {
            pass = false;
            err  = "iter=" + std::to_string(i) +
                   " body.size=" + std::to_string(body.size()) +
                   " decoded.size=" + std::to_string(decoded.size());
            break;
        }
    }
    TestFramework::RecordTest(
        "GWE20: 1000 text-mode Trailers-Only rewrites: each decodes to correct binary",
        pass, err);
}

// GWE21: GrpcWebInboundBodyStream destructs and releases the inner stream.
// After the wrapper goes out of scope, the weak_ptr to the inner stream
// must be expired (ref-count reached zero).
inline void TestGWE21_InboundStreamDestructReleasesInner() {
    auto inner = MakeInnerStream();
    std::weak_ptr<http::ChunkQueueBodyStream> weak_inner = inner;

    {
        // Transfer ownership into the wrapper; release local strong ref.
        GrpcWebInboundBodyStream wrapper(
            inner, GrpcWebInboundBodyStream::Mode::Binary);
        inner.reset();  // local ref released; wrapper holds the only ref

        // Drive to EOS so the wrapper can finish cleanly.
        inner = weak_inner.lock();  // re-acquire for Push; ok because wrapper still alive
        if (inner) {
            inner->CloseEmpty();
            inner.reset();  // release again
        }

        static constexpr size_t kEosReadBytes = 16;
        char buf[kEosReadBytes] = {};
        size_t n = 0;
        wrapper.Read(buf, sizeof(buf), &n);  // consume EOS
        // wrapper destructs at end of this block.
    }

    TestFramework::RecordTest(
        "GWE21: GrpcWebInboundBodyStream destructs and releases inner stream",
        weak_inner.expired(),
        "inner still alive after wrapper dtor");
}

// ---------------------------------------------------------------------------
// PERFORMANCE
// ---------------------------------------------------------------------------

// GWE22: BuildTrailerFrame 100k iterations under 500 ms.
inline void TestGWE22_BuildTrailerFrameThroughput() {
    if (IsSanitizerOrValgrindBuild()) {
        std::cout << "  GWE22: skipped under sanitizer/valgrind\n";
        TestFramework::RecordTest(
            "GWE22: BuildTrailerFrame 100k iterations under 500 ms",
            true, "skipped under sanitizer/valgrind",
            TestFramework::TestCategory::OTHER);
        return;
    }

    static constexpr int     N        = 100000;
    static constexpr int64_t LIMIT_MS = 500;

    const std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}, {"grpc-message", "OK"},
    };

    auto t0 = std::chrono::steady_clock::now();
    volatile size_t total_bytes = 0;
    for (int i = 0; i < N; ++i) {
        auto frame = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
        total_bytes += frame.size();
    }
    int64_t elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    std::cout << "  GWE22: BuildTrailerFrame " << N << " calls in "
              << elapsed_ms << " ms (total_bytes=" << total_bytes << ")\n";

    TestFramework::RecordTest(
        "GWE22: BuildTrailerFrame 100k iterations under 500 ms",
        elapsed_ms < LIMIT_MS,
        "elapsed_ms=" + std::to_string(elapsed_ms),
        TestFramework::TestCategory::OTHER);
}

// GWE23: IsGrpcWebMediaType 500k calls under 500 ms.
inline void TestGWE23_IsGrpcWebMediaTypeThroughput() {
    if (IsSanitizerOrValgrindBuild()) {
        std::cout << "  GWE23: skipped under sanitizer/valgrind\n";
        TestFramework::RecordTest(
            "GWE23: IsGrpcWebMediaType 500k calls under 500 ms",
            true, "skipped under sanitizer/valgrind",
            TestFramework::TestCategory::OTHER);
        return;
    }

    static constexpr int     N        = 500000;
    static constexpr int64_t LIMIT_MS = 500;

    const std::vector<std::string> inputs = {
        "application/grpc-web",
        "application/grpc-web-text+proto",
        "application/json",
        "application/grpc-web; charset=utf-8",
        "text/html",
    };

    auto t0 = std::chrono::steady_clock::now();
    volatile int hits = 0;
    for (int i = 0; i < N; ++i) {
        bool is_text = false;
        std::string suffix;
        if (GRPC_NAMESPACE::IsGrpcWebMediaType(
                inputs[i % inputs.size()], &is_text, &suffix)) {
            ++hits;
        }
    }
    int64_t elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    std::cout << "  GWE23: IsGrpcWebMediaType " << N << " calls in "
              << elapsed_ms << " ms (hits=" << hits << ")\n";

    TestFramework::RecordTest(
        "GWE23: IsGrpcWebMediaType 500k calls under 500 ms",
        elapsed_ms < LIMIT_MS,
        "elapsed_ms=" + std::to_string(elapsed_ms),
        TestFramework::TestCategory::OTHER);
}

// GWE24: TranslateOutboundData 1 MB in text mode under 50 ms.
inline void TestGWE24_TranslateOutboundData1MB() {
    if (IsSanitizerOrValgrindBuild()) {
        std::cout << "  GWE24: skipped under sanitizer/valgrind\n";
        TestFramework::RecordTest(
            "GWE24: TranslateOutboundData 1 MB text-mode under 50 ms",
            true, "skipped under sanitizer/valgrind",
            TestFramework::TestCategory::OTHER);
        return;
    }

    static constexpr size_t  DATA_SIZE = 1024 * 1024;   // 1 MB
    static constexpr int64_t LIMIT_MS  = 50;

    const std::string data(DATA_SIZE, 'A');
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");

    auto t0 = std::chrono::steady_clock::now();
    size_t total_out = 0;
    static constexpr size_t CHUNK = 4096;
    for (size_t off = 0; off < DATA_SIZE; off += CHUNK) {
        size_t len = std::min(CHUNK, DATA_SIZE - off);
        auto out   = bridge.TranslateOutboundData(data.data() + off, len);
        total_out += out.size();
    }
    auto flushed = bridge.FlushAndBuildTrailerFrame({});
    total_out += flushed.size();

    int64_t elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    std::cout << "  GWE24: TranslateOutboundData 1 MB text-mode in "
              << elapsed_ms << " ms (total_out=" << total_out << ")\n";

    // Base64 of 1 MB ≈ 1.37 MB of output; sanity-check bounds.
    bool output_sane = total_out > DATA_SIZE && total_out < DATA_SIZE * 2;

    TestFramework::RecordTest(
        "GWE24: TranslateOutboundData 1 MB text-mode under 50 ms",
        elapsed_ms < LIMIT_MS && output_sane,
        "elapsed_ms=" + std::to_string(elapsed_ms) +
        " total_out=" + std::to_string(total_out),
        TestFramework::TestCategory::OTHER);
}

// ---------------------------------------------------------------------------
// GWE25: IsGrpcWebMediaType rejects a suffix that starts with '-' (not alnum).
//        RFC 6838 §4.2 requires the first character of the restricted-name-first
//        (type/subtype suffix body) to be ALPHA or DIGIT.
//        "application/grpc-web+-proto" was incorrectly admitted because the loop
//        checked every char for the allowed set but never checked that the first
//        char is ALPHA/DIGIT — a leading '-' is in the allowed set but violates
//        the first-char rule.
// ---------------------------------------------------------------------------
inline void TestGWE25_SuffixRejectsLeadingHyphen() {
    bool is_text = false;
    std::string suffix;
    // "+-proto" — suffix body starts with '-' (invalid under RFC 6838 §4.2).
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+-proto", &is_text, &suffix);
    TestFramework::RecordTest(
        "GWE25: IsGrpcWebMediaType rejects suffix starting with '-' (RFC 6838 §4.2)",
        !ok,
        "ok=" + std::to_string(ok) + " suffix='" + suffix + "'");
}

// ---------------------------------------------------------------------------
// GWE26: MaybeClassifyGrpcWebOnH1 rejects path "/" — no second slash, so
//        Service and Method cannot be extracted. Must set grpc_reject_kind_
//        = InvalidArgument and return without marking the request admitted.
// ---------------------------------------------------------------------------
inline void TestGWE26_MaybeClassifyGrpcWebOnH1_RejectsRootPath() {
    HttpRequest req;
    req.http_major       = 1;
    req.method           = "POST";
    req.path             = "/";
    req.headers["content-type"] = "application/grpc-web";

    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol         = http::RouteProtocol::Auto;

    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);

    const bool rejected = req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument;

    TestFramework::RecordTest(
        "GWE26: MaybeClassifyGrpcWebOnH1 rejects root path '/'",
        rejected,
        "grpc_reject_kind_set=" + std::to_string(req.grpc_reject_kind_.has_value()));
}

// ---------------------------------------------------------------------------
// GWE27: MaybeClassifyGrpcWebOnH1 rejects path "/Service" (no second slash,
//        method segment absent). Same fix — must set InvalidArgument.
// ---------------------------------------------------------------------------
inline void TestGWE27_MaybeClassifyGrpcWebOnH1_RejectsSinglePartPath() {
    HttpRequest req;
    req.http_major       = 1;
    req.method           = "POST";
    req.path             = "/SomeService";
    req.headers["content-type"] = "application/grpc-web";

    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol         = http::RouteProtocol::Auto;

    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);

    const bool rejected = req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument;

    TestFramework::RecordTest(
        "GWE27: MaybeClassifyGrpcWebOnH1 rejects '/Service' (no method segment)",
        rejected,
        "grpc_reject_kind_set=" + std::to_string(req.grpc_reject_kind_.has_value()));
}

// ---------------------------------------------------------------------------
// GWE28: ClassifyRequest (H2) rejects path "/" — same invariant as GWE26/27
//        but exercised through the H2 classifier in grpc_synthesis.cc.
// ---------------------------------------------------------------------------
inline void TestGWE28_ClassifyRequestH2_RejectsRootPath() {
    HttpRequest req;
    req.http_major       = 2;
    req.method           = "POST";
    req.path             = "/";
    req.headers["content-type"] = "application/grpc";

    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Grpc;

    GRPC_NAMESPACE::ClassifyRequest(req, opts);

    const bool classified_grpc = req.is_grpc_;
    const bool rejected = req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument;

    TestFramework::RecordTest(
        "GWE28: ClassifyRequest (H2) rejects root path '/' with InvalidArgument",
        classified_grpc && rejected,
        "is_grpc_=" + std::to_string(classified_grpc) +
        " grpc_reject_kind_set=" + std::to_string(req.grpc_reject_kind_.has_value()));
}

// ---------------------------------------------------------------------------
// GWE29: BuildTrailerFrame strips CR/LF from grpc-message values.
//        A grpc-message containing "\r\n" must not land verbatim in the
//        ASCII-encoded trailer-frame payload, as it would create spurious
//        field separators inside a value.
//        The test verifies that the VALUE portion (after "grpc-message: ")
//        contains neither CR nor LF, while field-separator "\r\n" between
//        entries is expected and not counted as injection.
// ---------------------------------------------------------------------------
inline void TestGWE29_TrailerFrameStripsControlCharsFromGrpcMessage() {
    const std::string evil_msg = "bad\r\nnewline\ninjected";
    // Only grpc-message — no field separator "\r\n" between entries.
    const auto frame = GRPC_NAMESPACE::BuildTrailerFrame(
        {{"grpc-message", evil_msg}},
        /*text_mode=*/false);

    const bool has_flag = !frame.empty() &&
                          static_cast<uint8_t>(frame[0]) == 0x80u;
    // Payload is everything after the 5-byte frame header.
    const std::string payload(frame.begin() + 5, frame.end());
    // The entire payload is "grpc-message: <value>"; locate the value.
    static const std::string kPrefix = "grpc-message: ";
    const size_t val_start = payload.find(kPrefix);
    bool no_cr_in_value  = true;
    bool no_lf_in_value  = true;
    if (val_start != std::string::npos) {
        const std::string value = payload.substr(val_start + kPrefix.size());
        no_cr_in_value = value.find('\r') == std::string::npos;
        no_lf_in_value = value.find('\n') == std::string::npos;
    } else {
        no_cr_in_value = false;  // prefix not found → test failure
        no_lf_in_value = false;
    }

    TestFramework::RecordTest(
        "GWE29: BuildTrailerFrame strips CR/LF from grpc-message value",
        has_flag && no_cr_in_value && no_lf_in_value,
        "frame.size=" + std::to_string(frame.size()) +
        " no_cr_in_value=" + std::to_string(no_cr_in_value) +
        " no_lf_in_value=" + std::to_string(no_lf_in_value));
}

// ---------------------------------------------------------------------------
// GWE30: RewriteTrailersOnlyForGrpcWeb with an empty trailer list synthesizes
//        UNKNOWN(2). This is the unit-level guard for the I1 fix: without the
//        fix a Trailers-Only response with no trailers would produce a 5-byte
//        empty frame (0x80 + 4 zero bytes) that carries no grpc-status, leaving
//        gRPC clients unable to decode the response status.
// ---------------------------------------------------------------------------
inline void TestGWE30_RewriteEmptyTrailersSynthesizesUnknown() {
    // Build a Trailers-Only response whose trailer list is deliberately empty.
    HttpResponse resp;
    resp.Status(200);
    resp.MarkTrailersOnly();
    // No Trailer() calls — empty list.

    HttpRequest req;
    req.is_grpc_web_      = true;
    req.is_grpc_web_text_ = false;
    req.grpc_web_suffix_  = "";

    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);

    const std::string& body = resp.GetBody();
    bool pass = true;
    std::string err;

    // Must have the 0x80 trailer-frame flag byte.
    if (body.empty() || static_cast<unsigned char>(body[0]) != 0x80) {
        pass = false;
        err += "body[0] != 0x80 (no trailer frame emitted); "
               "body.size=" + std::to_string(body.size()) + "; ";
    }
    // Must contain grpc-status: 2 (UNKNOWN).
    if (body.find("grpc-status: 2") == std::string::npos &&
        body.find("grpc-status:2") == std::string::npos) {
        pass = false;
        err += "grpc-status:2 (UNKNOWN) not found in synthesized trailer frame; ";
    }

    TestFramework::RecordTest(
        "GWE30: RewriteTrailersOnlyForGrpcWeb empty trailers synthesizes UNKNOWN(2)",
        pass, err);
}

// GWE31: AssignTrailersOnlyInPlace preserves caller-stamped headers.
// A reject path that stamps "Connection: close" before calling
// SynthesizeMiddlewareReject must see the header survive on the Trailers-Only
// output (wholesale resp = MakeTrailersOnlyResponse(...) would destroy it).
inline void TestGWE31_AssignTrailersOnlyInPlace_PreservesCallerStampedHeaders() {
    HttpRequest req;
    req.http_major = 2;
    req.is_grpc_ = true;
    req.path = "/svc.Test/RateLimit";

    HttpResponse resp;
    resp.Status(HttpStatus::TOO_MANY_REQUESTS);
    resp.Header("connection", "close");        // stamped by rate-limit middleware
    resp.Header("retry-after", "30");          // stamped by rate-limit middleware

    GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, GRPC_NAMESPACE::MiddlewareRejectKind::RateLimit);

    bool is_to = resp.IsTrailersOnly();
    bool has_close = false;
    bool has_retry = false;
    for (auto& kv : resp.GetHeaders()) {
        if (kv.first == "connection"  && kv.second == "close") has_close = true;
        if (kv.first == "retry-after" && kv.second == "30")    has_retry = true;
    }
    TestFramework::RecordTest(
        "GWE31: AssignTrailersOnlyInPlace preserves 'Connection: close' and "
        "'Retry-After' headers stamped before reject",
        is_to && has_close && has_retry,
        "is_to=" + std::to_string(is_to) +
        " has_close=" + std::to_string(has_close) +
        " has_retry=" + std::to_string(has_retry));
}

// ---------------------------------------------------------------------------
// GWE32: H1 classifier reject on a gRPC-Web request emits a gRPC-Web trailer
//        frame (Finding #1 regression guard).
//
// Before Fix #1, flags were set AFTER validation so a rejected path left
// is_grpc_web_=false. HandleClassifierReject keyed on is_grpc_web_ to decide
// whether to emit a gRPC-Web trailer frame — without the flag the response
// was a raw HTTP 400 that browser gRPC-Web clients cannot parse.
// ---------------------------------------------------------------------------
inline void TestGWE32_H1ClassifierRejectEmitsGrpcWebTrailerFrame() {
    // Simulate an H1 gRPC-Web request with a malformed path (empty method).
    HttpRequest req;
    req.http_major = 1;
    req.http_minor = 1;
    req.method = "POST";
    req.path = "/Service/";          // empty method segment — must reject
    req.headers["content-type"] = "application/grpc-web";

    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol = http::RouteProtocol::Grpc;

    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);

    // After Fix #1: flags are set BEFORE validation.
    const bool flags_set = req.is_grpc_web_ && req.is_grpc_;
    const bool rejected = req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument;

    // Now produce the reject response (mirrors dispatch-lambda-top flow).
    // Step 1: HandleClassifierReject stamps the Trailers-Only gRPC response.
    // Step 2: RewriteTrailersOnlyForGrpcWeb converts it to the in-stream
    //         trailer frame that gRPC-Web clients expect. Both steps run on
    //         the H1 path before the response is written to the socket.
    HttpResponse resp;
    bool handled = GRPC_NAMESPACE::HandleClassifierReject(req, resp);
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    // After rewrite, IsTrailersOnly() is false and the body is the frame.
    const std::string body = resp.GetBody();  // copy for stable reference
    const bool has_flag_byte = !body.empty() &&
        (static_cast<uint8_t>(body[0]) == 0x80u);
    // The trailer frame payload must contain grpc-status.
    const std::string payload = body.size() > 5 ? body.substr(5) : "";
    const bool has_grpc_status = payload.find("grpc-status") != std::string::npos;

    TestFramework::RecordTest(
        "GWE32: H1 gRPC-Web reject emits trailer frame body (flags before validation)",
        flags_set && rejected && handled && has_flag_byte && has_grpc_status,
        "flags_set=" + std::to_string(flags_set) +
        " rejected=" + std::to_string(rejected) +
        " handled=" + std::to_string(handled) +
        " flag_byte=" + std::to_string(has_flag_byte) +
        " grpc_status_in_payload=" + std::to_string(has_grpc_status) +
        " rewritten=" + std::to_string(resp.IsGrpcWebRewritten()) +
        " body_sz=" + std::to_string(body.size()));
}

// ---------------------------------------------------------------------------
// RunAllTests — entry point called from run_test.cc
// ---------------------------------------------------------------------------

inline void RunAllTests() {
    std::cout << "====================================\n"
              << "gRPC-Web Edge / Race / Memory / Perf Tests\n"
              << "====================================\n" << std::endl;

    // Edge cases (pure logic)
    TestGWE1_CharsetParamClassifiedAsBinary();
    TestGWE2_EmptyGrpcMessageKeyPresent();
    TestGWE3_DecodeBufferedTextBodyOnEmpty();
    TestGWE4_GrpcMessageWithSpacesPreserved();
    TestGWE5_RewriteTrailersOnlyIdempotent();
    TestGWE6_BuildTrailerFrameEmptyListFiveByte();
    TestGWE7_TranslateOutboundDataResidueAlignment();
    TestGWE8_FlushIncludesResidueAndTrailer();
    TestGWE9_InboundStreamAccumulatesBeforeDecode();
    TestGWE10_InboundStreamAbortedAfterPush();
    // Regression guards for PR#39 review fixes
    TestGWE25_SuffixRejectsLeadingHyphen();
    TestGWE26_MaybeClassifyGrpcWebOnH1_RejectsRootPath();
    TestGWE27_MaybeClassifyGrpcWebOnH1_RejectsSinglePartPath();
    TestGWE28_ClassifyRequestH2_RejectsRootPath();
    TestGWE29_TrailerFrameStripsControlCharsFromGrpcMessage();
    TestGWE30_RewriteEmptyTrailersSynthesizesUnknown();
    // Round-7 review fix regression tests
    TestGWE31_AssignTrailersOnlyInPlace_PreservesCallerStampedHeaders();
    // Finding #1 regression guard: H1 reject emits gRPC-Web trailer frame.
    TestGWE32_H1ClassifierRejectEmitsGrpcWebTrailerFrame();

    // Integration edge cases (live server)
    TestGWE11_BinaryTrailersOnlyRewriteLiveServer();
    TestGWE12_TextModeTrailersOnlyRewriteLiveServer();
    TestGWE13_SuffixPropagatesInResponseContentType();
    TestGWE14_LargeBodyBinaryPassThrough();

    // Race conditions (concurrent)
    TestGWE15_ConcurrentBinaryRequestsNoCorruption();
    TestGWE16_ServerStopWithInFlightRequest();
    TestGWE17_ConcurrentTextModeRequests();
    TestGWE18_SequentialNoResidueBleed();

    // Memory safety (high-iteration loops)
    TestGWE19_BinaryRewrite1000Iterations();
    TestGWE20_TextModeRewrite1000Iterations();
    TestGWE21_InboundStreamDestructReleasesInner();

    // Performance
    TestGWE22_BuildTrailerFrameThroughput();
    TestGWE23_IsGrpcWebMediaTypeThroughput();
    TestGWE24_TranslateOutboundData1MB();

    std::cout << "====================================\n" << std::endl;
}

}  // namespace GrpcWebEdgeTests
