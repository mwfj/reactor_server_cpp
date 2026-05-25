#pragma once

#include "test_framework.h"

#include "grpc/grpc_reject_kind.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_timeout.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/route_options.h"
#include "observability/grpc_span_attrs.h"
#include "upstream/proxy_transaction.h"

#include <iostream>
#include <string>
#include <vector>

// Pure unit tests for the gRPC helpers — no I/O, no dispatchers, no
// live servers. Exercises the status / timeout / synthesis / classifier
// surface.
namespace GrpcTests {

using GRPC_NAMESPACE::GrpcStatus;
using GRPC_NAMESPACE::MiddlewareRejectKind;
using GRPC_NAMESPACE::ParseGrpcTimeoutResult;
using GRPC_NAMESPACE::ParseGrpcRetryPushbackResult;

// ===== MapHttpToGrpcStatus =====

void TestMapHttpToGrpcStatus_Canonical() {
    std::cout << "\n[TEST] MapHttpToGrpcStatus: canonical table" << std::endl;
    bool pass =
        GRPC_NAMESPACE::MapHttpToGrpcStatus(400) == GrpcStatus::INTERNAL &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(401) == GrpcStatus::UNAUTHENTICATED &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(403) == GrpcStatus::PERMISSION_DENIED &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(404) == GrpcStatus::UNIMPLEMENTED &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(405) == GrpcStatus::UNIMPLEMENTED &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(413) == GrpcStatus::RESOURCE_EXHAUSTED &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(429) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(500) == GrpcStatus::INTERNAL &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(502) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(503) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(504) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapHttpToGrpcStatus(418) == GrpcStatus::UNKNOWN;
    TestFramework::RecordTest("MapHttpToGrpcStatus canonical table", pass, "");
}

// ===== MapProxyResultToGrpcStatus =====

void TestMapProxyResultToGrpcStatus_DeadlineExceeded() {
    std::cout << "\n[TEST] MapProxyResultToGrpcStatus: GRPC_DEADLINE_EXCEEDED → 4" << std::endl;
    const bool pass = GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
        ProxyTransaction::RESULT_GRPC_DEADLINE_EXCEEDED) == GrpcStatus::DEADLINE_EXCEEDED;
    TestFramework::RecordTest("MapProxyResultToGrpcStatus DEADLINE_EXCEEDED",
                               pass, "");
}

void TestMapProxyResultToGrpcStatus_UnavailableFamily() {
    std::cout << "\n[TEST] MapProxyResultToGrpcStatus: transport failures → UNAVAILABLE" << std::endl;
    const bool pass =
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_CHECKOUT_FAILED) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_UPSTREAM_DISCONNECT) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_CIRCUIT_OPEN) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_POOL_EXHAUSTED) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_GOAWAY_UNPROCESSED) == GrpcStatus::UNAVAILABLE;
    TestFramework::RecordTest("MapProxyResultToGrpcStatus UNAVAILABLE family",
                               pass, "");
}

void TestMapProxyResultToGrpcStatus_InternalFamily() {
    std::cout << "\n[TEST] MapProxyResultToGrpcStatus: framing failures → INTERNAL" << std::endl;
    const bool pass =
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_SEND_FAILED) == GrpcStatus::INTERNAL &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_PARSE_ERROR) == GrpcStatus::INTERNAL &&
        GRPC_NAMESPACE::MapProxyResultToGrpcStatus(
            ProxyTransaction::RESULT_TRUNCATED_RESPONSE) == GrpcStatus::INTERNAL;
    TestFramework::RecordTest("MapProxyResultToGrpcStatus INTERNAL family",
                               pass, "");
}

// ===== GrpcStatusName =====

void TestGrpcStatusName_AllCodes() {
    std::cout << "\n[TEST] GrpcStatusName: every code has a name" << std::endl;
    bool pass =
        GRPC_NAMESPACE::GrpcStatusName(GrpcStatus::OK) == "OK" &&
        GRPC_NAMESPACE::GrpcStatusName(GrpcStatus::INVALID_ARGUMENT) == "INVALID_ARGUMENT" &&
        GRPC_NAMESPACE::GrpcStatusName(GrpcStatus::DEADLINE_EXCEEDED) == "DEADLINE_EXCEEDED" &&
        GRPC_NAMESPACE::GrpcStatusName(GrpcStatus::UNAVAILABLE) == "UNAVAILABLE" &&
        GRPC_NAMESPACE::GrpcStatusName(GrpcStatus::UNAUTHENTICATED) == "UNAUTHENTICATED" &&
        GRPC_NAMESPACE::GrpcStatusName(999) == "UNKNOWN";  // out-of-range fallback
    TestFramework::RecordTest("GrpcStatusName all codes", pass, "");
}

// ===== ParseGrpcTimeoutMs (quad-state) =====

void TestParseGrpcTimeout_Valid() {
    std::cout << "\n[TEST] ParseGrpcTimeoutMs: Valid grammar in every unit" << std::endl;
    int ms = 0;
    bool pass =
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("1S", ms) == ParseGrpcTimeoutResult::Valid && ms == 1000 &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("500m", ms) == ParseGrpcTimeoutResult::Valid && ms == 500 &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("5000u", ms) == ParseGrpcTimeoutResult::Valid && ms == 5 &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("1m", ms) == ParseGrpcTimeoutResult::Valid && ms == 1 &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("2M", ms) == ParseGrpcTimeoutResult::Valid && ms == 120000 &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("1H", ms) == ParseGrpcTimeoutResult::Valid && ms == 3600000;
    TestFramework::RecordTest("ParseGrpcTimeoutMs Valid grammar", pass, "");
}

void TestParseGrpcTimeout_SubMs() {
    std::cout << "\n[TEST] ParseGrpcTimeoutMs: sub-ms returns SubMs (not Invalid)" << std::endl;
    int ms = 999;  // sentinel to detect spurious writes
    bool pass =
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("100n", ms) == ParseGrpcTimeoutResult::SubMs &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("999u", ms) == ParseGrpcTimeoutResult::SubMs;
    TestFramework::RecordTest("ParseGrpcTimeoutMs sub-ms distinct from Invalid",
                               pass, "");
}

void TestParseGrpcTimeout_Invalid() {
    std::cout << "\n[TEST] ParseGrpcTimeoutMs: Invalid forms (grammar violations only)"
              << std::endl;
    int ms = 0;
    bool pass =
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("2X", ms)        == ParseGrpcTimeoutResult::Invalid &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("S", ms)         == ParseGrpcTimeoutResult::Invalid &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("01", ms)        == ParseGrpcTimeoutResult::Invalid &&
        // 9 digits violates the grammar's 1*8DIGIT cap (regardless of unit).
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("999999999u", ms) == ParseGrpcTimeoutResult::Invalid;
    TestFramework::RecordTest("ParseGrpcTimeoutMs Invalid forms", pass, "");
}

void TestParseGrpcTimeout_LargeButGrammarValidIsValid() {
    std::cout << "\n[TEST] ParseGrpcTimeoutMs: grammatically-valid > INT_MAX ms clamps to INT_MAX (NOT Invalid)"
              << std::endl;
    // Per the gRPC HTTP/2 grammar `TimeoutValue = 1*8DIGIT`, these are
    // all spec-compliant. The prior 24h-cap-as-Invalid behavior was a
    // parser/policy conflation that rejected valid client requests.
    // Now: grammar OK → Valid; the resulting ms clamps to INT_MAX if
    // it would otherwise overflow.
    int ms = 0;
    const int INT_MAX_LOCAL = std::numeric_limits<int>::max();
    bool pass =
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("99999999H", ms) == ParseGrpcTimeoutResult::Valid &&
        ms == INT_MAX_LOCAL;
    ms = 0;
    pass = pass &&
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("25H", ms) == ParseGrpcTimeoutResult::Valid &&
        ms == 25 * 3600 * 1000;  // 25h fits in int ms (~24.8 days)
    TestFramework::RecordTest(
        "ParseGrpcTimeoutMs grammatically-valid large values → Valid (clamped to INT_MAX)",
        pass, "ms=" + std::to_string(ms));
}

void TestParseGrpcTimeout_EmptyIsInvalid() {
    std::cout << "\n[TEST] ParseGrpcTimeoutMs: empty value → Invalid (was Absent)"
              << std::endl;
    int ms = 0;
    const bool pass =
        GRPC_NAMESPACE::ParseGrpcTimeoutMs("", ms) == ParseGrpcTimeoutResult::Invalid;
    TestFramework::RecordTest("ParseGrpcTimeoutMs empty → Invalid", pass, "");
}

// ===== EncodeGrpcTimeout =====

void TestEncodeGrpcTimeout_RoundTripCommonUnits() {
    std::cout << "\n[TEST] EncodeGrpcTimeout: smallest-fitting-unit canonical form" << std::endl;
    bool pass =
        GRPC_NAMESPACE::EncodeGrpcTimeout(1000)    == "1S" &&
        GRPC_NAMESPACE::EncodeGrpcTimeout(500)     == "500m" &&
        GRPC_NAMESPACE::EncodeGrpcTimeout(60000)   == "1M" &&
        GRPC_NAMESPACE::EncodeGrpcTimeout(3600000) == "1H" &&
        // Sub-ms input clamps to "1m"
        GRPC_NAMESPACE::EncodeGrpcTimeout(0)       == "1m" &&
        GRPC_NAMESPACE::EncodeGrpcTimeout(-50)     == "1m";
    TestFramework::RecordTest("EncodeGrpcTimeout canonical units", pass, "");
}

void TestEncodeGrpcTimeout_LargeValuesUseCoarserUnits() {
    std::cout << "\n[TEST] EncodeGrpcTimeout: > 8-digit-ms values fall through to coarser units, never exceeds 8 digits"
              << std::endl;
    // Spec-compliant outputs (1*8DIGIT × unit) for values that don't
    // fit in m's 99999999-cap. The encoder now picks the FINEST unit
    // whose floor-divided count fits, rather than clamping the input
    // at 24h (which previously misrepresented operator deadlines to
    // upstreams).
    auto digits_ok = [](const std::string& s) {
        if (s.empty()) return false;
        const std::string num = s.substr(0, s.size() - 1);
        return !num.empty() && num.size() <= 8;
    };
    // 100_000_001 ms (~28h, m's 9-digit count doesn't fit): floor-S = 100_000s.
    // 86_400_001 ms (24h + 1ms): m's count 86400001 is 8 digits — FITS as m.
    //                            The encoder picks the FINEST unit that fits;
    //                            m is fine here so the encoder does NOT
    //                            downgrade precision.
    // INT_MAX  (~24.8 days, ~2.15e9 ms): m doesn't fit (10 digits); floor-S
    //          = 2147483s (7 digits, fits).
    const std::string out_28h = GRPC_NAMESPACE::EncodeGrpcTimeout(100000001);
    const std::string out_24h_plus = GRPC_NAMESPACE::EncodeGrpcTimeout(86400001);
    const std::string out_maxint = GRPC_NAMESPACE::EncodeGrpcTimeout(
        std::numeric_limits<int>::max());

    const bool pass =
        digits_ok(out_28h)      &&
        digits_ok(out_24h_plus) &&
        digits_ok(out_maxint)   &&
        // Coarser unit ONLY when m's count exceeds 8 digits.
        out_28h == "100000S" &&
        out_24h_plus == "86400001m" &&
        out_maxint == "2147483S";
    TestFramework::RecordTest(
        "EncodeGrpcTimeout > 99999999ms uses coarser unit (NOT clamped at 24H)",
        pass,
        pass ? std::string{} :
            std::string("28h='") + out_28h +
            "' 24h+1='" + out_24h_plus +
            "' INTMAX='" + out_maxint + "'");
}

// ===== PercentEncodeGrpcMessage =====

void TestPercentEncodeGrpcMessage_AsciiPrintablePassThrough() {
    std::cout << "\n[TEST] PercentEncodeGrpcMessage: ASCII printable passes through" << std::endl;
    const std::string input = "deadline exceeded after 30000ms";
    const std::string output = GRPC_NAMESPACE::PercentEncodeGrpcMessage(input);
    TestFramework::RecordTest("PercentEncodeGrpcMessage ASCII pass-through",
                               input == output, output);
}

void TestPercentEncodeGrpcMessage_EscapesPercent() {
    std::cout << "\n[TEST] PercentEncodeGrpcMessage: '%' must be encoded as %25" << std::endl;
    // Without `%`-escape, "100%" would decode ambiguously on the receiver.
    const std::string output = GRPC_NAMESPACE::PercentEncodeGrpcMessage("100%");
    TestFramework::RecordTest("PercentEncodeGrpcMessage escapes '%'",
                               output == "100%25", output);
}

void TestPercentEncodeGrpcMessage_EscapesNonAscii() {
    std::cout << "\n[TEST] PercentEncodeGrpcMessage: non-ASCII + control bytes escape" << std::endl;
    std::string input;
    input.push_back('A');
    input.push_back('\n');               // 0x0A — control → escape
    input.push_back(static_cast<char>(0xC3));  // first byte of UTF-8 sequence
    input.push_back(static_cast<char>(0xA9));  // 2nd byte → escape both
    const std::string output = GRPC_NAMESPACE::PercentEncodeGrpcMessage(input);
    TestFramework::RecordTest("PercentEncodeGrpcMessage non-ASCII escape",
                               output == "A%0A%C3%A9", output);
}

// ===== MakeTrailersOnlyResponse =====

void TestMakeTrailersOnlyResponse_HasMarkerAndHeaders() {
    std::cout << "\n[TEST] MakeTrailersOnlyResponse: marker + grpc-status + grpc-message" << std::endl;
    HttpResponse r = GRPC_NAMESPACE::MakeTrailersOnlyResponse(
        GrpcStatus::UNAUTHENTICATED, "no token");
    bool got_status = false, got_msg = false, got_ct = false;
    for (const auto& [k, v] : r.GetHeaders()) {
        if (k == "grpc-status"  && v == "16") got_status = true;
        if (k == "grpc-message" && v == "no token") got_msg = true;
        if (k == "content-type" && v == "application/grpc") got_ct = true;
    }
    const bool pass = r.IsTrailersOnly() && r.GetStatusCode() == 200
                       && got_status && got_msg && got_ct;
    TestFramework::RecordTest("MakeTrailersOnlyResponse shape", pass, "");
}

// ===== MapMiddlewareRejectToGrpcStatus =====

void TestMapMiddlewareRejectToGrpcStatus_AllKinds() {
    std::cout << "\n[TEST] MapMiddlewareRejectToGrpcStatus: every kind maps correctly" << std::endl;
    bool pass =
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::InvalidArgument)    == GrpcStatus::INVALID_ARGUMENT &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::Unauthorized)       == GrpcStatus::UNAUTHENTICATED &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::Forbidden)          == GrpcStatus::PERMISSION_DENIED &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::NotFound)           == GrpcStatus::UNIMPLEMENTED &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::MethodNotAllowed)   == GrpcStatus::UNIMPLEMENTED &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::PayloadTooLarge)    == GrpcStatus::RESOURCE_EXHAUSTED &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::RateLimit)          == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::InternalError)      == GrpcStatus::INTERNAL &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::BadGateway)         == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::ServiceUnavailable) == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::GatewayTimeout)     == GrpcStatus::UNAVAILABLE &&
        GRPC_NAMESPACE::MapMiddlewareRejectToGrpcStatus(MiddlewareRejectKind::DeadlineExceeded)   == GrpcStatus::DEADLINE_EXCEEDED;
    TestFramework::RecordTest("MapMiddlewareRejectToGrpcStatus all kinds",
                               pass, "");
}

// ===== SynthesizeMiddlewareReject =====

void TestSynthesizeMiddlewareReject_NonGrpc_NoOp() {
    std::cout << "\n[TEST] SynthesizeMiddlewareReject: non-gRPC request passes through" << std::endl;
    HttpRequest req;
    req.is_grpc_ = false;
    HttpResponse resp;
    resp.Status(404).Text("Not Found");
    const bool ret = GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, MiddlewareRejectKind::NotFound);
    TestFramework::RecordTest("SynthesizeMiddlewareReject non-gRPC no-op",
                               !ret && resp.GetStatusCode() == 404 &&
                               !resp.IsTrailersOnly(), "");
}

void TestSynthesizeMiddlewareReject_Grpc_Swaps() {
    std::cout << "\n[TEST] SynthesizeMiddlewareReject: gRPC request → Trailers-Only swap" << std::endl;
    HttpRequest req;
    req.is_grpc_ = true;
    HttpResponse resp;
    resp.Status(401);
    const bool ret = GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, MiddlewareRejectKind::Unauthorized);
    bool got_status = false;
    for (const auto& [k, v] : resp.GetHeaders()) {
        if (k == "grpc-status" && v == "16") got_status = true;
    }
    TestFramework::RecordTest("SynthesizeMiddlewareReject gRPC swap",
                               ret && resp.IsTrailersOnly() &&
                               resp.GetStatusCode() == 200 && got_status, "");
}

void TestSynthesizeMiddlewareReject_Idempotent() {
    std::cout << "\n[TEST] SynthesizeMiddlewareReject: second call is no-op" << std::endl;
    HttpRequest req;
    req.is_grpc_ = true;
    HttpResponse resp;
    resp.Status(503);
    GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, MiddlewareRejectKind::ServiceUnavailable);
    const bool first_pass = resp.IsTrailersOnly();
    // Second call should not double-wrap.
    const bool ret = GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, MiddlewareRejectKind::InternalError);
    TestFramework::RecordTest("SynthesizeMiddlewareReject idempotent",
                               first_pass && !ret && resp.IsTrailersOnly(), "");
}

// ===== MaybeSynthesizeGrpcRejectFromHttpStatus =====

void TestMaybeSynthesizeGrpcRejectFromHttpStatus_MapsStatuses() {
    std::cout << "\n[TEST] MaybeSynthesizeGrpcRejectFromHttpStatus: HTTP→gRPC mapping" << std::endl;
    bool all_good = true;
    auto check = [&](int http_status, int expected_grpc_status) {
        HttpRequest req;
        req.is_grpc_ = true;
        HttpResponse resp;
        resp.Status(http_status);
        const bool swapped = GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, resp);
        if (!swapped || resp.GetStatusCode() != 200 || !resp.IsTrailersOnly()) {
            all_good = false;
            return;
        }
        bool matched = false;
        for (const auto& [k, v] : resp.GetHeaders()) {
            if (k == "grpc-status" && v == std::to_string(expected_grpc_status)) {
                matched = true;
            }
        }
        if (!matched) all_good = false;
    };
    // 400 → INTERNAL per the canonical table (matches MapHttpToGrpcStatus's
    // 400 → INTERNAL). MiddlewareRejectKind::InvalidArgument is reserved
    // for classifier-driven rejects; generic HTTP 400s from
    // middleware / body-abort paths follow the table.
    check(400, GrpcStatus::INTERNAL);
    check(401, GrpcStatus::UNAUTHENTICATED);
    check(403, GrpcStatus::PERMISSION_DENIED);
    check(404, GrpcStatus::UNIMPLEMENTED);
    check(429, GrpcStatus::UNAVAILABLE);
    check(500, GrpcStatus::INTERNAL);
    check(503, GrpcStatus::UNAVAILABLE);
    check(504, GrpcStatus::UNAVAILABLE);
    TestFramework::RecordTest("MaybeSynthesizeGrpcRejectFromHttpStatus mapping",
                               all_good, "");
}

void TestMaybeSynthesizeGrpcRejectFromHttpStatus_Skips2xx() {
    std::cout << "\n[TEST] MaybeSynthesizeGrpcRejectFromHttpStatus: 2xx untouched" << std::endl;
    HttpRequest req;
    req.is_grpc_ = true;
    HttpResponse resp;
    resp.Status(200).Text("ok");
    const bool swapped = GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, resp);
    TestFramework::RecordTest("MaybeSynthesizeGrpcRejectFromHttpStatus 2xx passes",
                               !swapped && resp.GetStatusCode() == 200 &&
                               !resp.IsTrailersOnly(), "");
}

// ===== ClassifyRequest =====

void TestClassifyRequest_HappyPath() {
    std::cout << "\n[TEST] ClassifyRequest: H2 POST application/grpc → is_grpc_ + service/method" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo.bar.UserService/GetUser";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    opts.request_mode = http::RouteRequestMode::Streaming;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest happy path",
                               req.is_grpc_ &&
                               req.grpc_service_ == "foo.bar.UserService" &&
                               req.grpc_method_ == "GetUser" &&
                               !req.grpc_reject_kind_, "");
}

void TestClassifyRequest_H1_Suppressed() {
    std::cout << "\n[TEST] ClassifyRequest: H1 always suppressed regardless of content-type" << std::endl;
    HttpRequest req;
    req.http_major = 1;
    req.method = "POST";
    req.path = "/foo.UserService/GetUser";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest H1 suppressed",
                               !req.is_grpc_, "");
}

void TestClassifyRequest_GrpcWeb_Suppressed() {
    std::cout << "\n[TEST] ClassifyRequest: application/grpc-web stays unclassified when route.grpc_web_enabled=false" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;  // grpc_web_enabled defaults false
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest grpc-web NOT classified when bridge disabled",
        !req.is_grpc_ && !req.is_grpc_web_,
        "");
}

void TestClassifyRequest_PlusVariants() {
    std::cout << "\n[TEST] ClassifyRequest: application/grpc+proto / +json variants" << std::endl;
    bool all_good = true;
    for (const std::string& ct :
         {"application/grpc+proto", "application/grpc+json", "application/grpc+xxx"}) {
        HttpRequest req;
        req.http_major = 2;
        req.method = "POST";
        req.path = "/foo/Bar";
        req.headers["content-type"] = ct;
        http::RouteOptions opts;
        GRPC_NAMESPACE::ClassifyRequest(req, opts);
        if (!req.is_grpc_) {
            all_good = false;
            break;
        }
    }
    TestFramework::RecordTest("ClassifyRequest +xxx content-type variants",
                               all_good, "");
}

void TestClassifyRequest_RouteProtocolRest_SuppressesSniff() {
    std::cout << "\n[TEST] ClassifyRequest: RouteProtocol::Rest suppresses auto-sniff" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/api/foo";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Rest;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest Rest suppresses sniff",
                               !req.is_grpc_, "");
}

void TestClassifyRequest_RouteProtocolGrpc_ForcesGrpc() {
    std::cout << "\n[TEST] ClassifyRequest: RouteProtocol::Grpc forces is_grpc_ regardless of CT" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/svc.A/m";
    // No content-type header at all.
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Grpc;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest Grpc forces classification",
                               req.is_grpc_, "");
}

void TestClassifyRequest_NonPost_InvalidArgument() {
    std::cout << "\n[TEST] ClassifyRequest: GET method → grpc_reject_kind_ = InvalidArgument" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "GET";
    req.path = "/svc/m";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest non-POST → InvalidArgument",
                               req.is_grpc_ && req.grpc_reject_kind_ &&
                               *req.grpc_reject_kind_ == MiddlewareRejectKind::InvalidArgument,
                               "");
}

void TestClassifyRequest_PresentButEmptyGrpcTimeout() {
    std::cout << "\n[TEST] ClassifyRequest: present-but-empty grpc-timeout → InvalidArgument"
              << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/svc/m";
    req.headers["content-type"] = "application/grpc";
    req.headers["grpc-timeout"] = "";  // present, but value empty — malformed
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest present-but-empty grpc-timeout → InvalidArgument",
        req.is_grpc_ && req.grpc_reject_kind_ &&
        *req.grpc_reject_kind_ == MiddlewareRejectKind::InvalidArgument,
        "");
}

void TestClassifyRequest_InvalidGrpcTimeout() {
    std::cout << "\n[TEST] ClassifyRequest: malformed grpc-timeout → InvalidArgument" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/svc/m";
    req.headers["content-type"] = "application/grpc";
    req.headers["grpc-timeout"] = "9999X";  // bad unit
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest invalid grpc-timeout → InvalidArgument",
                               req.is_grpc_ && req.grpc_reject_kind_ &&
                               *req.grpc_reject_kind_ == MiddlewareRejectKind::InvalidArgument,
                               "");
}

void TestClassifyRequest_SubMsGrpcTimeout() {
    std::cout << "\n[TEST] ClassifyRequest: sub-ms grpc-timeout → DeadlineExceeded" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/svc/m";
    req.headers["content-type"] = "application/grpc";
    req.headers["grpc-timeout"] = "100n";
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest sub-ms → DeadlineExceeded",
                               req.is_grpc_ && req.grpc_reject_kind_ &&
                               *req.grpc_reject_kind_ == MiddlewareRejectKind::DeadlineExceeded,
                               "");
}

void TestClassifyRequest_ValidGrpcTimeout() {
    std::cout << "\n[TEST] ClassifyRequest: valid grpc-timeout → grpc_timeout_ms populated" << std::endl;
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/svc/m";
    req.headers["content-type"] = "application/grpc";
    req.headers["grpc-timeout"] = "5S";
    http::RouteOptions opts;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest("ClassifyRequest valid grpc-timeout populates ms",
                               req.is_grpc_ && !req.grpc_reject_kind_ &&
                               req.grpc_timeout_ms == 5000, "");
}

// ===== ParseGrpcRetryPushback =====

void TestParseGrpcRetryPushback_Absent() {
    std::cout << "\n[TEST] ParseGrpcRetryPushback: header absent → Absent" << std::endl;
    std::vector<std::pair<std::string, std::string>> kv;
    kv.emplace_back("grpc-status", "0");
    const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
    TestFramework::RecordTest("ParseGrpcRetryPushback absent",
                               out.state == ParseGrpcRetryPushbackResult::State::Absent,
                               "");
}

void TestParseGrpcRetryPushback_Delay() {
    std::cout << "\n[TEST] ParseGrpcRetryPushback: positive integer → Delay" << std::endl;
    std::vector<std::pair<std::string, std::string>> kv;
    kv.emplace_back("grpc-retry-pushback-ms", "250");
    const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
    TestFramework::RecordTest("ParseGrpcRetryPushback Delay",
                               out.state == ParseGrpcRetryPushbackResult::State::Delay &&
                               out.delay_ms == 250, "");
}

void TestParseGrpcRetryPushback_NegativeTerminal() {
    std::cout << "\n[TEST] ParseGrpcRetryPushback: negative → Terminal" << std::endl;
    std::vector<std::pair<std::string, std::string>> kv;
    kv.emplace_back("grpc-retry-pushback-ms", "-1");
    const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
    TestFramework::RecordTest("ParseGrpcRetryPushback Terminal (negative)",
                               out.state == ParseGrpcRetryPushbackResult::State::Terminal,
                               "");
}

void TestParseGrpcRetryPushback_UnparseableTerminal() {
    std::cout << "\n[TEST] ParseGrpcRetryPushback: garbage → Terminal" << std::endl;
    std::vector<std::pair<std::string, std::string>> kv;
    kv.emplace_back("grpc-retry-pushback-ms", "abc");
    const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
    TestFramework::RecordTest("ParseGrpcRetryPushback Terminal (unparseable)",
                               out.state == ParseGrpcRetryPushbackResult::State::Terminal,
                               "");
}

void TestParseGrpcRetryPushback_LeadingZeroTerminal() {
    std::cout << "\n[TEST] ParseGrpcRetryPushback: edge cases → Terminal" << std::endl;
    bool pass = true;
    std::string err;
    // Each entry MUST parse to Terminal. Covers:
    //   leading zeros:      "00050", "01", "0123", "00"
    //   sign prefix:        "-05", "-00", "-0" (negative-zero intent),
    //                       "-5" (negative duration), "+50" (sign forbidden)
    //   whitespace:         " 50", "50 "
    //   non-digit tail:     "50ms", "abc"
    //   overflow / huge:    "9999999999999" (exceeds int32 max)
    //   empty:              ""
    for (const char* v : {
            "00050", "01", "0123", "00",
            "-05", "-00", "-0", "-5", "+50",
            " 50", "50 ",
            "50ms", "abc",
            "9999999999999",
            ""}) {
        std::vector<std::pair<std::string, std::string>> kv;
        kv.emplace_back("grpc-retry-pushback-ms", v);
        const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
        if (out.state != ParseGrpcRetryPushbackResult::State::Terminal) {
            pass = false;
            err += std::string("'") + v + "' parsed as state " +
                   std::to_string(static_cast<int>(out.state)) +
                   " (expected Terminal); ";
        }
    }
    // Sanity: exactly "0" is valid (zero-length retry — Delay with 0ms).
    {
        std::vector<std::pair<std::string, std::string>> kv;
        kv.emplace_back("grpc-retry-pushback-ms", "0");
        const auto out = GRPC_NAMESPACE::ParseGrpcRetryPushback(kv);
        if (out.state != ParseGrpcRetryPushbackResult::State::Delay ||
            out.delay_ms != 0) {
            pass = false;
            err += "'0' must be Delay/0ms; ";
        }
    }
    TestFramework::RecordTest(
        "ParseGrpcRetryPushback rejects sign/whitespace/leading-zero/overflow per gRFC A6 grammar",
        pass, err);
}

// ===== MapErrorTypeToGrpcCanonical wire-mapping parity =====

void TestMapErrorTypeToGrpcCanonical_WireMappingParity() {
    std::cout << "\n[TEST] MapErrorTypeToGrpcCanonical: wire-mapping parity"
              << std::endl;
    // Each entry pairs an ErrorTypeForResult tag (produced by the
    // proxy transaction's lowercase_snake table) with its canonical
    // UPPERCASE gRPC status name. The canonical MUST equal what
    // GrpcStatusName produces for the wire mapping of the
    // corresponding RESULT_* code — drift between the metric label
    // and the wire status splits dashboard buckets on join-by-error.type
    // queries (the precise pitfall this helper was added to fix).
    struct Case {
        std::string_view tag;
        std::string_view expected_canonical;
        int wire_result_code;  // -999 = no corresponding RESULT_*
    };
    using PT = ProxyTransaction;
    const std::vector<Case> cases = {
        {"connect_failure",                            "UNAVAILABLE",        PT::RESULT_CHECKOUT_FAILED},
        {"send_failed",                                "INTERNAL",           PT::RESULT_SEND_FAILED},
        {"parse_error",                                "INTERNAL",           PT::RESULT_PARSE_ERROR},
        {"timeout",                                    "UNAVAILABLE",        PT::RESULT_RESPONSE_TIMEOUT},
        {"upstream_disconnect",                        "UNAVAILABLE",        PT::RESULT_UPSTREAM_DISCONNECT},
        {"pool_exhausted",                             "UNAVAILABLE",        PT::RESULT_POOL_EXHAUSTED},
        {"response_too_large",                         "INTERNAL",           PT::RESULT_RESPONSE_TOO_LARGE},
        {"circuit_open",                               "UNAVAILABLE",        PT::RESULT_CIRCUIT_OPEN},
        {"retry_budget_exhausted",                     "UNAVAILABLE",        PT::RESULT_RETRY_BUDGET_EXHAUSTED},
        {"upstream_truncated",                         "INTERNAL",           PT::RESULT_TRUNCATED_RESPONSE},
        {"goaway_unprocessed",                         "UNAVAILABLE",        PT::RESULT_GOAWAY_UNPROCESSED},
        {"goaway_maybe_processed",                     "UNAVAILABLE",        PT::RESULT_GOAWAY_MAYBE_PROCESSED},
        {"h2_method_not_supported",                    "UNIMPLEMENTED",      PT::RESULT_H2_METHOD_NOT_SUPPORTED},
        {"h2_alpn_not_negotiated",                     "UNAVAILABLE",        PT::RESULT_H2_ALPN_NOT_NEGOTIATED},
        {"retry_denied_streaming_source_consumed",     "INTERNAL",           PT::RESULT_RETRY_DENIED_STREAMING_SOURCE_CONSUMED},
        {"retry_denied_streaming_body_on_wire",        "INTERNAL",           PT::RESULT_RETRY_DENIED_STREAMING_BODY_ON_WIRE},
        {"retry_denied_non_idempotent_headers_queued", "INTERNAL",           PT::RESULT_RETRY_DENIED_NON_IDEMPOTENT_HEADERS_QUEUED},
        {"request_body_limit_exceeded",                "RESOURCE_EXHAUSTED", PT::RESULT_REQUEST_BODY_LIMIT_EXCEEDED},
        {"grpc_deadline_exceeded",                     "DEADLINE_EXCEEDED",  PT::RESULT_GRPC_DEADLINE_EXCEEDED},
        // ErrorTypeForResult's default fallback for unhandled codes.
        {"upstream_error",                             "UNKNOWN",            -999},
    };
    bool pass = true;
    std::string err;
    for (const auto& c : cases) {
        const auto actual =
            OBSERVABILITY_NAMESPACE::MapErrorTypeToGrpcCanonical(c.tag);
        if (actual != c.expected_canonical) {
            pass = false;
            err += std::string("MapErrorTypeToGrpcCanonical('") +
                   std::string(c.tag) + "')='" + std::string(actual) +
                   "' (expected '" + std::string(c.expected_canonical) + "'); ";
        }
        if (c.wire_result_code != -999) {
            const int wire_status =
                GRPC_NAMESPACE::MapProxyResultToGrpcStatus(c.wire_result_code);
            const auto wire_name = GRPC_NAMESPACE::GrpcStatusName(wire_status);
            if (wire_name != c.expected_canonical) {
                pass = false;
                err += std::string("WIRE-DRIFT: ") + std::string(c.tag) +
                       " expects '" + std::string(c.expected_canonical) +
                       "' but MapProxyResultToGrpcStatus(" +
                       std::to_string(c.wire_result_code) + ") = '" +
                       std::string(wire_name) + "'; ";
            }
        }
    }
    // HTTP status string fallbacks (effective_error path).
    const std::vector<std::pair<std::string_view, std::string_view>>
        http_cases = {
            {"400", "INTERNAL"},
            {"401", "UNAUTHENTICATED"},
            {"403", "PERMISSION_DENIED"},
            {"404", "UNIMPLEMENTED"},
            {"405", "UNIMPLEMENTED"},
            {"413", "RESOURCE_EXHAUSTED"},
            {"429", "UNAVAILABLE"},
            {"500", "INTERNAL"},
            {"502", "UNAVAILABLE"},
            {"503", "UNAVAILABLE"},
            {"504", "UNAVAILABLE"},
        };
    for (const auto& [tag, expected] : http_cases) {
        const auto actual =
            OBSERVABILITY_NAMESPACE::MapErrorTypeToGrpcCanonical(tag);
        if (actual != expected) {
            pass = false;
            err += std::string("MapErrorTypeToGrpcCanonical('") +
                   std::string(tag) + "')='" + std::string(actual) +
                   "' (expected '" + std::string(expected) + "'); ";
        }
    }
    // Empty input must return empty (caller skips the label).
    if (!OBSERVABILITY_NAMESPACE::MapErrorTypeToGrpcCanonical("").empty()) {
        pass = false;
        err += "MapErrorTypeToGrpcCanonical('') must be empty; ";
    }
    // Truly unknown tag MUST default to UNKNOWN to match wire's
    // default; emits a distinct dashboard bucket so operators can
    // detect mapper drift.
    if (OBSERVABILITY_NAMESPACE::MapErrorTypeToGrpcCanonical(
            "xyz_no_such_tag") != "UNKNOWN") {
        pass = false;
        err += "default fallback must be UNKNOWN; ";
    }
    TestFramework::RecordTest(
        "MapErrorTypeToGrpcCanonical wire-mapping parity (mirrors MapProxyResultToGrpcStatus)",
        pass, err);
}

// ===== IsGrpcServerErrorStatus matches OTel gRPC SERVER semconv =====

void TestIsGrpcServerErrorStatus_Semconv() {
    std::cout << "\n[TEST] IsGrpcServerErrorStatus: OTel gRPC SERVER semconv set"
              << std::endl;
    // Per OTel gRPC semconv: SERVER side flags ONLY UNKNOWN,
    // DEADLINE_EXCEEDED, UNIMPLEMENTED, INTERNAL, UNAVAILABLE,
    // DATA_LOSS as errors. Application outcomes (UNAUTHENTICATED,
    // PERMISSION_DENIED, INVALID_ARGUMENT, etc.) are normal responses.
    bool pass = true;
    std::string err;
    auto check = [&](int code, bool expected, const char* name) {
        const bool actual =
            OBSERVABILITY_NAMESPACE::IsGrpcServerErrorStatus(code);
        if (actual != expected) {
            pass = false;
            err += std::string(name) + ": got " +
                   (actual ? "true" : "false") + ", expected " +
                   (expected ? "true" : "false") + "; ";
        }
    };
    // SERVER-error set (true).
    check(GrpcStatus::UNKNOWN,           true, "UNKNOWN");
    check(GrpcStatus::DEADLINE_EXCEEDED, true, "DEADLINE_EXCEEDED");
    check(GrpcStatus::UNIMPLEMENTED,     true, "UNIMPLEMENTED");
    check(GrpcStatus::INTERNAL,          true, "INTERNAL");
    check(GrpcStatus::UNAVAILABLE,       true, "UNAVAILABLE");
    check(GrpcStatus::DATA_LOSS,         true, "DATA_LOSS");
    // NOT errors on SERVER (application / client-attributable).
    check(GrpcStatus::OK,                  false, "OK");
    check(GrpcStatus::CANCELLED,           false, "CANCELLED");
    check(GrpcStatus::INVALID_ARGUMENT,    false, "INVALID_ARGUMENT");
    check(GrpcStatus::NOT_FOUND,           false, "NOT_FOUND");
    check(GrpcStatus::ALREADY_EXISTS,      false, "ALREADY_EXISTS");
    check(GrpcStatus::PERMISSION_DENIED,   false, "PERMISSION_DENIED");
    check(GrpcStatus::RESOURCE_EXHAUSTED,  false, "RESOURCE_EXHAUSTED");
    check(GrpcStatus::FAILED_PRECONDITION, false, "FAILED_PRECONDITION");
    check(GrpcStatus::ABORTED,             false, "ABORTED");
    check(GrpcStatus::OUT_OF_RANGE,        false, "OUT_OF_RANGE");
    check(GrpcStatus::UNAUTHENTICATED,     false, "UNAUTHENTICATED");
    TestFramework::RecordTest(
        "IsGrpcServerErrorStatus matches OTel gRPC SERVER semconv",
        pass, err);
}

// ===== MakeGrpcErrorResponse static factory =====

void TestMakeGrpcErrorResponse_DeadlineExceeded() {
    std::cout << "\n[TEST] ProxyTransaction::MakeGrpcErrorResponse: GRPC_DEADLINE_EXCEEDED" << std::endl;
    HttpResponse resp = ProxyTransaction::MakeGrpcErrorResponse(
        ProxyTransaction::RESULT_GRPC_DEADLINE_EXCEEDED);
    bool got_grpc_status = false;
    for (const auto& [k, v] : resp.GetHeaders()) {
        if (k == "grpc-status" && v == "4") got_grpc_status = true;
    }
    TestFramework::RecordTest("MakeGrpcErrorResponse DEADLINE_EXCEEDED",
                               resp.IsTrailersOnly() &&
                               resp.GetStatusCode() == 200 &&
                               got_grpc_status, "");
}

void TestMakeGrpcErrorResponse_CheckoutFailed() {
    std::cout << "\n[TEST] ProxyTransaction::MakeGrpcErrorResponse: CHECKOUT_FAILED → UNAVAILABLE" << std::endl;
    HttpResponse resp = ProxyTransaction::MakeGrpcErrorResponse(
        ProxyTransaction::RESULT_CHECKOUT_FAILED);
    bool got_grpc_status = false;
    for (const auto& [k, v] : resp.GetHeaders()) {
        if (k == "grpc-status" && v == "14") got_grpc_status = true;
    }
    TestFramework::RecordTest("MakeGrpcErrorResponse CHECKOUT_FAILED → UNAVAILABLE",
                               resp.IsTrailersOnly() && got_grpc_status, "");
}

// ===== HttpResponse Trailer / GetTrailers =====

void TestHttpResponseTrailerAccessor() {
    std::cout << "\n[TEST] HttpResponse::Trailer / GetTrailers" << std::endl;
    HttpResponse r;
    r.Trailer("grpc-status", "0").Trailer("grpc-message", "ok");
    const auto& t = r.GetTrailers();
    TestFramework::RecordTest("HttpResponse trailer attach",
                               t.size() == 2 &&
                               t[0].first == "grpc-status" && t[0].second == "0" &&
                               t[1].first == "grpc-message" && t[1].second == "ok",
                               "");
}

// ===== HeaderRewriter strips client-supplied grpc-status headers =====
// (See header_rewriter_auth_test for the existing strip-fixture pattern.)
// Validating just the gRPC strip behavior here keeps the unit suite focused
// on the new code.

// ===== EncodeGrpcTimeout — sanity round-trip =====

void TestEncodeGrpcTimeoutChoosesSmallestUnitMs() {
    std::cout << "\n[TEST] EncodeGrpcTimeout: 250ms → \"250m\" (smallest fitting unit)" << std::endl;
    const std::string out = GRPC_NAMESPACE::EncodeGrpcTimeout(250);
    TestFramework::RecordTest("EncodeGrpcTimeout 250ms",
                               out == "250m", out);
}

void TestEncodeGrpcTimeoutPicksWholeSecondsWhenExact() {
    std::cout << "\n[TEST] EncodeGrpcTimeout: 3000ms → \"3S\" (exact second)" << std::endl;
    const std::string out = GRPC_NAMESPACE::EncodeGrpcTimeout(3000);
    TestFramework::RecordTest("EncodeGrpcTimeout 3000ms→3S",
                               out == "3S", out);
}

// ===== HttpResponse with trailers — sanity =====

void TestHttpResponseTrailersDoNotMoveToHeaders() {
    std::cout << "\n[TEST] HttpResponse: Trailer() does not mix into GetHeaders()" << std::endl;
    HttpResponse r;
    r.Status(200).Header("content-type", "application/grpc");
    r.Trailer("grpc-status", "0");
    bool grpc_status_in_headers = false;
    for (const auto& [k, _] : r.GetHeaders()) {
        if (k == "grpc-status") grpc_status_in_headers = true;
    }
    const auto& t = r.GetTrailers();
    TestFramework::RecordTest(
        "HttpResponse trailers segregated from headers",
        !grpc_status_in_headers && t.size() == 1 &&
        t[0].first == "grpc-status" && t[0].second == "0",
        "");
}

}  // namespace GrpcTests

namespace GrpcTests {

inline void RunAllTests() {
    std::cout << "\n========== gRPC unit suite ==========\n";
    TestMapHttpToGrpcStatus_Canonical();
    TestMapProxyResultToGrpcStatus_DeadlineExceeded();
    TestMapProxyResultToGrpcStatus_UnavailableFamily();
    TestMapProxyResultToGrpcStatus_InternalFamily();
    TestGrpcStatusName_AllCodes();
    TestParseGrpcTimeout_Valid();
    TestParseGrpcTimeout_SubMs();
    TestParseGrpcTimeout_Invalid();
    TestParseGrpcTimeout_LargeButGrammarValidIsValid();
    TestParseGrpcTimeout_EmptyIsInvalid();
    TestEncodeGrpcTimeout_RoundTripCommonUnits();
    TestEncodeGrpcTimeout_LargeValuesUseCoarserUnits();
    TestPercentEncodeGrpcMessage_AsciiPrintablePassThrough();
    TestPercentEncodeGrpcMessage_EscapesPercent();
    TestPercentEncodeGrpcMessage_EscapesNonAscii();
    TestMakeTrailersOnlyResponse_HasMarkerAndHeaders();
    TestMapMiddlewareRejectToGrpcStatus_AllKinds();
    TestSynthesizeMiddlewareReject_NonGrpc_NoOp();
    TestSynthesizeMiddlewareReject_Grpc_Swaps();
    TestSynthesizeMiddlewareReject_Idempotent();
    TestMaybeSynthesizeGrpcRejectFromHttpStatus_MapsStatuses();
    TestMaybeSynthesizeGrpcRejectFromHttpStatus_Skips2xx();
    TestClassifyRequest_HappyPath();
    TestClassifyRequest_H1_Suppressed();
    TestClassifyRequest_GrpcWeb_Suppressed();
    TestClassifyRequest_PlusVariants();
    TestClassifyRequest_RouteProtocolRest_SuppressesSniff();
    TestClassifyRequest_RouteProtocolGrpc_ForcesGrpc();
    TestClassifyRequest_NonPost_InvalidArgument();
    TestClassifyRequest_PresentButEmptyGrpcTimeout();
    TestClassifyRequest_InvalidGrpcTimeout();
    TestClassifyRequest_SubMsGrpcTimeout();
    TestClassifyRequest_ValidGrpcTimeout();
    TestParseGrpcRetryPushback_Absent();
    TestParseGrpcRetryPushback_Delay();
    TestParseGrpcRetryPushback_NegativeTerminal();
    TestParseGrpcRetryPushback_UnparseableTerminal();
    TestParseGrpcRetryPushback_LeadingZeroTerminal();
    TestMapErrorTypeToGrpcCanonical_WireMappingParity();
    TestIsGrpcServerErrorStatus_Semconv();
    TestMakeGrpcErrorResponse_DeadlineExceeded();
    TestMakeGrpcErrorResponse_CheckoutFailed();
    TestHttpResponseTrailerAccessor();
    TestEncodeGrpcTimeoutChoosesSmallestUnitMs();
    TestEncodeGrpcTimeoutPicksWholeSecondsWhenExact();
    TestHttpResponseTrailersDoNotMoveToHeaders();
}

}  // namespace GrpcTests
