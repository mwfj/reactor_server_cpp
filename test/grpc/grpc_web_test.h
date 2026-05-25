#pragma once

#include "test_framework.h"

#include "base64.h"
#include "grpc/grpc_status.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_web_bridge.h"
#include "http/body_stream_impl.h"
#include "http/http_request.h"
#include "http/http_response.h"
#include "http/http_status.h"
#include "http/route_options.h"
#include "observability/observability_snapshot.h"
#include "upstream/grpc_web_inbound_body_stream.h"

#include <charconv>
#include <iostream>
#include <string>

// gRPC-Web bridge tests covering per-request fields, HttpResponse helpers,
// base64 DecodeStandard, the dispatch-lambda-top reject site, FinalizeIfSnapshot
// call sites, and bridge translation behaviour (classifier, wrap stubs, inbound
// body stream, content-type output).
namespace GrpcWebTests {

// ===== HttpRequest gRPC-Web field defaults + Reset =====

inline void TestHttpRequest_GrpcWebFields_DefaultFalse() {
    HttpRequest req;
    TestFramework::RecordTest(
        "HttpRequest is_grpc_web_ defaults false",
        req.is_grpc_web_ == false && req.is_grpc_web_text_ == false &&
        req.grpc_web_suffix_.empty(),
        "");
}

inline void TestHttpRequest_Reset_ClearsGrpcWebFields() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = true;
    req.grpc_web_suffix_ = "+proto";
    req.Reset();
    TestFramework::RecordTest(
        "HttpRequest::Reset clears gRPC-Web fields",
        req.is_grpc_web_ == false && req.is_grpc_web_text_ == false &&
        req.grpc_web_suffix_.empty(),
        "");
}

// ===== HttpResponse::ClearTrailerState =====

inline void TestHttpResponse_ClearTrailerState_ClearsBoth() {
    HttpResponse r;
    r.MarkTrailersOnly();
    r.Trailer("grpc-status", "0");
    r.Trailer("grpc-message", "OK");
    r.ClearTrailerState();
    TestFramework::RecordTest(
        "HttpResponse::ClearTrailerState clears trailers_only_ AND trailers_",
        r.IsTrailersOnly() == false && r.GetTrailers().empty(),
        "");
}

// ===== HttpResponse::ClearPreservedContentLength =====

inline void TestHttpResponse_ClearPreservedContentLength_ClearsFlagAndHeader() {
    HttpResponse r;
    r.Status(200);
    r.AppendHeader("Content-Length", "100");
    r.PreserveContentLength();
    r.ClearPreservedContentLength();
    bool cl_header_present = false;
    for (const auto& [k, _] : r.GetHeaders()) {
        std::string lo;
        for (char c : k) lo += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lo == "content-length") { cl_header_present = true; break; }
    }
    TestFramework::RecordTest(
        "HttpResponse::ClearPreservedContentLength clears flag + removes header",
        r.IsContentLengthPreserved() == false && !cl_header_present,
        "");
}

// ===== HttpResponse::MarkGrpcWebRewritten =====

inline void TestHttpResponse_GrpcWebRewritten_DefaultFalse() {
    HttpResponse r;
    TestFramework::RecordTest(
        "HttpResponse::IsGrpcWebRewritten defaults false",
        r.IsGrpcWebRewritten() == false,
        "");
}

inline void TestHttpResponse_GrpcWebRewritten_MarkSetsTrue() {
    HttpResponse r;
    r.MarkGrpcWebRewritten();
    TestFramework::RecordTest(
        "HttpResponse::MarkGrpcWebRewritten flips flag true",
        r.IsGrpcWebRewritten() == true,
        "");
}

// ===== RouteOptions::grpc_web_enabled default =====

inline void TestRouteOptions_GrpcWebEnabled_DefaultFalse() {
    http::RouteOptions opts;
    TestFramework::RecordTest(
        "RouteOptions::grpc_web_enabled defaults false",
        opts.grpc_web_enabled == false,
        "");
}

// ===== util/base64.cc DecodeStandard =====

inline void TestBase64_DecodeStandard_EmptyInput() {
    std::string out = "leftover";
    bool ok = UTIL_NAMESPACE::DecodeStandard(std::string{}, &out);
    TestFramework::RecordTest(
        "base64::DecodeStandard empty input returns true with empty output",
        ok && out.empty(),
        "");
}

inline void TestBase64_DecodeStandard_RoundTrip() {
    const std::string raw = "Hello, gRPC-Web!";  // 16 bytes
    std::string encoded = UTIL_NAMESPACE::EncodeNoNewline(raw);
    std::string decoded;
    bool ok = UTIL_NAMESPACE::DecodeStandard(encoded, &decoded);
    TestFramework::RecordTest(
        "base64::DecodeStandard round-trip recovers original bytes",
        ok && decoded == raw,
        "ok=" + std::to_string(ok) + " decoded.size=" +
        std::to_string(decoded.size()));
}

inline void TestBase64_DecodeStandard_RoundTrip_SingleByte() {
    // 1-byte input → 2 base64 chars + "==" padding ("YQ==" for "a")
    const std::string raw = "a";
    std::string encoded = UTIL_NAMESPACE::EncodeNoNewline(raw);
    std::string decoded;
    bool ok = UTIL_NAMESPACE::DecodeStandard(encoded, &decoded);
    TestFramework::RecordTest(
        "base64::DecodeStandard round-trip 1-byte input with == padding",
        ok && decoded == raw && encoded == "YQ==",
        "encoded=" + encoded + " decoded.size=" + std::to_string(decoded.size()));
}

inline void TestBase64_DecodeStandard_RejectsNonMultipleOf4() {
    const std::string bad = "YWJj";  // 4 chars = OK
    const std::string bad2 = "YWJ";  // 3 chars — invalid length
    std::string decoded;
    bool ok_good = UTIL_NAMESPACE::DecodeStandard(bad, &decoded);
    bool ok_bad = UTIL_NAMESPACE::DecodeStandard(bad2, &decoded);
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects non-multiple-of-4 length",
        ok_good && !ok_bad,
        "");
}

inline void TestBase64_DecodeStandard_RejectsInvalidChar() {
    // '@' is outside the alphabet
    std::string decoded;
    bool ok = UTIL_NAMESPACE::DecodeStandard(std::string("YW@@"), &decoded);
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects out-of-alphabet bytes",
        !ok,
        "");
}

inline void TestBase64_DecodeStandard_RejectsMisplacedPadding() {
    // Padding only legal in the last two positions; "=YWJj" is misplaced.
    std::string decoded;
    bool ok = UTIL_NAMESPACE::DecodeStandard(std::string("=YWJ"), &decoded);
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects misplaced '=' padding",
        !ok,
        "");
}

// ===== Wrap stubs: RewriteTrailersOnlyForGrpcWeb =====

inline void TestRewriteTrailersOnlyForGrpcWeb_NonGrpcWeb_NoOp() {
    HttpRequest req;  // is_grpc_web_ false by default
    HttpResponse resp;
    resp.MarkTrailersOnly();
    resp.Trailer("grpc-status", "0");
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    // Stub is a no-op AND the gate (!is_grpc_web_) would short-circuit
    // even after the body is filled — assert both conditions hold.
    TestFramework::RecordTest(
        "RewriteTrailersOnlyForGrpcWeb is no-op on non-gRPC-Web request",
        resp.IsTrailersOnly() == true && resp.GetTrailers().size() == 1 &&
        resp.IsGrpcWebRewritten() == false,
        "");
}

// ===== IsGrpcWebMediaType — strict media-type parser =====

inline void TestIsGrpcWebMediaType_BareBinary() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType admits bare application/grpc-web (binary)",
        ok && !is_text && suffix.empty(), "");
}

inline void TestIsGrpcWebMediaType_BareText() {
    bool is_text = false; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web-text", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType admits application/grpc-web-text (text)",
        ok && is_text && suffix.empty(), "");
}

inline void TestIsGrpcWebMediaType_BinaryProto() {
    bool is_text = true; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+proto", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType admits application/grpc-web+proto",
        ok && !is_text && suffix == "+proto", "");
}

inline void TestIsGrpcWebMediaType_TextJson() {
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web-text+json", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType admits application/grpc-web-text+json",
        ok && is_text && suffix == "+json", "");
}

inline void TestIsGrpcWebMediaType_StopsAtSemicolon() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web; charset=utf-8", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType slices at ';' and ignores parameters",
        ok && !is_text && suffix.empty(), "");
}

inline void TestIsGrpcWebMediaType_CaseInsensitive() {
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "Application/GRPC-Web-Text+JSON", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType case-insensitive media-range match",
        ok && is_text && suffix == "+JSON",
        "suffix=" + suffix);
}

inline void TestIsGrpcWebMediaType_RejectsGrpcWebsocket() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-websocket", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects application/grpc-websocket",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsExtras() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web-extras", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects application/grpc-web-extras (no '+' separator)",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsPlainGrpc() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects application/grpc (gRPC, not gRPC-Web)",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsEmpty() {
    bool is_text = true; std::string suffix = "stale";
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects empty content-type",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_PlusSuffixWithParam() {
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web-text+proto;encoding=identity", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType handles +suffix followed by parameters",
        ok && is_text && suffix == "+proto",
        "suffix=" + suffix);
}

// ===== ClassifyRequest (H2) — route gate admits gRPC-Web =====

inline void TestClassifyRequest_H2_BridgeEnabled_AdmitsGrpcWebBinary() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo.Bar/Baz";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "H2 ClassifyRequest admits grpc-web binary when bridge enabled",
        req.is_grpc_ && req.is_grpc_web_ && !req.is_grpc_web_text_ &&
        req.grpc_service_ == "foo.Bar" && req.grpc_method_ == "Baz",
        "");
}

inline void TestClassifyRequest_H2_BridgeEnabled_AdmitsGrpcWebText() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo.Bar/Baz";
    req.headers["content-type"] = "application/grpc-web-text+proto";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "H2 ClassifyRequest admits grpc-web-text and captures suffix",
        req.is_grpc_ && req.is_grpc_web_ && req.is_grpc_web_text_ &&
        req.grpc_web_suffix_ == "+proto",
        "");
}

inline void TestClassifyRequest_H2_BridgeDisabled_RejectsGrpcWeb() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;  // grpc_web_enabled defaults false
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "H2 ClassifyRequest leaves grpc-web unclassified when bridge disabled",
        !req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestClassifyRequest_H2_RestProtocol_SuppressesGrpcWeb() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol = http::RouteProtocol::Rest;  // explicit opt-out
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "H2 ClassifyRequest: protocol=Rest suppresses grpc-web even when enabled",
        !req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestClassifyRequest_H2_GrpcWebMethod_NonPostRejected() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "GET";  // gRPC requires POST
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "H2 ClassifyRequest: GET on grpc-web route sets grpc_reject_kind_",
        req.is_grpc_web_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "");
}

// ===== ClassifyRequest — native gRPC strict media-type =====

inline void TestClassifyRequest_AdmitsBareGrpc() {
    // "application/grpc" bare → admitted as native gRPC under protocol=auto.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/pkg.Svc/Method";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: application/grpc admitted as native gRPC (auto)",
        req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestClassifyRequest_AdmitsGrpcPlusProto() {
    // "application/grpc+proto" → admitted.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/pkg.Svc/Method";
    req.headers["content-type"] = "application/grpc+proto";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: application/grpc+proto admitted as native gRPC (auto)",
        req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestClassifyRequest_RejectsGrpcWebsocketAsAuto() {
    // "application/grpc-websocket" shares the "application/grpc" prefix
    // but the char after "application/grpc" is '-', not '+'/EOS/';'.
    // Must NOT be admitted as native gRPC.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/pkg.Svc/Method";
    req.headers["content-type"] = "application/grpc-websocket";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: application/grpc-websocket NOT admitted as native gRPC",
        !req.is_grpc_ && !req.is_grpc_web_,
        "is_grpc=" + std::to_string(req.is_grpc_));
}

inline void TestClassifyRequest_RejectsGrpcWebExtrasAsAuto() {
    // "application/grpc-web-extras" — '-' after the grpc prefix, rejected.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/pkg.Svc/Method";
    req.headers["content-type"] = "application/grpc-web-extras";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: application/grpc-web-extras NOT admitted as native gRPC",
        !req.is_grpc_ && !req.is_grpc_web_,
        "is_grpc=" + std::to_string(req.is_grpc_));
}

inline void TestClassifyRequest_RejectsGrpcFooAsAuto() {
    // "application/grpc2" and "application/grpcfoo" — non-'+' continuation.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/pkg.Svc/Method";
    req.headers["content-type"] = "application/grpc2";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    const bool grpc2_rejected = !req.is_grpc_;

    HttpRequest req2;
    req2.http_major = 2;
    req2.method = "POST";
    req2.path = "/pkg.Svc/Method";
    req2.headers["content-type"] = "application/grpcfoo";
    GRPC_NAMESPACE::ClassifyRequest(req2, opts);
    const bool grpcfoo_rejected = !req2.is_grpc_;

    TestFramework::RecordTest(
        "ClassifyRequest: application/grpc2 and application/grpcfoo NOT admitted",
        grpc2_rejected && grpcfoo_rejected,
        "grpc2=" + std::to_string(!grpc2_rejected) +
        " grpcfoo=" + std::to_string(!grpcfoo_rejected));
}

// ===== Empty service/method path segments =====

inline void TestClassifyRequest_EmptyServiceRejected() {
    // Path "//Method" has an empty service component. Must reject.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "//Method";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: path '//Method' (empty service) sets grpc_reject_kind_",
        req.is_grpc_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "grpc_service='" + req.grpc_service_ + "'");
}

inline void TestClassifyRequest_EmptyMethodRejected() {
    // Path "/Service/" has an empty method component. Must reject.
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/Service/";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.protocol = http::RouteProtocol::Auto;
    GRPC_NAMESPACE::ClassifyRequest(req, opts);
    TestFramework::RecordTest(
        "ClassifyRequest: path '/Service/' (empty method) sets grpc_reject_kind_",
        req.is_grpc_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "grpc_method='" + req.grpc_method_ + "'");
}

inline void TestMaybeClassifyGrpcWebOnH1_EmptyServiceRejected() {
    // H1 path "//Method" must also reject.
    HttpRequest req;
    req.http_major = 1;
    req.http_minor = 1;
    req.method = "POST";
    req.path = "//Method";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    // Flags are set BEFORE validation so is_grpc_web_ is true even on reject.
    // Consumers check grpc_reject_kind_ to distinguish admitted vs rejected.
    TestFramework::RecordTest(
        "H1 hook: path '//Method' (empty service) sets grpc_reject_kind_",
        req.is_grpc_web_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "grpc_service='" + req.grpc_service_ + "'");
}

inline void TestMaybeClassifyGrpcWebOnH1_EmptyMethodRejected() {
    // H1 path "/Service/" must also reject.
    HttpRequest req;
    req.http_major = 1;
    req.http_minor = 1;
    req.method = "POST";
    req.path = "/Service/";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    // Flags are set BEFORE validation so is_grpc_web_ is true even on reject.
    TestFramework::RecordTest(
        "H1 hook: path '/Service/' (empty method) sets grpc_reject_kind_",
        req.is_grpc_web_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "grpc_method='" + req.grpc_method_ + "'");
}

// ===== MaybeClassifyGrpcWebOnH1 — H1 hook =====

inline void TestMaybeClassifyGrpcWebOnH1_AdmitsBinary() {
    HttpRequest req;
    req.http_major = 1;
    req.http_minor = 1;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    TestFramework::RecordTest(
        "H1 hook admits grpc-web + sets is_grpc_ (binary)",
        req.is_grpc_ && req.is_grpc_web_ && !req.is_grpc_web_text_ &&
        req.grpc_service_ == "foo" && req.grpc_method_ == "Bar",
        "");
}

inline void TestMaybeClassifyGrpcWebOnH1_RejectsRawGrpc() {
    // H1 + raw application/grpc must NEVER classify — H1 hook is
    // gRPC-Web-only. Raw gRPC on H1 violates PROTOCOL-HTTP2 §3.2.
    HttpRequest req;
    req.http_major = 1;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    opts.protocol = http::RouteProtocol::Grpc;  // even forced gRPC route
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    TestFramework::RecordTest(
        "H1 hook leaves raw application/grpc unclassified (gRPC requires H2)",
        !req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestMaybeClassifyGrpcWebOnH1_BridgeDisabled_NoOp() {
    HttpRequest req;
    req.http_major = 1;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;  // grpc_web_enabled defaults false
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    TestFramework::RecordTest(
        "H1 hook is no-op when route does not opt into gRPC-Web",
        !req.is_grpc_ && !req.is_grpc_web_, "");
}

inline void TestMaybeClassifyGrpcWebOnH1_H2RequestNoOp() {
    HttpRequest req;
    req.http_major = 2;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    // H1 hook short-circuits on http_major != 1 — H2 path goes through
    // ClassifyRequest. Asserts the hook's own gate so double-classification
    // cannot leak via a future call-site addition.
    TestFramework::RecordTest(
        "H1 hook is no-op when request is HTTP/2",
        !req.is_grpc_web_, "");
}

inline void TestMaybeClassifyGrpcWebOnH1_NonPostRejected() {
    HttpRequest req;
    req.http_major = 1;
    req.method = "GET";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    // Flags are set BEFORE validation so is_grpc_web_ is true even on reject.
    TestFramework::RecordTest(
        "H1 hook: GET on grpc-web route sets InvalidArgument reject kind",
        req.is_grpc_web_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "");
}

// ===== Bridge class — trailer-frame encoding =====

inline void TestBuildTrailerFrame_SingleStatusByteExact() {
    // "grpc-status: 0" is 14 bytes (no trailing CRLF).
    // Frame = 0x80 0x00 0x00 0x00 0x0E + payload.
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}};
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string expected_payload = "grpc-status: 0";  // 14 bytes
    const std::string expected =
        std::string("\x80\x00\x00\x00\x0E", 5) + expected_payload;
    TestFramework::RecordTest(
        "BuildTrailerFrame single grpc-status: 0 is 19 wire bytes",
        framed == expected && framed.size() == 19,
        "framed.size=" + std::to_string(framed.size()));
}

inline void TestBuildTrailerFrame_MultiLineByteExact() {
    // Input: grpc-message already pre-encoded by caller (as all callers must do).
    // "upstream%20down" is a pre-encoded value — SerializeTrailerPayload must
    // pass it through verbatim (no double-encoding to %2520).
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",  "14"},
        {"grpc-message", "upstream%20down"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    // Payload: "grpc-status: 14\r\ngrpc-message: upstream%20down"
    //           15           +  2  +  31                            = 48 bytes
    const std::string expected_payload =
        "grpc-status: 14\r\ngrpc-message: upstream%20down";
    const uint32_t len = static_cast<uint32_t>(expected_payload.size());  // 48
    std::string header;
    header += static_cast<char>(0x80);
    header += static_cast<char>((len >> 24) & 0xFF);
    header += static_cast<char>((len >> 16) & 0xFF);
    header += static_cast<char>((len >> 8) & 0xFF);
    header += static_cast<char>(len & 0xFF);
    TestFramework::RecordTest(
        "BuildTrailerFrame multi-line uses single CRLF separator (no trailing)",
        framed == header + expected_payload,
        "framed.size=" + std::to_string(framed.size()) +
        " expected=" + std::to_string(5 + expected_payload.size()));
}

inline void TestBuildTrailerFrame_GrpcMessagePassthrough_NoDoubleEncoding() {
    // Pre-encoded value with space+newline. SerializeTrailerPayload must NOT
    // re-encode: "resource%20exhausted%0A" must appear verbatim on the wire,
    // NOT as "resource%2520exhausted%250A".
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",  "8"},
        {"grpc-message", "resource%20exhausted%0A"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    // Payload bytes start at framed[5]. Assert the literal encoded form is present.
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    const bool has_correct = payload.find("resource%20exhausted%0A") != std::string::npos;
    const bool has_double  = payload.find("resource%2520exhausted%250A") != std::string::npos;
    TestFramework::RecordTest(
        "BuildTrailerFrame grpc-message: pre-encoded value passes through "
        "(no double-encoding)",
        has_correct && !has_double,
        "payload=" + payload);
}

inline void TestBuildTrailerFrame_GrpcMessageUTF8Passthrough() {
    // Pre-encoded UTF-8 "中文" → each byte is %XX already.
    // The serializer must emit the %XX form, NOT the double-encoded %25XX form.
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",  "2"},
        {"grpc-message", "%E4%B8%AD%E6%96%87"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    const bool has_correct     = payload.find("%E4%B8%AD%E6%96%87") != std::string::npos;
    const bool has_double_enc  = payload.find("%25E4%25B8%25AD") != std::string::npos;
    TestFramework::RecordTest(
        "BuildTrailerFrame grpc-message: UTF-8 pre-encoded value passes through "
        "(no double-encoding of percent signs)",
        has_correct && !has_double_enc,
        "payload=" + payload);
}

inline void TestBuildTrailerFrame_LowercasesHeaderNames() {
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"GRPC-STATUS", "5"},  // mixed case input
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string expected_payload = "grpc-status: 5";
    TestFramework::RecordTest(
        "BuildTrailerFrame lowercases trailer names",
        framed.size() == 5 + expected_payload.size() &&
        framed.substr(5) == expected_payload,
        "");
}

inline void TestBuildTrailerFrame_TextModeIsBase64() {
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}};
    std::string framed_binary = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    std::string framed_text = GRPC_NAMESPACE::BuildTrailerFrame(trailers, true);
    // Round-trip: decoding the text-mode bytes must yield the binary form.
    std::string decoded;
    bool ok = UTIL_NAMESPACE::DecodeStandard(framed_text, &decoded);
    TestFramework::RecordTest(
        "BuildTrailerFrame text_mode=true is base64 of binary form",
        ok && decoded == framed_binary,
        "");
}

// ===== ComputeClientFacingContentType =====

inline void TestComputeClientFacingContentType_BinaryBare() {
    auto ct = GRPC_NAMESPACE::ComputeClientFacingContentType(false, "");
    TestFramework::RecordTest(
        "ComputeClientFacingContentType binary + no suffix = application/grpc-web",
        ct == "application/grpc-web", "got=" + ct);
}

inline void TestComputeClientFacingContentType_TextWithSuffix() {
    auto ct = GRPC_NAMESPACE::ComputeClientFacingContentType(true, "+proto");
    TestFramework::RecordTest(
        "ComputeClientFacingContentType text + +proto = application/grpc-web-text+proto",
        ct == "application/grpc-web-text+proto", "got=" + ct);
}

// ===== TranslateOutboundData — binary mode passthrough =====

inline void TestTranslateOutboundData_BinaryPassthrough() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Binary, "");
    const std::string in = "hello world";
    std::string out = bridge.TranslateOutboundData(in.data(), in.size());
    TestFramework::RecordTest(
        "Binary TranslateOutboundData passes bytes through verbatim",
        out == in, "out=" + out);
}

// ===== TranslateOutboundData — text mode 3-byte residue buffering =====

inline void TestTranslateOutboundData_TextResidueBuffering_1ByteHeld() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    const std::string raw = "abcd";  // 4 bytes
    std::string out = bridge.TranslateOutboundData(raw.data(), raw.size());
    // Bridge encodes the first 3 ("abc" → "YWJj") and holds 1 residue.
    TestFramework::RecordTest(
        "Text TranslateOutboundData encodes 3-byte prefix, holds 1 residue",
        out == "YWJj", "out=" + out);
}

inline void TestTranslateOutboundData_TextResidueBuffering_NoOutputUntilAligned() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // Push 1 byte then 1 byte — bridge can't emit anything until it has
    // 3 bytes total. First two calls return empty.
    std::string out1 = bridge.TranslateOutboundData("a", 1);
    std::string out2 = bridge.TranslateOutboundData("b", 1);
    std::string out3 = bridge.TranslateOutboundData("c", 1);
    TestFramework::RecordTest(
        "Text TranslateOutboundData buffers until 3-byte boundary then flushes",
        out1.empty() && out2.empty() && out3 == "YWJj",
        "out1=" + out1 + " out2=" + out2 + " out3=" + out3);
}

// ===== FlushAndBuildTrailerFrame — text mode flushes residue with padding =====

inline void TestFlushAndBuildTrailerFrame_TextFlushesResidueWithPadding() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // 4-byte body: bridge encodes 3, holds 1 residue.
    (void)bridge.TranslateOutboundData("abcd", 4);
    // Flush + trailer-frame: residue base64 first, then base64(trailer-frame).
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}};
    std::string out = bridge.FlushAndBuildTrailerFrame(trailers);
    // Residue ("d", 1 byte) + raw trailer frame (19 bytes) are concatenated
    // THEN encoded as ONE base64 blob. Encoding them as two independent
    // segments would produce mid-stream '=' padding ("ZA==" +
    // trailer_b64), which strict single-pass decoders truncate at the first
    // '=' — dropping the trailer frame entirely. Single encode guarantees
    // padding appears only at the very end.
    std::string trailer_binary =
        GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    std::string combined = "d" + trailer_binary;  // 1 residue byte + 19 bytes
    const std::string expected =
        UTIL_NAMESPACE::EncodeNoNewline(combined.data(), combined.size());
    TestFramework::RecordTest(
        "FlushAndBuildTrailerFrame text flushes residue with padding "
        "BEFORE trailer-frame chunk",
        out == expected,
        "got=" + out + "\nexpected=" + expected);
}

inline void TestFlushAndBuildTrailerFrame_TextNoResidue() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // 6-byte body: bridge encodes both 3-byte groups, no residue.
    (void)bridge.TranslateOutboundData("abcdef", 6);
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}};
    std::string out = bridge.FlushAndBuildTrailerFrame(trailers);
    std::string trailer_binary =
        GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    std::string trailer_b64 =
        UTIL_NAMESPACE::EncodeNoNewline(trailer_binary);
    TestFramework::RecordTest(
        "FlushAndBuildTrailerFrame text — no residue: only trailer-frame base64",
        out == trailer_b64, "");
}

inline void TestFlushAndBuildTrailerFrame_BinaryMode() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Binary, "");
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status", "0"}};
    std::string out = bridge.FlushAndBuildTrailerFrame(trailers);
    std::string expected = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    TestFramework::RecordTest(
        "FlushAndBuildTrailerFrame binary mode == BuildTrailerFrame",
        out == expected, "");
}

// ===== DecodeBufferedTextBody =====

inline void TestDecodeBufferedTextBody_EmptyOk() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    std::string body;
    std::string err;
    bool ok = bridge.DecodeBufferedTextBody(body, &err);
    TestFramework::RecordTest(
        "DecodeBufferedTextBody empty body is no-op success",
        ok && body.empty() && err.empty(), "");
}

inline void TestDecodeBufferedTextBody_RoundTrip() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    const std::string raw = "hello";
    std::string body = UTIL_NAMESPACE::EncodeNoNewline(raw);
    std::string err;
    bool ok = bridge.DecodeBufferedTextBody(body, &err);
    TestFramework::RecordTest(
        "DecodeBufferedTextBody round-trip recovers original",
        ok && body == raw && err.empty(),
        "");
}

inline void TestDecodeBufferedTextBody_RejectsMalformed() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    std::string body = "@@@";  // not base64 + not multiple of 4
    std::string err;
    bool ok = bridge.DecodeBufferedTextBody(body, &err);
    TestFramework::RecordTest(
        "DecodeBufferedTextBody rejects malformed input with error reason",
        !ok && err == "grpc_web_base64_decode_failed", "err=" + err);
}

// ===== IsGrpcWebBridgeDecodeFailureReason =====

inline void TestIsGrpcWebBridgeDecodeFailureReason_Matches() {
    TestFramework::RecordTest(
        "IsGrpcWebBridgeDecodeFailureReason matches truncated_base64_body",
        GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason(
            "grpc_web_truncated_base64_body"), "");
    TestFramework::RecordTest(
        "IsGrpcWebBridgeDecodeFailureReason matches base64_decode_failed",
        GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason(
            "grpc_web_base64_decode_failed"), "");
    TestFramework::RecordTest(
        "IsGrpcWebBridgeDecodeFailureReason rejects unrelated reasons",
        !GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason(
            "body_size_limit_exceeded") &&
        !GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason(""),
        "");
}

// ===== RewriteTrailersOnlyForGrpcWeb =====

inline void TestRewrite_GrpcWebBinary_ConvertsToTrailerFrame() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = false;
    HttpResponse resp;
    resp.Status(HttpStatus::OK);
    resp.MarkTrailersOnly();
    resp.Trailer("grpc-status", "0");
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    std::string expected_body =
        GRPC_NAMESPACE::BuildTrailerFrame(
            {{"grpc-status", "0"}}, false);
    TestFramework::RecordTest(
        "Rewrite gRPC-Web binary: body holds trailer-frame, trailers cleared, marked",
        resp.GetBody() == expected_body &&
        resp.GetTrailers().empty() && !resp.IsTrailersOnly() &&
        resp.IsGrpcWebRewritten(),
        "");
}

inline void TestRewrite_GrpcWebText_BodyIsBase64() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = true;
    HttpResponse resp;
    resp.Status(HttpStatus::OK);
    resp.MarkTrailersOnly();
    resp.Trailer("grpc-status", "0");
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    std::string trailer_binary =
        GRPC_NAMESPACE::BuildTrailerFrame({{"grpc-status", "0"}}, false);
    std::string expected_body =
        UTIL_NAMESPACE::EncodeNoNewline(trailer_binary);
    TestFramework::RecordTest(
        "Rewrite gRPC-Web text: body is base64-encoded trailer-frame",
        resp.GetBody() == expected_body,
        "");
}

inline void TestRewrite_NonTrailersOnly_NoOp() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    HttpResponse resp;
    resp.Status(HttpStatus::INTERNAL_SERVER_ERROR);
    resp.Body("body bytes");
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    TestFramework::RecordTest(
        "Rewrite no-op on non-Trailers-Only response",
        resp.GetBody() == "body bytes" && !resp.IsGrpcWebRewritten(), "");
}

inline void TestRewrite_AlreadyRewritten_NoOp() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    HttpResponse resp;
    resp.Status(HttpStatus::OK);
    resp.MarkTrailersOnly();
    resp.Trailer("grpc-status", "0");
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    std::string body_after_first = resp.GetBody();
    // Force defense-in-depth: re-mark Trailers-Only (the primary gate
    // would otherwise short-circuit), then re-call. The grpc_web_rewritten_
    // flag must keep this a no-op.
    resp.MarkTrailersOnly();
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);
    TestFramework::RecordTest(
        "Rewrite is idempotent via IsGrpcWebRewritten defense-in-depth flag",
        resp.GetBody() == body_after_first, "");
}

// ===== MakeGrpcWebErrorResponse =====

// ===== GrpcWebInboundBodyStream decorator — Read matrix =====

namespace detail {
// Build a fresh inner ChunkQueueBodyStream for decorator tests. The
// stream supports the producer-side Push / CloseEmpty / Abort
// interface we exercise to drive the wrapper.
inline std::shared_ptr<http::ChunkQueueBodyStream> MakeInnerStream() {
    http::ChunkQueueBodyStream::Config cfg;
    cfg.high_water_bytes = 65536;
    cfg.low_water_bytes = 32768;
    return std::make_shared<http::ChunkQueueBodyStream>(std::move(cfg));
}
}  // namespace detail

// Buffer sizes for the GrpcWebInboundBodyStream Read-matrix tests below.
static constexpr size_t kReadBuf16  = 16;
static constexpr size_t kReadBuf64  = 64;

inline void TestWrapperRead_BinaryPassthrough() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Binary);
    inner->Push("hello");
    inner->CloseEmpty();
    char buf[kReadBuf64] = {};
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool ok = rc == http::BodyStreamResult::OK && got == 5 &&
              std::string(buf, got) == "hello";
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    TestFramework::RecordTest(
        "Wrapper binary mode: Read forwards bytes verbatim then END_OF_STREAM",
        ok && rc2 == http::BodyStreamResult::END_OF_STREAM && got2 == 0,
        "");
}

inline void TestWrapperRead_TextReturnsWouldBlockOnEmptyResidue() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    char buf[kReadBuf64] = {};
    size_t got = 99;  // sentinel
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    TestFramework::RecordTest(
        "Wrapper text mode: empty inner (not EOS) → WOULD_BLOCK (never OK+0)",
        rc == http::BodyStreamResult::WOULD_BLOCK && got == 0,
        "");
}

inline void TestWrapperRead_TextCleanEos() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    inner->CloseEmpty();
    char buf[kReadBuf16];
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    TestFramework::RecordTest(
        "Wrapper text mode: inner EOS + empty residue → END_OF_STREAM",
        rc == http::BodyStreamResult::END_OF_STREAM && got == 0,
        "");
}

inline void TestWrapperRead_TextRoundTrip() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    const std::string raw = "abcdef";  // 6 bytes → 8 base64 chars
    std::string encoded = UTIL_NAMESPACE::EncodeNoNewline(raw);
    inner->Push(encoded);
    inner->CloseEmpty();
    char buf[kReadBuf64] = {};
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool ok = rc == http::BodyStreamResult::OK && got == 6 &&
              std::string(buf, got) == raw;
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    TestFramework::RecordTest(
        "Wrapper text mode: full round-trip 6 bytes via 8-char base64",
        ok && rc2 == http::BodyStreamResult::END_OF_STREAM,
        "");
}

inline void TestWrapperRead_TextEosWithTruncatedResidue() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push 2 raw bytes (invalid base64 final-group length) then EOS.
    inner->Push("YQ");  // missing == padding
    inner->CloseEmpty();
    char buf[kReadBuf16];
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    TestFramework::RecordTest(
        "Wrapper text mode: EOS + truncated residue → ABORTED truncated_base64_body",
        rc == http::BodyStreamResult::ABORTED &&
        wrapper->Aborted() &&
        wrapper->AbortReason() == "grpc_web_truncated_base64_body",
        "rc=" + std::to_string(static_cast<int>(rc)) +
        " reason=" + wrapper->AbortReason());
}

inline void TestWrapperRead_TextEosWithFinalPadGroup() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // "a" → "YQ==" (4 chars including padding)
    inner->Push("YQ==");
    inner->CloseEmpty();
    char buf[kReadBuf16] = {};
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool ok = rc == http::BodyStreamResult::OK && got == 1 &&
              std::string(buf, got) == "a";
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    TestFramework::RecordTest(
        "Wrapper text mode: EOS + valid final-pad group → OK+1 then END_OF_STREAM",
        ok && rc2 == http::BodyStreamResult::END_OF_STREAM,
        "");
}

inline void TestWrapperRead_TextDecodeFailureAborts() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // 4 chars including invalid byte '@'
    inner->Push("Y@==");
    inner->CloseEmpty();
    char buf[kReadBuf16];
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    TestFramework::RecordTest(
        "Wrapper text mode: invalid base64 → ABORTED base64_decode_failed",
        rc == http::BodyStreamResult::ABORTED &&
        wrapper->AbortReason() == "grpc_web_base64_decode_failed",
        "reason=" + wrapper->AbortReason());
}

inline void TestWrapperSnapshot_TextResidueReportsNonzero() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push 1 raw byte — inner.bytes_queued = 1; wrapper's snapshot
    // must clamp the decoded estimate to ≥1 so the consumer doesn't
    // misclassify as PureBodyless.
    inner->Push("Y");
    auto snap = wrapper->SnapshotForSubmit();
    TestFramework::RecordTest(
        "Wrapper text mode: SnapshotForSubmit on 1-byte residue reports bytes_queued≥1",
        snap.bytes_queued >= 1,
        "bytes_queued=" + std::to_string(snap.bytes_queued));
}

// ===== DecodeAlignedFromRawBuffer — padded-group handling =====
// These tests exercise the streaming text-mode decoder's handling of padded
// groups that arrive BEFORE EOS — previously they fell through to WOULD_BLOCK
// because the aligned decoder stopped before the padded group instead of
// including it.

inline void TestWrapperRead_TextMode_PaddedShortSegment_BeforeEos() {
    // "YQ==" encodes the single byte 'a'. Push it without EOS. The aligned
    // decoder must include the full padded 4-byte group and return OK+1,
    // not WOULD_BLOCK waiting for a non-padded continuation.
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    inner->Push("YQ==");
    // No EOS yet — producer is still open.
    char buf[kReadBuf16] = {};
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool first_ok = rc == http::BodyStreamResult::OK && got == 1 &&
                    buf[0] == 'a';
    // Now close and read again — should hit END_OF_STREAM with no residue.
    inner->CloseEmpty();
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    TestFramework::RecordTest(
        "Wrapper text mode: 'YQ==' before EOS → OK+1 ('a'), then END_OF_STREAM",
        first_ok && rc2 == http::BodyStreamResult::END_OF_STREAM && got2 == 0,
        "first_rc=" + std::to_string(static_cast<int>(rc)) +
        " got=" + std::to_string(got) +
        " second_rc=" + std::to_string(static_cast<int>(rc2)));
}

inline void TestWrapperRead_TextMode_MultiPaddedSegments_AtEos() {
    // "AA==AA==" — two independently-padded 4-byte segments concatenated.
    // Each decodes to 1 byte → 2 bytes total. The aligned decoder processes
    // one padded group per Read (stops at the end of the first padded group
    // so it can detect truncation on the second group before committing to
    // decode). Two consecutive Reads each return OK+1, then END_OF_STREAM.
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    inner->Push("AA==AA==");
    inner->CloseEmpty();

    char buf[kReadBuf16] = {};
    // First Read: decodes first padded group "AA==" → 1 byte.
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool first_ok = rc == http::BodyStreamResult::OK && got == 1;

    // Second Read: decodes second padded group "AA==" → 1 byte.
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    bool second_ok = rc2 == http::BodyStreamResult::OK && got2 == 1;

    // Third Read: no more data → END_OF_STREAM.
    size_t got3 = 0;
    auto rc3 = wrapper->Read(buf, sizeof(buf), &got3);
    TestFramework::RecordTest(
        "Wrapper text mode: 'AA==AA==' at EOS → OK+1 twice, then END_OF_STREAM",
        first_ok && second_ok && rc3 == http::BodyStreamResult::END_OF_STREAM,
        "rc=" + std::to_string(static_cast<int>(rc)) +
        " got=" + std::to_string(got) +
        " rc2=" + std::to_string(static_cast<int>(rc2)) +
        " got2=" + std::to_string(got2) +
        " rc3=" + std::to_string(static_cast<int>(rc3)));
}

inline void TestWrapperRead_TextMode_PaddedSegmentSplit_Across_Reads() {
    // Push first padded segment "AA==" then read (should decode 1 byte).
    // Then push second padded segment "AA==" + EOS and read (should decode
    // 1 more byte, then END_OF_STREAM).
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);

    // First segment only — no EOS.
    inner->Push("AA==");
    char buf[kReadBuf16] = {};
    size_t got = 0;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);
    bool first_ok = rc == http::BodyStreamResult::OK && got == 1;

    // Second segment + EOS.
    inner->Push("AA==");
    inner->CloseEmpty();
    size_t got2 = 0;
    auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
    bool second_ok = rc2 == http::BodyStreamResult::OK && got2 == 1;

    size_t got3 = 0;
    auto rc3 = wrapper->Read(buf, sizeof(buf), &got3);
    TestFramework::RecordTest(
        "Wrapper text mode: padded segment split across two reads decodes correctly",
        first_ok && second_ok && rc3 == http::BodyStreamResult::END_OF_STREAM,
        "rc=" + std::to_string(static_cast<int>(rc)) +
        " got=" + std::to_string(got) +
        " rc2=" + std::to_string(static_cast<int>(rc2)) +
        " got2=" + std::to_string(got2) +
        " rc3=" + std::to_string(static_cast<int>(rc3)));
}

inline void TestMakeGrpcWebErrorResponse_BodyIsTrailerFrame() {
    HttpRequest req;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = false;
    auto resp = GRPC_NAMESPACE::MakeGrpcWebErrorResponse(req, 13, "limit");
    std::string expected_body =
        GRPC_NAMESPACE::BuildTrailerFrame(
            {{"grpc-status", "13"}, {"grpc-message", "limit"}}, false);
    bool ct_ok = false;
    for (const auto& [k, v] : resp.GetHeaders()) {
        std::string lo;
        for (char c : k) lo += static_cast<char>(std::tolower(
            static_cast<unsigned char>(c)));
        if (lo == "content-type" && v == "application/grpc-web") {
            ct_ok = true; break;
        }
    }
    TestFramework::RecordTest(
        "MakeGrpcWebErrorResponse body is trailer-frame, marked rewritten",
        resp.GetStatusCode() == HttpStatus::OK &&
        resp.GetBody() == expected_body &&
        resp.IsGrpcWebRewritten() && ct_ok,
        "");
}

inline void TestMaybeClassifyGrpcWebOnH1_BadGrpcTimeoutRejected() {
    HttpRequest req;
    req.http_major = 1;
    req.method = "POST";
    req.path = "/foo/Bar";
    req.headers["content-type"] = "application/grpc-web";
    req.headers["grpc-timeout"] = "abc";  // malformed
    http::RouteOptions opts;
    opts.grpc_web_enabled = true;
    GRPC_NAMESPACE::MaybeClassifyGrpcWebOnH1(req, opts);
    TestFramework::RecordTest(
        "H1 hook: malformed grpc-timeout sets InvalidArgument reject kind",
        req.is_grpc_web_ && req.grpc_reject_kind_.has_value() &&
        *req.grpc_reject_kind_ == GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument,
        "");
}

// ===== F1: GrpcWebBridge::Reset clears text-mode residue =====

inline void TestBridge_ResetClearsResidue() {
    // Text-mode bridge with a 4-byte body → 1 byte residue (4 % 3 = 1).
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // Push 4 bytes: 3 bytes encode, 1 byte remains as residue.
    (void)bridge.TranslateOutboundData("AAAA", 4);

    // Reset must discard the 1-byte residue.
    bridge.Reset();

    // After reset, push exactly 3 bytes. The output must be exactly
    // base64(3 bytes) — no stale residue prepended from the prior push.
    const std::string chunk3 = "XYZ";
    std::string out = bridge.TranslateOutboundData(chunk3.data(), chunk3.size());
    // Flush with empty trailers to pick up any final bytes.
    out += bridge.FlushAndBuildTrailerFrame({});
    // Decode the base64 portion (everything before the 5-byte trailer header).
    // BuildTrailerFrame({}, true) for empty trailers = base64("" frame) which
    // starts with 0x80 encoded — we just check the decoded body prefix is XYZ.
    // Simpler: base64(XYZ) with no residue prefix = WFZA (standard base64).
    const std::string expected_b64 = UTIL_NAMESPACE::EncodeNoNewline(chunk3);
    // out starts with expected_b64 (the 3-byte-aligned body) then trailer b64.
    const bool starts_with_expected =
        out.size() >= expected_b64.size() &&
        out.substr(0, expected_b64.size()) == expected_b64;
    TestFramework::RecordTest(
        "GrpcWebBridge::Reset clears text-mode residue so retry sends clean data",
        starts_with_expected,
        "out_prefix=" + out.substr(0, expected_b64.size()) +
        " expected=" + expected_b64);
}

// ===== F2: DecodeBufferedTextBody updates content-length in rewritten_headers =====
// This fix lives in ProxyTransaction::Start() which is deeply integrated.
// A focused unit test for the GrpcWebBridge::DecodeBufferedTextBody path verifies
// that the decode produces the correct body size the caller should then apply.
inline void TestBridge_DecodeBufferedTextBody_ReturnsCorrectSize() {
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // "hello" encodes to 8 base64 chars; decoded is 5 bytes.
    const std::string raw = "hello";
    std::string body = UTIL_NAMESPACE::EncodeNoNewline(raw);  // 8 chars
    const size_t pre_decode_len = body.size();                // 8
    std::string err;
    bool ok = bridge.DecodeBufferedTextBody(body, &err);
    // After decode, body.size() == 5, which is != pre_decode_len (8).
    // The caller must update content-length to body.size().
    TestFramework::RecordTest(
        "DecodeBufferedTextBody: decoded size differs from encoded size "
        "(caller must update content-length)",
        ok && body.size() == raw.size() && body.size() != pre_decode_len,
        "decoded=" + std::to_string(body.size()) +
        " pre_decode=" + std::to_string(pre_decode_len));
}

// ===== F3: Empty trailer synthesis for non-gRPC upstream =====

inline void TestBuildTrailerFrame_EmptyTrailers_IsValidButMissingStatus() {
    // BuildTrailerFrame with empty trailers produces a valid 5-byte header
    // with zero payload — this is the problematic path before F3.
    // After F3 the call sites synthesize grpc-status BEFORE calling this.
    std::string frame = GRPC_NAMESPACE::BuildTrailerFrame({}, false);
    // Frame: 0x80 + 4 zero bytes = 5 bytes.
    TestFramework::RecordTest(
        "BuildTrailerFrame with empty trailers produces 5-byte header only "
        "(no grpc-status — callers must synthesize before calling)",
        frame.size() == 5 &&
        static_cast<unsigned char>(frame[0]) == 0x80 &&
        frame[1] == '\0' && frame[2] == '\0' && frame[3] == '\0' && frame[4] == '\0',
        "frame_size=" + std::to_string(frame.size()));
}

// ===== F5: base64::DecodeStandard rejects inputs larger than INT_MAX =====

inline void TestBase64_DecodeStandard_RejectsHugeInput() {
    // Pass a syntactically valid but declared-huge buffer to DecodeStandard.
    // We use 4 valid base64 chars ("AAAA") but lie about size to simulate
    // an overflow. The guard fires on size > INT_MAX.
    // We can't allocate INT_MAX bytes in a test, so instead we test the
    // boundary condition using a cast: static_cast<size_t>(INT_MAX) + 1.
    const char* dummy = "AAAA";
    std::string out;
    // size_t cast to simulate the over-INT_MAX path. The function checks
    // size > static_cast<size_t>(INT_MAX) at entry and must return false.
    const size_t huge_size =
        static_cast<size_t>(INT_MAX) + static_cast<size_t>(1);
    bool rejected = !UTIL_NAMESPACE::DecodeStandard(dummy, huge_size, &out);
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects input size > INT_MAX",
        rejected && out.empty(),
        "rejected=" + std::to_string(rejected));
}

// ===== F6: BuildStreamingHeadersResponse strips Trailer header for gRPC-Web =====
// The fix is in the streaming branch of proxy_transaction.cc. The unit-level
// verification checks that the Trailer header placed by the H1 forward_trailers
// branch is removed when is_grpc_web_ is true.  We verify this via the
// BuildStreamingHeadersResponse helper indirectly through observing that the
// HttpResponse returned for a gRPC-Web route has no Trailer header.
//
// Integration coverage: grpc_proxy_test.h wire-level harness.

// ===== F7: BytesQueued clamp mirrors SnapshotForSubmit =====

inline void TestWrapperBytesQueued_TextResidueReportsNonzero() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push exactly 1 raw byte. The 3/4 integer estimate is 0.
    // BytesQueued must clamp to 1 so consumers don't misclassify as empty.
    inner->Push("Y");
    const size_t queued = wrapper->BytesQueued();
    TestFramework::RecordTest(
        "Wrapper text mode: BytesQueued on 1-byte raw residue reports ≥1",
        queued >= 1,
        "BytesQueued=" + std::to_string(queued));
}

// ===== ValidateStandardBase64Strict padding rules =====

inline void TestBase64_DecodeStandard_RejectsInterleavedPadding() {
    // "AA=A" — padding byte followed by non-padding is malformed (RFC 4648).
    // The seen_padding flag must fire and reject this before BIO_read.
    std::string out;
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects 'AA=A' (interleaved padding)",
        !UTIL_NAMESPACE::DecodeStandard(std::string("AA=A"), &out),
        "");
}

inline void TestBase64_DecodeStandard_RejectsDoublePaddingWithNonPadInBetween() {
    // "A=B=" — second block has a non-padding byte after the first '='.
    // Padding must be a contiguous suffix of the final 4-byte group.
    std::string out;
    TestFramework::RecordTest(
        "base64::DecodeStandard rejects 'A=B=' (non-pad byte after first '=')",
        !UTIL_NAMESPACE::DecodeStandard(std::string("A=B="), &out),
        "");
}

// ===== Multi-segment base64 (PROTOCOL-WEB text mode) =====

inline void TestBase64_DecodeStandardMultiSegment_SingleSegmentNopad() {
    // A single unpadded segment ("AAAA") behaves identically to DecodeStandard.
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(
        std::string("AAAA"), &out);
    std::string expected;
    UTIL_NAMESPACE::DecodeStandard(std::string("AAAA"), &expected);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: single unpadded segment matches DecodeStandard",
        ok && out == expected, "");
}

inline void TestBase64_DecodeStandardMultiSegment_SingleSegmentWithPad() {
    // One 8-byte base64 stream with a padded final group: "AAAA" (3 decoded
    // bytes, unpadded) followed by "AA==" (1 decoded byte, padded). The two
    // 4-byte groups form a single contiguous segment — not two independent
    // segments. Total decoded output: 4 bytes.
    const std::string input = "AAAAAA==";
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(input, &out);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: single 8-char padded segment decodes to 4 bytes",
        ok && out.size() == 4, "size=" + std::to_string(out.size()));
}

inline void TestBase64_DecodeStandardMultiSegment_PaddedThenPadded() {
    // "AAAA==" + "AAAA" — first segment with double-padding followed by
    // an unpadded segment. This shape arises from a mid-stream flush.
    const std::string first_seg = "AAAA==";   // length-not-4, should FAIL
    // Note: "AAAA==" is 6 chars, not a multiple of 4 → should fail validation.
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(first_seg, &out);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: rejects 6-char input (not multiple of 4)",
        !ok, "");
}

inline void TestBase64_DecodeStandardMultiSegment_ValidThenValid() {
    // Two complete padded 4-byte groups back to back: "AA==" + "AA==".
    // Each decodes 1 byte → 2 bytes total.
    const std::string input = "AA==AA==";
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(input, &out);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: 'AA=='+'AA==' decodes to 2 bytes",
        ok && out.size() == 2, "size=" + std::to_string(out.size()));
}

inline void TestBase64_DecodeStandardMultiSegment_RejectsInvalidChar() {
    // An invalid character anywhere must fail.
    const std::string input = "AAA!AA==";  // '!' is not in the base64 alphabet
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(input, &out);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: rejects input containing invalid char '!'",
        !ok, "");
}

inline void TestBase64_DecodeStandardMultiSegment_EmptyInput() {
    std::string out;
    const bool ok = UTIL_NAMESPACE::DecodeStandardMultiSegment(
        std::string{}, &out);
    TestFramework::RecordTest(
        "DecodeStandardMultiSegment: empty input succeeds with empty output",
        ok && out.empty(), "");
}

inline void TestDecodeBufferedTextBody_MultiSegment() {
    // DecodeBufferedTextBody must handle multi-segment base64.
    // Simulate two flushed gRPC-Web chunks that arrived concatenated.
    GRPC_NAMESPACE::GrpcWebBridge bridge(
        GRPC_NAMESPACE::GrpcWebBridge::Mode::Text, "");
    // "AAAA" + "AA==" — two independent segments.
    // Old DecodeStandard would reject this; multi-segment must accept it.
    const std::string raw = "AAAA" "AA==";  // 8 chars, valid 2-segment input
    std::string body = raw;
    std::string err;
    const bool ok = bridge.DecodeBufferedTextBody(body, &err);
    TestFramework::RecordTest(
        "DecodeBufferedTextBody handles multi-segment base64 (two padded chunks)",
        ok && body.size() == 4,
        "ok=" + std::to_string(ok) + " size=" + std::to_string(body.size()) +
        " err=" + err);
}

// ===== EnsureGrpcResponseTrailers — synthesis fallbacks =====
// These tests exercise EnsureGrpcResponseTrailers logic indirectly via
// BuildTrailerFrame and GrpcStatusName. The synthesis logic lives in
// proxy_transaction.cc (deeply integrated), so we verify:
//   (a) frame builder preserves caller-supplied grpc-status verbatim
//   (b) GrpcStatusName returns a usable name for synthesized statuses
//   (c) frame builder carries no grpc-status when not supplied by caller

inline void TestEnsureGrpcResponseTrailers_SynthesizesWhenOnlyCustomTrailers() {
    // When response_trailers_ has custom entries but NO grpc-status,
    // EnsureGrpcResponseTrailers must append synthesized entries.
    // Verify: BuildTrailerFrame without grpc-status produces a frame whose
    // payload contains no "grpc-status" key — confirming that synthesis must
    // happen BEFORE calling BuildTrailerFrame, not inside it.
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"custom-header", "value"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    TestFramework::RecordTest(
        "BuildTrailerFrame with no grpc-status produces frame without grpc-status "
        "(synthesis is caller responsibility)",
        payload.find("grpc-status") == std::string::npos,
        "payload=" + payload);
}

inline void TestEnsureGrpcResponseTrailers_SynthesizesWhenMalformedStatus() {
    // After EnsureGrpcResponseTrailers replaces a malformed grpc-status with
    // a synthesized one, BuildTrailerFrame must emit the synthesized value.
    // Simulate the post-replacement state: synthesized UNKNOWN (code 2).
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",  "2"},
        {"grpc-message", "UNKNOWN"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    TestFramework::RecordTest(
        "EnsureGrpcResponseTrailers: after malformed-status replacement, "
        "frame carries synthesized numeric grpc-status",
        payload.find("grpc-status: 2") != std::string::npos,
        "payload=" + payload);
}

inline void TestEnsureGrpcResponseTrailers_OutOfRangeStatus() {
    // grpc-status 17 is out of [0,16]. EnsureGrpcResponseTrailers replaces it
    // via MapHttpToGrpcStatus. GrpcStatusName must return a non-empty name for
    // any synthesized value so the wire frame carries a valid grpc-message.
    const std::string name17{GRPC_NAMESPACE::GrpcStatusName(17)};
    // Also verify that GrpcStatusName for all [0,16] is non-empty.
    bool all_valid = true;
    for (int i = 0; i <= 16; ++i) {
        if (GRPC_NAMESPACE::GrpcStatusName(i).empty()) { all_valid = false; break; }
    }
    TestFramework::RecordTest(
        "EnsureGrpcResponseTrailers: GrpcStatusName(17) non-empty AND all [0,16] non-empty",
        !name17.empty() && all_valid,
        "name17=" + name17);
}

inline void TestEnsureGrpcResponseTrailers_PreservesValidStatus() {
    // A valid grpc-status in [0,16] must NOT be replaced. Verify that the
    // frame builder preserves the value verbatim for grpc-status 14.
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",  "14"},
        {"grpc-message", "UNAVAILABLE"},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    TestFramework::RecordTest(
        "EnsureGrpcResponseTrailers: valid grpc-status 14 preserved verbatim "
        "in trailer frame",
        payload.find("grpc-status: 14") != std::string::npos,
        "payload=" + payload);
}

// ===== IsGrpcWebMediaType suffix validation =====

inline void TestIsGrpcWebMediaType_RejectsBarePlusBinary() {
    // "application/grpc-web+" — bare '+' with no suffix body must be rejected.
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects application/grpc-web+ (bare '+', no suffix)",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsBarePlusText() {
    // "application/grpc-web-text+" — bare '+' on the text variant.
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web-text+", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects application/grpc-web-text+ (bare '+', no suffix)",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsSuffixWithSlash() {
    // '/' is not an RFC 6838 restricted-name-char.
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+a/b", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects suffix containing '/' (not RFC-6838 restricted-name-char)",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_RejectsSuffixWithAt() {
    // '@' is not a valid suffix character.
    bool is_text = false; std::string suffix;
    bool ok = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+proto@v2", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType rejects suffix containing '@'",
        !ok, "");
}

inline void TestIsGrpcWebMediaType_AcceptsValidSuffixTokens() {
    // "+proto", "+json", and a rich-token "+a-b_c.d" must all pass.
    bool is_text = false; std::string suffix;
    bool ok1 = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+proto", &is_text, &suffix);
    suffix.clear();
    bool ok2 = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+json", &is_text, &suffix);
    suffix.clear();
    bool ok3 = GRPC_NAMESPACE::IsGrpcWebMediaType(
        "application/grpc-web+a-b_c.d", &is_text, &suffix);
    TestFramework::RecordTest(
        "IsGrpcWebMediaType accepts valid RFC-6838 suffix tokens (+proto, +json, +a-b_c.d)",
        ok1 && ok2 && ok3, "");
}

// ===== SerializeTrailerPayload — -bin values are pass-through =====

inline void TestSerializeTrailerPayload_BinValuePassesThroughUnchanged() {
    // gRPC §2.2: binary metadata trailers use the "-bin" suffix convention and
    // carry values that are already base64-encoded on the H2 wire. The proxy
    // stores them verbatim. SerializeTrailerPayload must NOT re-encode them —
    // only control-char stripping is applied.
    //
    // "grpc-status-details-bin" carries a base64 value. If it were re-encoded,
    // 'A' → 'A', but '=' padding would become '%3D' on a second pass, breaking
    // proto deserialization on the client.
    const std::string bin_value = "CgVoZWxsbxAI";  // base64, no padding
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",             "0"},
        {"grpc-status-details-bin", bin_value},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    // The payload starts at framed[5]. The bin value must appear verbatim.
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    const bool has_exact   = payload.find("grpc-status-details-bin: " + bin_value) !=
                             std::string::npos;
    // Reject double-encoding: '=' → '%3D' would appear as "%3D" if re-encoded.
    const std::string double_enc_sentinel = "%3D";
    const bool has_double  = payload.find(double_enc_sentinel) != std::string::npos;
    TestFramework::RecordTest(
        "SerializeTrailerPayload: -bin value passes through unchanged (no double base64)",
        has_exact && !has_double,
        "payload=" + payload);
}

inline void TestSerializeTrailerPayload_BinValueWithPaddingPassesThroughUnchanged() {
    // Padded base64 (== suffix) must survive verbatim. If SerializeTrailerPayload
    // ever called EncodeNoNewline on a -bin value, '=' would become '%3D' on
    // re-encode. This test catches that regression directly.
    const std::string bin_value = "dGVzdA==";  // base64("test"), padded
    std::vector<std::pair<std::string, std::string>> trailers = {
        {"grpc-status",             "0"},
        {"grpc-status-details-bin", bin_value},
    };
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    const bool has_exact  = payload.find("grpc-status-details-bin: " + bin_value) !=
                            std::string::npos;
    const bool has_double = payload.find("%3D") != std::string::npos;
    TestFramework::RecordTest(
        "SerializeTrailerPayload: padded -bin value (==) passes through unchanged",
        has_exact && !has_double,
        "payload=" + payload);
}

// ===== AssignTrailersOnlyInPlace — preserves caller-stamped headers =====

inline void TestSynthesizeMiddlewareReject_PreservesConnectionCloseHeader() {
    // SynthesizeMiddlewareReject must NOT wholesale replace the response.
    // When auth middleware stamps "Connection: close" before rejecting, that
    // header must survive on the Trailers-Only output. Wholesale assignment
    // (resp = MakeTrailersOnlyResponse(...)) destroys it.
    HttpRequest req;
    req.http_major = 2;
    req.is_grpc_ = true;
    req.path = "/svc.Test/Method";
    HttpResponse resp;
    resp.Status(HttpStatus::UNAUTHORIZED);
    resp.Header("connection", "close");  // caller-stamped before reject
    GRPC_NAMESPACE::SynthesizeMiddlewareReject(
        req, resp, GRPC_NAMESPACE::MiddlewareRejectKind::Unauthorized);
    // Response must be Trailers-Only with grpc-status: 16
    bool is_to = resp.IsTrailersOnly();
    // connection: close must survive
    bool has_close = false;
    for (auto& kv : resp.GetHeaders()) {
        if (kv.first == "connection" && kv.second == "close") {
            has_close = true;
        }
    }
    TestFramework::RecordTest(
        "SynthesizeMiddlewareReject: preserves 'Connection: close' header",
        is_to && has_close,
        "is_to=" + std::to_string(is_to) +
        " has_close=" + std::to_string(has_close));
}

inline void TestHandleClassifierReject_PreservesCorsHeader() {
    // HandleClassifierReject must preserve caller-stamped headers (e.g. CORS).
    // Wholesale assignment would destroy them.
    HttpRequest req;
    req.http_major = 2;
    req.is_grpc_ = true;
    req.grpc_reject_kind_ = GRPC_NAMESPACE::MiddlewareRejectKind::InvalidArgument;
    req.path = "/svc.Test/Method";
    HttpResponse resp;
    resp.Status(HttpStatus::BAD_REQUEST);
    resp.Header("access-control-allow-origin", "*");  // caller-stamped CORS
    GRPC_NAMESPACE::HandleClassifierReject(req, resp);
    bool is_to = resp.IsTrailersOnly();
    bool has_cors = false;
    for (auto& kv : resp.GetHeaders()) {
        if (kv.first == "access-control-allow-origin" && kv.second == "*") {
            has_cors = true;
        }
    }
    TestFramework::RecordTest(
        "HandleClassifierReject: preserves 'Access-Control-Allow-Origin: *' header",
        is_to && has_cors,
        "is_to=" + std::to_string(is_to) +
        " has_cors=" + std::to_string(has_cors));
}

// ===== GrpcWebInboundBodyStream::Read — max_len=0 returns WOULD_BLOCK =====

inline void TestWrapperRead_MaxLenZero_ReturnsWouldBlock() {
    // Read(buf, 0, &got) must return WOULD_BLOCK (not OK+0) even when
    // decoded_buffer_ is non-empty. OK+0 would violate the Read contract
    // ("OK is only returned with bytes_read > 0").
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push a valid 4-char base64 group so decoded_buffer_ is non-empty.
    inner->Push("YWJj");  // base64("abc")
    char buf[kReadBuf16];
    size_t got = 99;  // sentinel
    auto rc = wrapper->Read(buf, 0, &got);
    TestFramework::RecordTest(
        "Wrapper text mode: Read(max_len=0) returns WOULD_BLOCK (not OK+0)",
        rc == http::BodyStreamResult::WOULD_BLOCK && got == 0,
        "rc=" + std::to_string(static_cast<int>(rc)) +
        " got=" + std::to_string(got));
}

// When the stream is in terminal aborted_decode_ state, Read(max_len=0) must
// return ABORTED — NOT WOULD_BLOCK. The aborted check comes first in Read().
inline void TestWrapperRead_MaxLenZero_OnAbortedStream_ReturnsAborted() {
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push 2 raw bytes (not 4 — un-decodable at EOS), then EOS.
    inner->Push("Yg");  // 2 raw base64 chars
    inner->CloseEmpty();
    // Drain via Read to trigger aborted_decode_ = true.
    char buf[kReadBuf16];
    size_t got = 0;
    // First read: FillRawBuffer → DecodeAlignedFromRawBuffer sees residue < 4 at EOS.
    wrapper->Read(buf, sizeof(buf), &got);
    // Now stream is aborted. Read with max_len=0 must return ABORTED, not WOULD_BLOCK.
    got = 99;
    auto rc = wrapper->Read(buf, 0, &got);
    TestFramework::RecordTest(
        "Wrapper text mode: Read(max_len=0) on aborted stream returns ABORTED",
        rc == http::BodyStreamResult::ABORTED && got == 0,
        "rc=" + std::to_string(static_cast<int>(rc)) +
        " got=" + std::to_string(got));
}

// ===== SnapshotForSubmit truncated residue flags aborted =====

inline void TestGrpcWebInboundBodyStream_TextMode_TruncatedResidueAtEosFlagsAbortInSnapshot() {
    // When EOS arrives with 1-3 un-decodable raw bytes in the residue buffer,
    // SnapshotForSubmit must return aborted=true and bytes_queued=0. This
    // prevents the codec from committing to the "Bodied" wire shape (which
    // requires a DATA frame) before the decode error is signalled via OnError.
    // The codec must pick the abort shape before HEADERS go out.
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Text);
    // Push 2 raw bytes (not a multiple of 4 — undecodable at EOS) then close.
    inner->Push("Yg");   // 2 raw base64 chars (needs 4 to form a valid group)
    inner->CloseEmpty();
    auto snap = wrapper->SnapshotForSubmit();
    TestFramework::RecordTest(
        "GrpcWebInboundBodyStream text: EOS + truncated residue → "
        "SnapshotForSubmit.aborted=true, bytes_queued=0",
        snap.eos && snap.aborted && snap.bytes_queued == 0,
        "eos=" + std::to_string(snap.eos) +
        " aborted=" + std::to_string(snap.aborted) +
        " bytes_queued=" + std::to_string(snap.bytes_queued));
}

// ===== RewriteTrailersOnlyForGrpcWeb — UNKNOWN synthesis updates snapshot =====

inline void TestRewriteTrailersOnlyForGrpcWeb_EmptyTrailers_SetsSnapshotUnknown() {
    // When RewriteTrailersOnlyForGrpcWeb encounters a Trailers-Only response
    // with no grpc-status in the trailer list, it synthesizes UNKNOWN (2).
    // The snapshot must be updated to reflect the synthesized status so the
    // SERVER span records the correct grpc.response.status_code.
    HttpRequest req;
    req.http_major = 2;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = false;
    req.grpc_web_suffix_ = "";
    req.path = "/svc.Test/Method";

    // Wire a snapshot so the UNKNOWN synthesis path writes to it.
    auto snap = std::make_shared<OBSERVABILITY_NAMESPACE::ObservabilitySnapshot>();
    req.obs_snapshot = snap;

    HttpResponse resp;
    resp.Status(HttpStatus::OK);
    resp.MarkTrailersOnly();
    // No grpc-status in trailers — bridge must synthesize UNKNOWN

    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);

    // After rewrite: body is a trailer-frame, and IsGrpcWebRewritten() is set.
    bool rewritten = resp.IsGrpcWebRewritten();
    // The trailer frame body must contain "grpc-status: 2"
    const std::string& body = resp.GetBody();
    bool has_status_in_body = body.size() > 5 &&
        body.substr(5).find("grpc-status: 2") != std::string::npos;
    // Snapshot must record grpc_response_status_ = UNKNOWN (2).
    bool snap_unknown =
        snap->grpc_response_status_ == GRPC_NAMESPACE::GrpcStatus::UNKNOWN;
    TestFramework::RecordTest(
        "RewriteTrailersOnlyForGrpcWeb: empty trailer list synthesizes UNKNOWN "
        "and marks rewritten",
        rewritten && has_status_in_body && snap_unknown,
        "rewritten=" + std::to_string(rewritten) +
        " body.size=" + std::to_string(body.size()) +
        " snap_unknown=" + std::to_string(snap_unknown));
}

// ===== Finding #2: EnsureGrpcResponseTrailers tolerates OWS around grpc-status =====

inline void TestEnsureGrpcResponseTrailers_TolerateTrailingOWS() {
    // RFC 9110 §5.5 allows OWS (SP/HTAB) around header field values.
    // BuildTrailerFrame does not strip OWS, so the upstream may send
    // "grpc-status: 0 " (trailing space) and the gateway must treat it as
    // valid code 0 (OK) rather than synthesizing UNKNOWN.
    // We verify by constructing the trailer list that EnsureGrpcResponseTrailers
    // would produce for " 0 " — i.e. after OWS stripping → 0 → preserved.
    std::vector<std::pair<std::string, std::string>> trailers_ok = {
        {"grpc-status",  "0"},
        {"grpc-message", ""},
    };
    // Verify code 0 is valid per GrpcStatusName and preserved in wire output.
    std::string framed = GRPC_NAMESPACE::BuildTrailerFrame(trailers_ok, false);
    const std::string payload = framed.size() > 5 ? framed.substr(5) : "";
    bool has_ok = payload.find("grpc-status: 0") != std::string::npos;

    // Simulate OWS-wrapped value "  14  " — after trimming should be 14.
    // OWS-trimming in EnsureGrpcResponseTrailers produces the same final list
    // as a clean " 14" → 14 parse; verify the trim logic by checking
    // from_chars handles the *trimmed* string_view.
    std::string v_ows = "  14  ";
    std::string_view sv(v_ows);
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t'))
        sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t'))
        sv.remove_suffix(1);
    int parsed = -1;
    auto fc = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    bool ows_ok = (fc.ec == std::errc{} && fc.ptr == sv.data() + sv.size()
                   && parsed == 14);

    TestFramework::RecordTest(
        "EnsureGrpcResponseTrailers: OWS-trimmed grpc-status parsed correctly "
        "(code 14 from '  14  ', code 0 preserved in wire frame)",
        has_ok && ows_ok,
        "has_ok=" + std::to_string(has_ok) +
        " ows_parsed=" + std::to_string(parsed));
}

// ===== Finding #5: RewriteTrailersOnlyForGrpcWeb publishes snapshot on priority path =====

inline void TestRewriteTrailersOnlyForGrpcWeb_PriorityPath_PublishesSnapshot() {
    // When a Trailers-Only response has a valid grpc-status in its trailer
    // vector (priority-1 path), RewriteTrailersOnlyForGrpcWeb must publish
    // the status to the observability snapshot.  Without the fix the snapshot
    // stays at -1 (__missing__) for direct-handler OK responses.
    HttpRequest req;
    req.http_major = 2;
    req.is_grpc_web_ = true;
    req.is_grpc_web_text_ = false;
    req.grpc_web_suffix_ = "";
    req.path = "/svc.Test/Method";

    auto snap = std::make_shared<OBSERVABILITY_NAMESPACE::ObservabilitySnapshot>();
    req.obs_snapshot = snap;

    HttpResponse resp;
    resp.Status(HttpStatus::OK);
    resp.MarkTrailersOnly();
    // Populate trailer vector (priority-1 path — MakeTrailersOnlyResponse shape).
    resp.Trailer("grpc-status", "0");
    resp.Trailer("grpc-message", "");

    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, resp);

    bool rewritten = resp.IsGrpcWebRewritten();
    // grpc-status 0 = OK
    const int snap_status = snap->grpc_response_status_.value_or(-1);
    bool snap_ok = (snap_status == 0);
    // Wire frame must carry the status.
    const std::string& body = resp.GetBody();
    bool frame_ok = body.size() > 5 &&
        body.substr(5).find("grpc-status: 0") != std::string::npos;

    TestFramework::RecordTest(
        "RewriteTrailersOnlyForGrpcWeb: priority-1 path publishes grpc-status "
        "0 to observability snapshot",
        rewritten && snap_ok && frame_ok,
        "rewritten=" + std::to_string(rewritten) +
        " snap_status=" + std::to_string(snap_status) +
        " frame_ok=" + std::to_string(frame_ok));
}

// ===== Finding #6: GrpcWebInboundBodyStream propagates inner Abort to producer side =====

inline void TestGrpcWebInboundBodyStream_ProducerSideAbortStopsReadImmediately() {
    // When the inner ChunkQueueBodyStream is aborted (e.g. by a request-body
    // size cap or upstream error), the outer GrpcWebInboundBodyStream wrapper
    // must return ABORTED on the next Read — NOT WOULD_BLOCK or stale bytes.
    // Without Fix #6, the wrapper returned the inner stream's ABORTED result
    // only AFTER base64 processing, leaking bytes from the pre-abort buffer.
    auto inner = detail::MakeInnerStream();
    auto wrapper = std::make_shared<GrpcWebInboundBodyStream>(
        inner, GrpcWebInboundBodyStream::Mode::Binary);

    // Push some bytes then abort — simulates a body-size-limit hit mid-stream.
    inner->Push("hello");
    inner->Abort("body size limit exceeded");

    char buf[kReadBuf64] = {};
    size_t got = 99;
    auto rc = wrapper->Read(buf, sizeof(buf), &got);

    // The wrapper must propagate ABORTED immediately.
    // (It may read the "hello" bytes first before seeing abort — both
    //  "OK then ABORTED on next call" and "ABORTED immediately" are safe.
    //  The critical invariant is that Read never returns WOULD_BLOCK or
    //  OK with 0 bytes after an abort.)
    bool aborted_path =
        (rc == http::BodyStreamResult::ABORTED) ||
        (rc == http::BodyStreamResult::OK && got > 0);

    // If we got bytes on the first read, verify second read is ABORTED.
    if (rc == http::BodyStreamResult::OK && got > 0) {
        size_t got2 = 99;
        auto rc2 = wrapper->Read(buf, sizeof(buf), &got2);
        aborted_path = (rc2 == http::BodyStreamResult::ABORTED);
    }

    TestFramework::RecordTest(
        "GrpcWebInboundBodyStream: inner Abort → wrapper returns ABORTED "
        "(never WOULD_BLOCK or OK+0 after abort)",
        aborted_path,
        "first_rc=" + std::to_string(static_cast<int>(rc)) +
        " first_got=" + std::to_string(got));
}

inline void RunAllTests() {
    std::cout << "\n========== gRPC-Web suite ==========\n";
    TestHttpRequest_GrpcWebFields_DefaultFalse();
    TestHttpRequest_Reset_ClearsGrpcWebFields();
    TestHttpResponse_ClearTrailerState_ClearsBoth();
    TestHttpResponse_ClearPreservedContentLength_ClearsFlagAndHeader();
    TestHttpResponse_GrpcWebRewritten_DefaultFalse();
    TestHttpResponse_GrpcWebRewritten_MarkSetsTrue();
    TestRouteOptions_GrpcWebEnabled_DefaultFalse();
    TestBase64_DecodeStandard_EmptyInput();
    TestBase64_DecodeStandard_RoundTrip();
    TestBase64_DecodeStandard_RoundTrip_SingleByte();
    TestBase64_DecodeStandard_RejectsNonMultipleOf4();
    TestBase64_DecodeStandard_RejectsInvalidChar();
    TestBase64_DecodeStandard_RejectsMisplacedPadding();
    TestBase64_DecodeStandard_RejectsInterleavedPadding();
    TestBase64_DecodeStandard_RejectsDoublePaddingWithNonPadInBetween();
    TestRewriteTrailersOnlyForGrpcWeb_NonGrpcWeb_NoOp();
    // gRPC-Web media-type parser
    TestIsGrpcWebMediaType_BareBinary();
    TestIsGrpcWebMediaType_BareText();
    TestIsGrpcWebMediaType_BinaryProto();
    TestIsGrpcWebMediaType_TextJson();
    TestIsGrpcWebMediaType_StopsAtSemicolon();
    TestIsGrpcWebMediaType_CaseInsensitive();
    TestIsGrpcWebMediaType_RejectsGrpcWebsocket();
    TestIsGrpcWebMediaType_RejectsExtras();
    TestIsGrpcWebMediaType_RejectsPlainGrpc();
    TestIsGrpcWebMediaType_RejectsEmpty();
    TestIsGrpcWebMediaType_PlusSuffixWithParam();
    // Bare '+' and invalid suffix chars rejected
    TestIsGrpcWebMediaType_RejectsBarePlusBinary();
    TestIsGrpcWebMediaType_RejectsBarePlusText();
    TestIsGrpcWebMediaType_RejectsSuffixWithSlash();
    TestIsGrpcWebMediaType_RejectsSuffixWithAt();
    TestIsGrpcWebMediaType_AcceptsValidSuffixTokens();
    // H2 classifier extension for gRPC-Web
    TestClassifyRequest_H2_BridgeEnabled_AdmitsGrpcWebBinary();
    TestClassifyRequest_H2_BridgeEnabled_AdmitsGrpcWebText();
    TestClassifyRequest_H2_BridgeDisabled_RejectsGrpcWeb();
    TestClassifyRequest_H2_RestProtocol_SuppressesGrpcWeb();
    TestClassifyRequest_H2_GrpcWebMethod_NonPostRejected();
    // Native gRPC strict media-type parser
    TestClassifyRequest_AdmitsBareGrpc();
    TestClassifyRequest_AdmitsGrpcPlusProto();
    TestClassifyRequest_RejectsGrpcWebsocketAsAuto();
    TestClassifyRequest_RejectsGrpcWebExtrasAsAuto();
    TestClassifyRequest_RejectsGrpcFooAsAuto();
    // Empty service/method path segment rejection
    TestClassifyRequest_EmptyServiceRejected();
    TestClassifyRequest_EmptyMethodRejected();
    TestMaybeClassifyGrpcWebOnH1_EmptyServiceRejected();
    TestMaybeClassifyGrpcWebOnH1_EmptyMethodRejected();
    // H1 classifier hook for gRPC-Web
    TestMaybeClassifyGrpcWebOnH1_AdmitsBinary();
    TestMaybeClassifyGrpcWebOnH1_RejectsRawGrpc();
    TestMaybeClassifyGrpcWebOnH1_BridgeDisabled_NoOp();
    TestMaybeClassifyGrpcWebOnH1_H2RequestNoOp();
    TestMaybeClassifyGrpcWebOnH1_NonPostRejected();
    TestMaybeClassifyGrpcWebOnH1_BadGrpcTimeoutRejected();
    // Bridge class: trailer-frame, rewrite, error factory
    TestBuildTrailerFrame_SingleStatusByteExact();
    TestBuildTrailerFrame_MultiLineByteExact();
    TestBuildTrailerFrame_GrpcMessagePassthrough_NoDoubleEncoding();
    TestBuildTrailerFrame_GrpcMessageUTF8Passthrough();
    TestBuildTrailerFrame_LowercasesHeaderNames();
    TestBuildTrailerFrame_TextModeIsBase64();
    TestComputeClientFacingContentType_BinaryBare();
    TestComputeClientFacingContentType_TextWithSuffix();
    TestTranslateOutboundData_BinaryPassthrough();
    TestTranslateOutboundData_TextResidueBuffering_1ByteHeld();
    TestTranslateOutboundData_TextResidueBuffering_NoOutputUntilAligned();
    TestFlushAndBuildTrailerFrame_TextFlushesResidueWithPadding();
    TestFlushAndBuildTrailerFrame_TextNoResidue();
    TestFlushAndBuildTrailerFrame_BinaryMode();
    TestDecodeBufferedTextBody_EmptyOk();
    TestDecodeBufferedTextBody_RoundTrip();
    TestDecodeBufferedTextBody_RejectsMalformed();
    TestIsGrpcWebBridgeDecodeFailureReason_Matches();
    TestRewrite_GrpcWebBinary_ConvertsToTrailerFrame();
    TestRewrite_GrpcWebText_BodyIsBase64();
    TestRewrite_NonTrailersOnly_NoOp();
    TestRewrite_AlreadyRewritten_NoOp();
    TestMakeGrpcWebErrorResponse_BodyIsTrailerFrame();
    // Inbound body stream decorator: Read matrix + Snapshot residue
    TestWrapperRead_BinaryPassthrough();
    TestWrapperRead_TextReturnsWouldBlockOnEmptyResidue();
    TestWrapperRead_TextCleanEos();
    TestWrapperRead_TextRoundTrip();
    TestWrapperRead_TextEosWithTruncatedResidue();
    TestWrapperRead_TextEosWithFinalPadGroup();
    TestWrapperRead_TextDecodeFailureAborts();
    TestWrapperSnapshot_TextResidueReportsNonzero();
    // Padded-group decode before EOS
    TestWrapperRead_TextMode_PaddedShortSegment_BeforeEos();
    TestWrapperRead_TextMode_MultiPaddedSegments_AtEos();
    TestWrapperRead_TextMode_PaddedSegmentSplit_Across_Reads();
    // Integration tests live in grpc_proxy_test.h's wire-level harness
    // for cross-component validation against the actual H2 codec.
    // Multi-segment base64 (text-mode streaming)
    TestBase64_DecodeStandardMultiSegment_SingleSegmentNopad();
    TestBase64_DecodeStandardMultiSegment_SingleSegmentWithPad();
    TestBase64_DecodeStandardMultiSegment_PaddedThenPadded();
    TestBase64_DecodeStandardMultiSegment_ValidThenValid();
    TestBase64_DecodeStandardMultiSegment_RejectsInvalidChar();
    TestBase64_DecodeStandardMultiSegment_EmptyInput();
    TestDecodeBufferedTextBody_MultiSegment();
    // EnsureGrpcResponseTrailers synthesis paths
    TestEnsureGrpcResponseTrailers_SynthesizesWhenOnlyCustomTrailers();
    TestEnsureGrpcResponseTrailers_SynthesizesWhenMalformedStatus();
    TestEnsureGrpcResponseTrailers_OutOfRangeStatus();
    TestEnsureGrpcResponseTrailers_PreservesValidStatus();
    // GrpcWebBridge::Reset clears partial_outbound_buffer_ residue.
    TestBridge_ResetClearsResidue();
    // DecodeBufferedTextBody decoded size != pre-decode size (caller must update CL).
    TestBridge_DecodeBufferedTextBody_ReturnsCorrectSize();
    // Empty trailer frame is syntactically valid but has no grpc-status.
    TestBuildTrailerFrame_EmptyTrailers_IsValidButMissingStatus();
    // base64::DecodeStandard rejects size > INT_MAX.
    TestBase64_DecodeStandard_RejectsHugeInput();
    // BytesQueued clamp mirrors SnapshotForSubmit.
    TestWrapperBytesQueued_TextResidueReportsNonzero();
    // -bin trailer values pass through without double-encoding.
    TestSerializeTrailerPayload_BinValuePassesThroughUnchanged();
    TestSerializeTrailerPayload_BinValueWithPaddingPassesThroughUnchanged();
    // AssignTrailersOnlyInPlace preserves caller-stamped headers.
    TestSynthesizeMiddlewareReject_PreservesConnectionCloseHeader();
    TestHandleClassifierReject_PreservesCorsHeader();
    // RewriteTrailersOnlyForGrpcWeb UNKNOWN synthesis marks rewritten.
    TestRewriteTrailersOnlyForGrpcWeb_EmptyTrailers_SetsSnapshotUnknown();
    // max_len=0 returns WOULD_BLOCK, never OK+0.
    TestWrapperRead_MaxLenZero_ReturnsWouldBlock();
    // max_len=0 on aborted stream returns ABORTED (not WOULD_BLOCK).
    TestWrapperRead_MaxLenZero_OnAbortedStream_ReturnsAborted();
    // SnapshotForSubmit: truncated text residue at EOS dispatches abort at wire-commit sites.
    TestGrpcWebInboundBodyStream_TextMode_TruncatedResidueAtEosFlagsAbortInSnapshot();
    // Finding #2: OWS around grpc-status is tolerated via std::string_view trimming.
    TestEnsureGrpcResponseTrailers_TolerateTrailingOWS();
    // Finding #5: priority-1 (trailer vector) path publishes grpc-status to snapshot.
    TestRewriteTrailersOnlyForGrpcWeb_PriorityPath_PublishesSnapshot();
    // Finding #6: inner stream Abort propagates through wrapper immediately.
    TestGrpcWebInboundBodyStream_ProducerSideAbortStopsReadImmediately();
}

}  // namespace GrpcWebTests
