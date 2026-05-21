#pragma once

namespace http {

// Per-route request-handling mode. Selected at route registration time;
// HttpRouter::ResolveOptionsAtHeaders surfaces it at headers-complete so the
// inbound layer can choose between buffering the body (default) and streaming
// it chunk-by-chunk through a BodyStream.
enum class RouteRequestMode {
    Buffered,
    Streaming
};

// Per-route protocol intent for the gRPC inbound classifier:
//   Auto — default. Auto-detect via content-type: requests starting with
//          `application/grpc` flip is_grpc_; everything else stays REST.
//   Grpc — force gRPC classification (skip content-type sniff) — useful
//          when the route only ever serves gRPC.
//   Rest — explicit opt-out — disable auto-detect entirely so a request
//          carrying `application/grpc` is still treated as REST. The
//          classifier short-circuits at the route level before any sniff.
enum class RouteProtocol {
    Auto,
    Grpc,
    Rest,
};

// Bundle of per-route options. Stored on the route trie node alongside the
// handler so route registration and option association are atomic. Future
// per-route knobs (timeouts, body-size caps, etc.) extend this struct.
struct RouteOptions {
    RouteRequestMode request_mode = RouteRequestMode::Buffered;
    RouteProtocol    protocol     = RouteProtocol::Auto;
};

}  // namespace http
