#pragma once

#include "common.h"
// <functional> provided by common.h

// Forward declaration
class UpstreamLease;

namespace UPSTREAM_CALLBACKS_NAMESPACE {

    // Checkout callbacks — invoked on the dispatcher thread that owns
    // the PoolPartition. ReadyCallback delivers a valid lease; ErrorCallback
    // delivers a PoolPartition::CHECKOUT_* error code.
    using ReadyCallback = std::function<void(UpstreamLease)>;
    using ErrorCallback = std::function<void(int error_code)>;

    // Per-H2-stream txn keepalive + deferred terminal-error callable used
    // by UpstreamH2Stream::streaming_abort_callback. Constructed at
    // SubmitStreamingRequest time while the OnCheckoutReady strong-self
    // capture is on the stack; serves double duty: (a) keeps the
    // ProxyTransaction alive for the entire H2 stream lifetime so the
    // raw `sink` pointer cannot dangle, (b) deferred terminal-error
    // callable consumed by OnStreamClose's streaming-abort branch.
    //
    // breaker_neutral distinguishes upstream-health-affecting failures
    // (false — e.g. RESULT_SEND_FAILED on a torn pipe) from gateway-
    // traffic-shape failures (true — e.g. gRPC-Web base64 decode
    // failure where the upstream contributed no health signal). When
    // breaker_neutral=true the txn-side closure calls
    // ReleaseBreakerAdmissionNeutral BEFORE OnError so the failure
    // does not feed the breaker. Legacy callers default the bool to
    // false.
    //
    // Args: (result_code, message, breaker_neutral).
    using H2StreamingAbortCallback =
        std::function<void(int, const std::string&, bool)>;

} // namespace UPSTREAM_CALLBACKS_NAMESPACE
