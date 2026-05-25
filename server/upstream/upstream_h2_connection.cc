#include "upstream/upstream_h2_connection.h"
#include "upstream/h2_settings.h"
#include "upstream/proxy_transaction.h"  // for RESULT_UPSTREAM_DISCONNECT
#include "grpc/grpc_web_bridge.h"        // IsGrpcWebBridgeDecodeFailureReason
#include "upstream/upstream_connection.h"
#include "upstream/upstream_http_codec.h"
#include "upstream/header_rewriter.h"
#include "upstream/pool_partition.h"
#include "connection_handler.h"
#include "dispatcher.h"
#include "http/body_stream.h"
#include "http/http2_trailer_sanitizer.h"
#include "http/http_status.h"
#include "log/logger.h"
#include <charconv>
#include <cstring>

namespace {

// FlushSend uses nghttp2_session_mem_send2 which returns bytes directly
// to the caller — the send callback is not invoked. We deliberately do
// not register one to keep readers from assuming there's a wired send
// path.

int OnFrameRecvCallback(nghttp2_session* /*session*/,
                        const nghttp2_frame* frame, void* user_data)
{
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    switch (frame->hd.type) {
    case NGHTTP2_HEADERS: {
        if (!(frame->hd.flags & NGHTTP2_FLAG_END_HEADERS)) break;
        bool end_stream =
            (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
        auto cat = frame->headers.cat;
        if (cat == NGHTTP2_HCAT_RESPONSE ||
            cat == NGHTTP2_HCAT_PUSH_RESPONSE) {
            // First HEADERS for this stream. Status < 200 is an
            // informational interim (e.g. 103 Early Hints) — capture but
            // don't dispatch as the final response head; the next
            // HEADERS frame (HCAT_HEADERS) will carry either another
            // interim or the final response.
            auto* stream = self->GetStream(frame->hd.stream_id);
            if (stream && stream->response_head.status_code >= 100 &&
                stream->response_head.status_code < 200) {
                stream->saw_1xx_interim = true;
            } else {
                self->OnHeadersComplete(frame->hd.stream_id, end_stream);
            }
        } else if (cat == NGHTTP2_HCAT_HEADERS) {
            // HCAT_HEADERS after the first HEADERS frame: either the
            // final response (when the first was 1xx), another 1xx
            // interim (chained interims like 100 Continue → 103 Early
            // Hints → final), or trailers.
            auto* stream = self->GetStream(frame->hd.stream_id);
            if (stream && !stream->head_dispatched) {
                if (stream->response_head.status_code >= 100 &&
                    stream->response_head.status_code < 200) {
                    // Another interim — keep waiting for the final.
                    stream->saw_1xx_interim = true;
                } else {
                    self->OnHeadersComplete(frame->hd.stream_id, end_stream);
                }
            } else if (stream && stream->head_dispatched) {
                self->OnTrailersComplete(frame->hd.stream_id);
            }
        }
        break;
    }
    case NGHTTP2_GOAWAY:
        self->OnGoawayReceived(frame->goaway.last_stream_id);
        break;
    case NGHTTP2_PING:
        if (frame->hd.flags & NGHTTP2_FLAG_ACK) {
            self->OnPingAck();
        }
        break;
    default:
        break;
    }
    return 0;
}

int OnBeginHeadersCallback(nghttp2_session* /*session*/,
                           const nghttp2_frame* frame, void* user_data)
{
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    auto* stream = self->GetStream(frame->hd.stream_id);
    if (!stream) return 0;
    // Transitioning from 1xx interim to the final response: clear the
    // accumulated interim values so OnHeaderCallback overlays cleanly
    // for the final HEADERS block.
    if (frame->headers.cat == NGHTTP2_HCAT_HEADERS &&
        !stream->head_dispatched && stream->saw_1xx_interim) {
        stream->response_head.headers.clear();
        stream->response_head.status_code = 0;
    }
    return 0;
}

int OnStreamCloseCallback(nghttp2_session* /*session*/, int32_t stream_id,
                          uint32_t error_code, void* user_data)
{
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    self->OnStreamClose(stream_id, error_code);
    return 0;
}

int OnHeaderCallback(nghttp2_session* /*session*/, const nghttp2_frame* frame,
                     const uint8_t* name, size_t namelen,
                     const uint8_t* value, size_t valuelen,
                     uint8_t /*flags*/, void* user_data)
{
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    auto cat = frame->headers.cat;
    if (cat == NGHTTP2_HCAT_REQUEST) {
        // Promised request header on a server-pushed stream — server
        // push is disabled (SETTINGS_ENABLE_PUSH=0), but defensively skip.
        return 0;
    }
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    auto* stream = self->GetStream(frame->hd.stream_id);
    if (!stream) return 0;

    std::string nm(reinterpret_cast<const char*>(name), namelen);
    std::string val(reinterpret_cast<const char*>(value), valuelen);

    // Route by HEADERS-block kind:
    //   HCAT_RESPONSE / HCAT_PUSH_RESPONSE → the first response HEADERS
    //   (interim 1xx or final). Accumulate into response_head.
    //   HCAT_HEADERS && !head_dispatched   → post-1xx final HEADERS.
    //   Accumulate into response_head (cleared by on_begin_headers when
    //   transitioning from 1xx interim).
    //   HCAT_HEADERS && head_dispatched    → trailers. Accumulate into
    //   stream->trailers.
    bool to_trailers = (cat == NGHTTP2_HCAT_HEADERS && stream->head_dispatched);

    if (!nm.empty() && nm[0] == ':') {
        if (!to_trailers && nm == ":status") {
            // from_chars: no leading-whitespace skip, no exceptions, and
            // the (ptr == end) check enforces strict full-string consume.
            // std::stoi would silently accept " 200" (skipped whitespace
            // counts toward `consumed`).
            int s = 0;
            const char* end = val.data() + val.size();
            auto [ptr, ec] = std::from_chars(val.data(), end, s);
            bool ok = (ec == std::errc()) && (ptr == end)
                      && s >= 100 && s < 600;
            if (!ok) {
                logging::Get()->warn(
                    "UpstreamH2Connection: invalid :status '{}' on stream {}",
                    val, frame->hd.stream_id);
                // nghttp2 RSTs the stream with INTERNAL_ERROR on
                // NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE; the eventual
                // OnStreamClose then fires sink->OnError so the proxy
                // transaction can fail/retry. Calling ResetStream
                // ourselves would detach the sink and silently swallow
                // that signal.
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            stream->response_head.status_code = s;
        }
        // Other pseudo-headers (request pseudos in trailers are illegal,
        // unknown response pseudos are reserved) — drop silently.
        return 0;
    }

    if (to_trailers) {
        stream->trailers.emplace_back(std::move(nm), std::move(val));
    } else {
        stream->response_head.headers.emplace_back(std::move(nm),
                                                   std::move(val));
    }
    return 0;
}

ssize_t H2BodyReadCallback(nghttp2_session* /*session*/, int32_t /*stream_id*/,
                           uint8_t* buf, size_t length,
                           uint32_t* data_flags, nghttp2_data_source* source,
                           void* /*user_data*/)
{
    auto* src = static_cast<UpstreamH2BodySource*>(source->ptr);
    if (!src) {
        // SubmitRequest always sets source.ptr before passing the
        // provider to nghttp2; reaching here means a regression.
        // Returning 0 + END_STREAM would silently send the upstream a
        // truncated request body. Returning TEMPORAL_CALLBACK_FAILURE
        // makes nghttp2 RST_STREAM the request — the proxy then sees a
        // stream-close-with-error and surfaces a 502 (or retries on the
        // standard path), failure-loud all the way through.
        logging::Get()->error(
            "BUG: H2BodyReadCallback invoked with null source->ptr — "
            "RST_STREAM via TEMPORAL_CALLBACK_FAILURE");
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    size_t remaining = src->body.size() - src->offset;
    size_t copy = std::min(remaining, length);
    if (copy > 0) {
        std::memcpy(buf, src->body.data() + src->offset, copy);
        src->offset += copy;
    }
    if (src->offset >= src->body.size()) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return static_cast<ssize_t>(copy);
}

int OnDataChunkRecvCallback(nghttp2_session* /*session*/, uint8_t /*flags*/,
                            int32_t stream_id, const uint8_t* data,
                            size_t len, void* user_data)
{
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    auto* stream = self->GetStream(stream_id);
    if (!stream || !stream->sink) return 0;

    // Defense-in-depth: nghttp2's HTTP-messaging enforcement normally
    // catches NO_BODY / Content-Length violations before we get here.
    // Kept active as a backstop for callers that opt out of enforcement.
    // ResetStream (not raw nghttp2_submit_rst_stream) so in_receive_data_
    // defers the inline FlushSend until the post-receive flush.
    using Framing = UPSTREAM_CALLBACKS_NAMESPACE::UpstreamResponseHead::Framing;
    // Detach sink before OnError so a synchronous teardown chain
    // (sink OnError → Cleanup → ResetStream) does not re-dispatch on
    // an already-failed path. RESULT_PARSE_ERROR (not _TRUNCATED) —
    // these branches catch OVER-read (body on NO_BODY, body exceeds
    // CL); RESULT_TRUNCATED_RESPONSE is reserved for under-read at
    // OnStreamClose's CL short-read backstop.
    auto reject_overrun = [&](const char* msg) {
        // Local keepalive — holds the captured strong
        // shared_ptr<ProxyTransaction> through the dispatch + ResetStream
        // chain (ResetStream → DetachSink clears streaming_abort_callback,
        // but this local keeps a separate strong ref alive until lambda exit).
        auto keepalive = stream->streaming_abort_callback;  // NOLINT
        auto* sink = stream->sink;
        stream->sink = nullptr;
        if (sink) {
            sink->OnError(ProxyTransaction::RESULT_PARSE_ERROR, msg);
        }
        self->ResetStream(stream_id);
        // keepalive destructs at end of lambda — ~ProxyTransaction runs
        // cleanly OUTSIDE the OnDataChunkRecvCallback frame if no other
        // strong ref exists.
    };
    if (stream->response_head.framing == Framing::NO_BODY && len > 0) {
        reject_overrun("body bytes on NO_BODY response");
        return 0;
    }
    if (stream->response_head.framing == Framing::CONTENT_LENGTH &&
        stream->response_head.expected_length >= 0 &&
        static_cast<int64_t>(len) >
            stream->response_head.expected_length -
            stream->body_bytes_received) {
        reject_overrun("body exceeds Content-Length");
        return 0;
    }

    stream->body_bytes_received += static_cast<int64_t>(len);

    // Local keepalive — holds the captured strong
    // shared_ptr<ProxyTransaction> through OnBodyChunk; if mid-call
    // Cleanup → ResetStream → DetachSink clears streaming_abort_callback,
    // this local keeps the strong ref alive until the enclosing scope exits.
    auto keepalive = stream->streaming_abort_callback;  // NOLINT
    const bool keep = stream->sink->OnBodyChunk(
        reinterpret_cast<const char*>(data), len);
    if (!keep) {
        // Sink refused further body — detach + RST_STREAM(CANCEL) so
        // the upstream stops sending. Session stays alive for sibling
        // streams. The pre-null guards against ResetStream's dead_
        // short-circuit.
        stream->sink = nullptr;
        self->ResetStream(stream_id);
    }
    return 0;
}

// Enqueue EVERY serialized frame for byte-accurate drain tracking.
// Request-side HEADERS / DATA frames eventually fire sink virtuals from
// the transport-drain hooks; control frames (PING / SETTINGS /
// WINDOW_UPDATE / RST_STREAM / GOAWAY / PRIORITY) are tracked as
// is_control entries so the bytes they consume in the transport buffer
// are correctly attributed (without this, a PING flushed before a fresh
// request would shrink the transport's remaining-bytes counter and
// mis-attribute the PING's drain to the request's first frame, firing
// OnRequestSubmitted before the request's bytes actually hit the wire).
int OnFrameSendCallback(nghttp2_session* /*session*/,
                        const nghttp2_frame* frame, void* user_data)
{
    if (!frame) return 0;
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    // Wire size = 9-byte frame header + payload length. nghttp2's
    // frame->hd.length is the payload size; framework adds 9 for the
    // fixed header regardless of frame type.
    const size_t frame_bytes = 9 + static_cast<size_t>(frame->hd.length);
    const bool is_request_frame =
        (frame->hd.type == NGHTTP2_HEADERS ||
         frame->hd.type == NGHTTP2_DATA);
    if (is_request_frame) {
        auto* stream = self->GetStream(frame->hd.stream_id);
        if (!stream || !stream->sink) {
            // Stream missing or sink detached — still track the bytes
            // as a control entry so the FIFO byte accounting stays
            // accurate. The dispatch lookup at fire-time will short-
            // circuit on the missing stream regardless.
            self->EnqueueFrameForDrain(frame->hd.stream_id, frame_bytes,
                                        /*is_data=*/false,
                                        /*is_end_stream=*/false,
                                        /*is_control=*/true);
            return 0;
        }
        const bool is_data = (frame->hd.type == NGHTTP2_DATA);
        const bool eos = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
        self->EnqueueFrameForDrain(frame->hd.stream_id, frame_bytes,
                                    is_data, eos, /*is_control=*/false);
        // Fire OnRequestHeadersSubmitted exactly once per stream (streaming
        // requests). The deferred-drain path fires OnRequestSubmitted from
        // FireSinkForDrainEntry at END_STREAM drain; this hook is the earlier
        // "HEADERS frame has been serialized into the transport buffer" signal
        // consumed by ProxyTransaction to arm the send-stall watchdog before
        // the first DATA frame bytes leave. The fire-once flag prevents
        // re-dispatch on a retransmit (which nghttp2 does not do) and is
        // harmless for buffered requests (which ignore the virtual).
        if (frame->hd.type == NGHTTP2_HEADERS &&
            frame->headers.cat == NGHTTP2_HCAT_REQUEST &&
            !stream->headers_submitted_callback_fired_) {
            stream->headers_submitted_callback_fired_ = true;
            // Local keepalive — guards the OnRequestHeadersSubmitted
            // call in case it re-enters Cleanup → ResetStream → DetachSink.
            auto keepalive = stream->streaming_abort_callback;  // NOLINT
            stream->sink->OnRequestHeadersSubmitted();
        }
        return 0;
    }
    // Control frame: track bytes but never dispatch sink virtuals.
    self->EnqueueFrameForDrain(/*stream_id=*/0, frame_bytes,
                                /*is_data=*/false,
                                /*is_end_stream=*/false,
                                /*is_control=*/true);
    return 0;
}

// RAII guard for the receive-reentrancy flag. Constructed on each
// HandleBytes call; restored on scope exit so the flag tracks the
// recursion edge cleanly even when nghttp2 callbacks throw.
struct ReceiveDataGuard {
    bool& flag;
    bool prev;
    explicit ReceiveDataGuard(bool& f) : flag(f), prev(f) { flag = true; }
    ~ReceiveDataGuard() { flag = prev; }
};

}  // namespace

UpstreamH2Connection::UpstreamH2Connection(
    UpstreamConnection* transport,
    std::shared_ptr<const Http2UpstreamConfig> cfg)
    : transport_(transport),
      cfg_(std::move(cfg)),
      conn_alive_(std::make_shared<std::atomic<bool>>(true))
{
    last_activity_at_ = std::chrono::steady_clock::now();
}

void ClearH2TransportCallbacks(ConnectionHandler* transport) {
    if (!transport) return;
    transport->SetOnMessageCb(nullptr);
    transport->SetCloseCb(nullptr);
    transport->SetErrorCb(nullptr);
    transport->SetWriteProgressCb(nullptr);
    transport->SetCompletionCb(nullptr);
    transport->SetConnectCompleteCallback(nullptr);
    transport->SetHandshakeCompleteCallback(nullptr);
    transport->SetDeadlineTimeoutCb(nullptr);
}

void UpstreamH2Connection::DestroyOnDispatcher() {
    if (transferred_) return;
    if (destroyed_on_dispatcher_.load(std::memory_order_acquire)) return;

    // Step 1: alive flip — any in-flight dual-token capture observes
    // !alive on its next acquire-load and short-circuits.
    if (conn_alive_) {
        conn_alive_->store(false, std::memory_order_release);
    }

    // Step 2: null every transport callback the H2 session installed.
    auto t = transport_ ? transport_->GetTransport() : nullptr;
    ClearH2TransportCallbacks(t.get());

    // Step 3: remove any deadline-timer registration for this fd so
    // a late timer fire cannot fan out to the dying session. The
    // *IfMatch variant guards against fd-reuse — a different conn
    // sharing the recycled fd must not have its timer dropped. Skips
    // cleanly if partition_ or dispatcher is null (e.g. dtor path
    // after partition teardown): the transport's own teardown still
    // closes the fd which removes it from the timer wheel.
    if (partition_ && t) {
        if (auto dispatcher = partition_->dispatcher()) {
            dispatcher->RemoveTimerConnectionIfMatch(t->fd(), t);
        }
    }

    // Tear down the nghttp2 session BEFORE step 4-5 so a synchronous
    // terminate / FlushSend cannot land on a transport that's already
    // observed CLOSING. Sinks are nulled defensively to prevent any
    // OnError fan-out from reentering the partition mid-teardown.
    //
    // Skip terminate_session + FlushSend when the peer already sent
    // GOAWAY — emitting our own GOAWAY back is pure wasted work on a
    // transport that's about to be MarkClosing'd and torn down; the
    // frame would push onto a soon-dead transport's send buffer with
    // no chance to reach the wire. nghttp2_session_del still runs
    // unconditionally to free the session struct.
    if (session_) {
        MarkDead();
        FailAllStreams(ProxyTransaction::RESULT_UPSTREAM_DISCONNECT,
                       "h2 session destroyed");
        if (!goaway_seen_) {
            nghttp2_session_terminate_session(session_, NGHTTP2_NO_ERROR);
            FlushSend();
        }
        nghttp2_session_del(session_);
        session_ = nullptr;
    }

    // Step 4: poison the transport so ReturnConnection routes through
    // DestroyConnection (transport teardown + outstanding_conns_
    // decrement) instead of the idle-pool return path.
    if (transport_) transport_->MarkClosing();

    // Step 5: drop the donated lease. ~UpstreamLease fires
    // partition_->ReturnConnection(transport_), which observes the
    // poisoned CLOSING state and runs the eviction path.
    if (lease_) lease_.reset();

    // Step 6: gate the dtor's safety net so the eventual unique_ptr
    // drop is a no-op.
    destroyed_on_dispatcher_.store(true, std::memory_order_release);
}

UpstreamH2Connection::~UpstreamH2Connection() {
    // Adoption hand-off already consumed the transport — the H1
    // adoption owns the pool accounting now.
    if (transferred_) return;
    // DestroyOnDispatcher already ran the polite teardown.
    if (destroyed_on_dispatcher_.load(std::memory_order_acquire)) return;

    // Safety-net path: dropped without explicit teardown (unit tests,
    // future evict-replace path). Mirror the 6-step ordering but
    // without the partition-thread DCHECK — the dtor may run from any
    // thread when the unique_ptr is dropped, and the callback-null /
    // lease-reset operations are memory-only and thread-safe.
    if (conn_alive_) {
        conn_alive_->store(false, std::memory_order_release);
    }
    auto t = transport_ ? transport_->GetTransport() : nullptr;
    ClearH2TransportCallbacks(t.get());
    if (session_) {
        MarkDead();
        FailAllStreams(ProxyTransaction::RESULT_UPSTREAM_DISCONNECT,
                       "h2 session destroyed");
        // Skip the GOAWAY emit when the peer already GOAWAY'd — same
        // wasted-work elision as DestroyOnDispatcher.
        if (!goaway_seen_) {
            nghttp2_session_terminate_session(session_, NGHTTP2_NO_ERROR);
            FlushSend();
        }
        nghttp2_session_del(session_);
        session_ = nullptr;
    }
    // Poison the transport so the eventual ~UpstreamLease lease_
    // (member destruct order) routes ReturnConnection through
    // DestroyConnection instead of returning a transport that just
    // received a GOAWAY frame to the H1 idle pool.
    if (transport_) transport_->MarkClosing();
}

bool UpstreamH2Connection::Init() {
    if (session_) return true;

    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        logging::Get()->error("UpstreamH2Connection: callbacks_new failed");
        return false;
    }
    // No send_callback registered: FlushSend uses nghttp2_session_mem_send2
    // which returns the bytes directly. Registering one would make a
    // future maintainer assume the path is wired.
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &OnFrameRecvCallback);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &OnStreamCloseCallback);
    nghttp2_session_callbacks_set_on_header_callback(cbs, &OnHeaderCallback);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, &OnBeginHeadersCallback);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &OnDataChunkRecvCallback);
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs, &OnFrameSendCallback);

    int rv = nghttp2_session_client_new(&session_, cbs, this);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
        logging::Get()->error("UpstreamH2Connection: session_client_new failed rv={}", rv);
        session_ = nullptr;
        return false;
    }

    auto settings = UPSTREAM_H2_SETTINGS::BuildSettingsArray(*cfg_);
    rv = nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE,
                                  settings.data(), settings.size());
    if (rv != 0) {
        logging::Get()->error("UpstreamH2Connection: submit_settings failed rv={}", rv);
        nghttp2_session_del(session_);
        session_ = nullptr;
        return false;
    }
    return FlushSend();
}

ssize_t UpstreamH2Connection::HandleBytes(const char* data, size_t len) {
    if (!session_) return -1;
    last_activity_at_ = std::chrono::steady_clock::now();
    ssize_t consumed = 0;
    {
        ReceiveDataGuard g(in_receive_data_);
        consumed = nghttp2_session_mem_recv2(
            session_, reinterpret_cast<const uint8_t*>(data), len);
    }
    if (consumed < 0) {
        logging::Get()->warn(
            "UpstreamH2Connection: mem_recv2 failed rv={}", consumed);
        // Still drain deferred-erase + pending-destroy work even on a
        // recv failure — the recv chain may have queued pending_erase_
        // entries or moved conns to pending_destroy_h2_conns_ before
        // failing. Skipping these would orphan the deque walks until
        // partition teardown.
        RunDeferredEraseWalk();
        if (partition_) partition_->ReapPendingDestroyH2Conns();
        return consumed;
    }
    bool flush_ok = FlushSend();
    // Run the deque drains regardless of FlushSend result: a failed
    // flush still leaves any deferred-erase / pending-destroy work
    // queued by the just-completed recv chain. Orphaning these would
    // strand H2 sessions in pending_destroy_h2_conns_ until partition
    // teardown and leak the matching pending_h2_replacement_targets_
    // entries, starving queued waiters.
    RunDeferredEraseWalk();
    if (partition_) partition_->ReapPendingDestroyH2Conns();
    if (!flush_ok) return -1;
    return consumed;
}

bool UpstreamH2Connection::FlushSend() {
    if (!session_) return false;
    while (nghttp2_session_want_write(session_)) {
        const uint8_t* buf = nullptr;
        ssize_t n = nghttp2_session_mem_send2(session_, &buf);
        if (n < 0) {
            logging::Get()->warn(
                "UpstreamH2Connection: mem_send2 failed rv={}", n);
            return false;
        }
        if (n == 0) break;
        if (transport_) {
            if (auto t = transport_->GetTransport()) {
                t->SendRaw(reinterpret_cast<const char*>(buf), n);
            }
        }
    }
    return true;
}

bool UpstreamH2Connection::SendPing(
    std::chrono::steady_clock::time_point now)
{
    if (!session_ || goaway_seen_) return false;
    if (pending_ping_at_.has_value()) return false;

    uint8_t opaque[8];
    uint64_t seq = ++ping_seq_;
    std::memcpy(opaque, &seq, sizeof(opaque));
    int rv = nghttp2_submit_ping(session_, NGHTTP2_FLAG_NONE, opaque);
    if (rv != 0) {
        logging::Get()->warn(
            "UpstreamH2Connection: submit_ping failed rv={}", rv);
        return false;
    }
    pending_ping_at_ = now;
    last_activity_at_ = now;
    return FlushSend();
}

bool UpstreamH2Connection::Tick(std::chrono::steady_clock::time_point now,
                                 int ping_idle_sec, int ping_timeout_sec,
                                 int goaway_drain_timeout_sec)
{
    if (!session_) return false;

    if (pending_ping_at_.has_value() && ping_timeout_sec > 0) {
        auto elapsed =
            std::chrono::duration_cast<std::chrono::seconds>(
                now - *pending_ping_at_).count();
        if (elapsed >= ping_timeout_sec) {
            logging::Get()->warn(
                "UpstreamH2Connection: PING timeout after {}s — closing",
                elapsed);
            return false;
        }
    }

    // GOAWAY drain bound. Once the peer has signaled GOAWAY and the
    // configured drain window has elapsed without every in-flight stream
    // completing, retire the connection so the partition slot can be
    // reclaimed. The reap walker still removes a fully-drained
    // (active_stream_count() == 0) GOAWAY'd session inline; this branch
    // catches the stuck case the walker can never observe.
    if (goaway_seen_ && goaway_drain_timeout_sec > 0 && !streams_.empty()) {
        auto elapsed =
            std::chrono::duration_cast<std::chrono::seconds>(
                now - goaway_seen_at_).count();
        if (elapsed >= goaway_drain_timeout_sec) {
            logging::Get()->warn(
                "UpstreamH2Connection: GOAWAY drain timeout after {}s with "
                "{} stream(s) still active — closing",
                elapsed, streams_.size());
            return false;
        }
    }

    if (!pending_ping_at_.has_value() && ping_idle_sec > 0 && !goaway_seen_) {
        auto idle =
            std::chrono::duration_cast<std::chrono::seconds>(
                now - last_activity_at_).count();
        if (idle >= ping_idle_sec) {
            SendPing(now);
        }
    }
    return true;
}

void UpstreamH2Connection::OnPingAck() {
    pending_ping_at_.reset();
    last_activity_at_ = std::chrono::steady_clock::now();
}

void UpstreamH2Connection::OnGoawayReceived(int32_t last_stream_id) {
    // Defense-in-depth: if the transport was donated to AdoptAsH1Connection
    // (transferred_ flag), a late GOAWAY frame arriving on the recv path
    // would otherwise drive MoveConnToPendingDestroy on a session whose
    // transport is now owned by the H1 idle pool. Today the H2 session is
    // already torn down before adoption completes, but a future refactor
    // could reopen this UAF surface.
    if (transferred_) return;
    auto now = std::chrono::steady_clock::now();
    // Set goaway_seen_=true BEFORE the fan-out below: a sink's OnError
    // closure can synchronously call back into TryDispatchExistingH2Session
    // / IsUsable() — both check goaway_seen_ and reject this connection,
    // which is required to prevent the same-conn from being reselected
    // and a fresh stream submitted onto a session that's already
    // draining. Reordering the assignment after fan-out would silently
    // break the guarantee.
    goaway_seen_ = true;
    goaway_last_stream_id_ = last_stream_id;
    goaway_seen_at_ = now;
    last_activity_at_ = now;
    // SendPing returns false when goaway_seen_, so no NEW PINGs fire
    // after this point. But an outstanding PING (sent before GOAWAY)
    // would still let Tick evict at min(ping_timeout_sec,
    // goaway_drain_timeout_sec) instead of the documented bound of
    // goaway_drain_timeout_sec. Clearing pending_ping_at_ keeps the
    // drain window honest — a peer mid-shutdown is unlikely to PONG,
    // and a missed PONG ACK after GOAWAY is uninteresting anyway.
    pending_ping_at_.reset();

    // RFC 9113 §6.8: streams whose id > last_stream_id were not processed
    // by the peer and MUST be safe to retry on a fresh connection. Fail
    // them now with a retryable error so the proxy retry policy kicks
    // in immediately instead of waiting for transport close or the
    // per-attempt response timeout. Streams with id <= last_stream_id
    // continue draining naturally.
    std::vector<int32_t> to_fail;
    to_fail.reserve(streams_.size());
    for (auto& kv : streams_) {
        if (kv.first > last_stream_id) to_fail.push_back(kv.first);
    }
    // Fail in ascending stream_id order (= oldest first). streams_ is
    // unordered_map so the iteration above produces an unspecified order;
    // sorting gives deterministic fan-out so a sink's reentrant
    // ResetStream can reliably detach a later-numbered sibling before its
    // turn comes — matches the per-stream lifecycle invariant the
    // sink-detach race depends on.
    std::sort(to_fail.begin(), to_fail.end());
    for (int32_t sid : to_fail) {
        auto it = streams_.find(sid);
        if (it == streams_.end()) continue;
        auto stream = it->second;
        if (stream) {
            stream->peer_already_closed_ = true;
            if (!stream->pending_erase_) {
                stream->pending_erase_ = true;
                pending_erase_streams_.push_back(sid);
            }
        }
        if (stream && stream->sink) {
            // Detach before OnError — see UPSTREAM_PROXY.md "Sink ptr
            // stale across RST_STREAM → OnStreamClose race".
            // Local keepalive — the destruction-chain via
            // pending_erase_=true → walker → ~UpstreamH2Stream releases
            // streaming_abort_callback eventually; this local holds a
            // separate strong ref through the synchronous OnError call.
            auto keepalive = stream->streaming_abort_callback;  // NOLINT
            auto* sink = stream->sink;
            stream->sink = nullptr;
            sink->OnError(
                ProxyTransaction::RESULT_GOAWAY_UNPROCESSED,
                "h2 stream above GOAWAY last_stream_id — peer did not process");
            // keepalive destructs at end of for-loop iteration.
        }
    }

    // GOAWAY-idle replacement: trigger when no surviving stream has
    // id ≤ last_stream_id. Count post-fan-out so sink-reentrant
    // ResetStream / SubmitRequest mutations to streams_ are observed.
    size_t survivors_below = 0;
    for (auto& kv : streams_) {
        if (kv.first <= last_stream_id && kv.second &&
            !kv.second->pending_erase_) {
            ++survivors_below;
        }
    }
    if (survivors_below == 0 && partition_ && transport_) {
        // h2_table_ keys on service_name(), not transport upstream_host
        // (logging literal).
        partition_->MoveConnToPendingDestroy(this);
        // Reentrancy invariant: this runs INSIDE the mem_recv2 callback
        // frame. StartH2ReplacementConnect synchronously enters
        // OpenNewH2Connection which installs connect/handshake/close
        // callbacks on the new transport. Those callbacks MUST NOT
        // fire synchronously inside this call stack — they capture
        // `this` (the partition) and a sync close-cb would walk
        // wait_queue_ while HandleBytes may still be iterating. Today
        // they're dispatcher-scheduled (one loop turn away) so the
        // invariant holds. Future maintainers wiring synchronous
        // close-cb paths in OpenNewH2Connection MUST defer via
        // EnQueue to preserve this.
        partition_->StartH2ReplacementConnect(
            partition_->service_name(), transport_->upstream_port());
    }
}

void UpstreamH2Connection::OnStreamClose(int32_t stream_id,
                                         uint32_t error_code) {
    auto it = streams_.find(stream_id);
    if (it != streams_.end()) {
        auto stream = it->second;
        // pending_erase_ is the "terminal dispatch already done" signal:
        // another path (OnGoawayReceived above-last fan-out, SubmitRequest
        // rollback, etc.) already fired the sink terminal; nghttp2's later
        // stream-close notification is informational and must not
        // double-dispatch.
        if (stream && stream->pending_erase_) return;
        if (stream) {
            stream->peer_already_closed_ = true;
            stream->pending_erase_ = true;
            pending_erase_streams_.push_back(stream_id);
        }
        if (stream && stream->sink) {
            using Framing = UPSTREAM_CALLBACKS_NAMESPACE::UpstreamResponseHead::Framing;
            if (error_code == NGHTTP2_NO_ERROR) {
                // Content-Length short-read: peer ended the stream cleanly
                // but delivered fewer bytes than declared. Surface a
                // truncation error in place of the OnComplete dispatch so
                // downstream consumers see RESULT_TRUNCATED_RESPONSE rather
                // than a successful response with a short body.
                //
                // In production this branch is also a defense-in-depth
                // backstop: nghttp2's HTTP messaging enforcement
                // (default-on) intercepts CL/NO_BODY violations and
                // delivers them via the non-NO_ERROR fan-out above
                // (OnDataChunkRecvCallback's Step 1.5 is a parallel
                // backstop for the same enforcement-disabled future).
                // The active value of THIS branch is the silent-short-
                // close case where the peer respects framing on the wire
                // but lies about Content-Length — neither nghttp2 nor
                // Step 1.5 can detect that until the clean END_STREAM
                // arrives short.
                // Local keepalive — guards both OnError and
                // OnComplete; if mid-call Cleanup → ResetStream → DetachSink
                // clears streaming_abort_callback, this local keeps the
                // strong ref alive until the enclosing scope exits.
                auto keepalive = stream->streaming_abort_callback;  // NOLINT
                if (stream->response_head.framing == Framing::CONTENT_LENGTH &&
                    stream->response_head.expected_length >= 0 &&
                    stream->body_bytes_received <
                        stream->response_head.expected_length) {
                    stream->sink->OnError(
                        ProxyTransaction::RESULT_TRUNCATED_RESPONSE,
                        "Content-Length short read");
                } else {
                    stream->sink->OnComplete();
                }
            } else if (error_code == NGHTTP2_HTTP_1_1_REQUIRED) {
                // RFC 9113 §13 (error code 0xd): peer indicates THIS
                // request must be retried over HTTP/1.1. Retrying on H2
                // will fail again — under prefer=always there is no H1
                // fallback, and even under prefer=auto a fresh H2 session
                // may hit the same response-side rejection. Two actions:
                //   1. Mark the H2 connection dead so future
                //      AcquireH2Connection callers skip it (a fresh
                //      transport will renegotiate ALPN; under
                //      prefer=auto an h1-only peer would land on H1).
                //   2. Surface RESULT_PARSE_ERROR (terminal, 502) to
                //      bypass ProxyTransaction::OnError's H2 retry
                //      escape hatch (which only fires for
                //      UPSTREAM_DISCONNECT). Without #2, the retry
                //      budget would burn looping against an H2 session
                //      that fundamentally rejects this request shape.
                MarkDead();
                // Local keepalive — guards the OnError call.
                auto keepalive = stream->streaming_abort_callback;  // NOLINT
                stream->sink->OnError(
                    ProxyTransaction::RESULT_PARSE_ERROR,
                    "h2 peer sent HTTP_1_1_REQUIRED — set "
                    "upstream http2.prefer=never or reconfigure "
                    "upstream H2 routing");
            } else {
                // Streaming-side abort takes precedence over peer-error
                // classification. StoredAbort was set by
                // StreamingDataSourceReadCallback's ABORTED branch.
                if (stream->streaming_abort_pending) {
                    const int code = stream->streaming_abort_code;
                    std::string msg = std::move(stream->streaming_abort_message);
                    const bool breaker_neutral              = stream->streaming_abort_breaker_neutral;
                    auto deferred_cb                        = std::move(stream->streaming_abort_callback);
                    stream->streaming_abort_pending         = false;
                    stream->streaming_abort_breaker_neutral = false;
                    auto* raw_sink                          = stream->sink;
                    stream->sink                            = nullptr;
                    // Stage the stream for erase BEFORE dispatching the
                    // terminal error. Other error-dispatch paths in this
                    // function set pending_erase_ + push to
                    // pending_erase_streams_ (e.g. line ~760); without
                    // this, active_streams_ stays elevated until the
                    // walker actually runs and a fast retry can race the
                    // walker, observing a still-full cap. Idempotent —
                    // RunDeferredEraseWalk only erases entries it finds
                    // in the deque.
                    stream->pending_erase_ = true;
                    pending_erase_streams_.push_back(stream_id);
                    // Reach the dispatcher via transport → ConnectionHandler.
                    auto alive = alive_token();
                    auto* uc = transport_;
                    Dispatcher* d = nullptr;
                    if (uc) {
                        if (auto t = uc->GetTransport()) {
                            d = t->GetDispatcher();
                        }
                    }
                    // Defer when we have a self-contained callback AND a live
                    // dispatcher. deferred_cb is non-empty iff the sink
                    // overrode MakeDeferredErrorCallback (ProxyTransaction
                    // does); it captures a strong shared_ptr<ProxyTransaction>
                    // internally so no alive-token gate is needed inside the
                    // lambda. Empty deferred_cb (legacy/test sinks) falls
                    // through to synchronous dispatch — safe because those
                    // sinks are typically stack-owned for the entire stream
                    // lifetime.
                    if (deferred_cb && d) {
                        d->EnQueue(
                            [cb = std::move(deferred_cb),
                             code, msg = std::move(msg),
                             breaker_neutral]() mutable {
                                cb(code, msg, breaker_neutral);
                                // cb destructs here, releasing the captured
                                // strong shared_ptr<ProxyTransaction>.
                            });
                    } else if (raw_sink) {
                        // Synchronous fallback for legacy/test sinks. Production
                        // sinks always route through the deferred channel above.
                        if (breaker_neutral) {
                            logging::Get()->warn(
                                "H2 sync-fallback OnError: breaker_neutral=true "
                                "dropped (non-ProxyTransaction sink) stream={} "
                                "code={} msg={}",
                                stream_id, code, msg);
                        }
                        raw_sink->OnError(code, msg);
                    } else {
                        // Both channels empty: DetachSink's preserve-callback
                        // gate should have prevented this. If it ever fires
                        // (future contributor bypassing the gate), surface
                        // the silent drop instead of leaking the txn until
                        // response timeout — operators can correlate with
                        // the txn's pending state via the stream_id.
                        logging::Get()->error(
                            "H2 streaming abort terminal error dropped: "
                            "stream={} code={} msg={} — both deferred_cb "
                            "and raw_sink cleared before OnStreamClose ran",
                            stream_id, code, msg);
                    }
                    // Enqueue a RunDeferredEraseWalk to drain the
                    // pending_erase entry promptly so active_streams_
                    // returns to 0 quickly (avoids ~1s slot-hold under
                    // tight pool.max_connections=1).
                    if (d) {
                        d->EnQueue(
                            [self = this, alive]() {
                                if (!alive ||
                                    !alive->load(std::memory_order_acquire))
                                    return;
                                self->RunDeferredEraseWalk();
                            });
                    }
                    last_activity_at_ = std::chrono::steady_clock::now();
                    return;
                }
                // Translate the H2 stream error to a proxy RESULT_* code.
                // Without this translation the raw nghttp2 code (positive
                // int) falls through ProxyTransaction::MakeErrorResponse's
                // RESULT_* allowlist to InternalError() — surfacing a 500
                // for what is fundamentally an upstream/transport failure.
                //
                // GOAWAY-drained classification: if the peer has sent
                // GOAWAY and this stream's id is ≤ last_stream_id (i.e.,
                // the stream survived OnGoawayReceived's above-last
                // fan-out and was draining naturally), classify the
                // late-error as RESULT_GOAWAY_MAYBE_PROCESSED — RFC 9113
                // §6.8 says the peer MAY have processed it. The retry
                // path is identical to UPSTREAM_DISCONNECT shape-wise,
                // but breaker-neutral so ordinary peer drain doesn't
                // count as upstream health failure (a peer rolling
                // sessions for deploy / idle-timeout / scaling is not
                // an upstream-health signal). REFUSED_STREAM specifically
                // is "peer didn't process" — promote to UNPROCESSED for
                // zero-delay retry classification.
                int classified = ProxyTransaction::RESULT_UPSTREAM_DISCONNECT;
                const char* reason_label = "h2 stream closed with error";
                const char* classification_label = "UPSTREAM_DISCONNECT";
                if (error_code == NGHTTP2_REFUSED_STREAM) {
                    classified = ProxyTransaction::RESULT_GOAWAY_UNPROCESSED;
                    reason_label = "h2 stream refused — peer did not process";
                    classification_label = "GOAWAY_UNPROCESSED";
                } else if (goaway_seen_ &&
                           stream_id <= goaway_last_stream_id_) {
                    classified =
                        ProxyTransaction::RESULT_GOAWAY_MAYBE_PROCESSED;
                    reason_label = "h2 stream closed mid-drain after "
                                   "GOAWAY — peer may have processed";
                    classification_label = "GOAWAY_MAYBE_PROCESSED";
                }
                // Per-branch trace so operators can correlate retry
                // classification with stream lifecycle from logs alone.
                logging::Get()->info(
                    "H2 stream close classified={} stream={} code={} "
                    "goaway_seen={} goaway_last={}",
                    classification_label, stream_id, error_code,
                    goaway_seen_, goaway_last_stream_id_);
                // Local keepalive — holds the captured strong
                // shared_ptr<ProxyTransaction> through OnError; prevents
                // mid-call ~ProxyTransaction from UAF on return.
                auto keepalive = stream->streaming_abort_callback;  // NOLINT
                stream->sink->OnError(
                    classified,
                    std::string(reason_label) + " code=" +
                        std::to_string(error_code));
            }
        }
    }
    last_activity_at_ = std::chrono::steady_clock::now();
}

void UpstreamH2Connection::OnHeadersComplete(int32_t stream_id,
                                              bool end_stream) {
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) return;
    auto& stream = it->second;
    if (!stream || stream->head_dispatched || !stream->sink) return;
    stream->head_dispatched = true;

    // H2 connections are multiplexed — the transport is never returned to
    // the H1 idle pool, so keep_alive=true prevents poison_connection_
    // from flipping gratuitously on every successful H2 response.
    stream->response_head.keep_alive = true;

    // Map H2 framing to UpstreamResponseHead::Framing. H2 streams are
    // always either NO_BODY (END_STREAM on HEADERS frame) or
    // CHUNKED-equivalent; check for Content-Length to prefer exact framing.
    using Framing = UPSTREAM_CALLBACKS_NAMESPACE::UpstreamResponseHead::Framing;
    // Parse Content-Length regardless of end_stream so the HEADERS-only
    // short-read case (end_stream on HEADERS with CL > 0) can be
    // classified as CONTENT_LENGTH and detected by OnStreamClose's CL
    // short-read check.
    int64_t cl = -1;
    for (const auto& [nm, val] : stream->response_head.headers) {
        if (nm == "content-length") {
            // from_chars: strict full-string consume; std::stoll
            // skips leading whitespace and would accept "  42".
            cl = -1;
            const char* end = val.data() + val.size();
            int64_t parsed = 0;
            auto [ptr, ec] = std::from_chars(val.data(), end, parsed);
            if (ec == std::errc() && ptr == end && parsed >= 0) {
                cl = parsed;
            }
            if (cl > static_cast<int64_t>(
                    UpstreamHttpCodec::MAX_RESPONSE_BODY_SIZE)) {
                logging::Get()->warn(
                    "UpstreamH2Connection: content-length {} exceeds cap "
                    "{} on stream {}; treating as chunked",
                    val,
                    UpstreamHttpCodec::MAX_RESPONSE_BODY_SIZE,
                    stream_id);
                cl = -1;
            }
            break;
        }
    }

    const bool bodyless_status =
        (stream->response_head.status_code == HttpStatus::NO_CONTENT ||
         stream->response_head.status_code == HttpStatus::NOT_MODIFIED ||
         stream->request_method == "HEAD");

    if (bodyless_status) {
        // RFC 9110 §15.4 / §15.4.5 / §9.3.2: 204 / 304 / HEAD responses
        // MUST NOT carry a body. Content-Length on these is allowed
        // as informational (RFC 9110 §9.3.2 specifically permits CL on
        // HEAD to advertise the equivalent-GET body size) and does NOT
        // trigger a short-read check. Classify as NO_BODY so Step 1.5
        // in OnDataChunkRecvCallback rejects any subsequent body bytes
        // from a misbehaving peer with RESULT_TRUNCATED_RESPONSE.
        stream->response_head.framing = Framing::NO_BODY;
    } else if (end_stream) {
        // END_STREAM on HEADERS with a non-bodyless status. If CL > 0
        // was declared, peer promised N body bytes and delivered zero
        // — that's a framing violation. Classify as CONTENT_LENGTH
        // with expected_length=cl so OnStreamClose's existing CL
        // short-read check fires RESULT_TRUNCATED_RESPONSE (defense
        // in depth — nghttp2's HTTP messaging enforcement normally
        // catches this first via the non-NO_ERROR fan-out, but the
        // backstop covers the no-messaging-enforcement future).
        // CL == 0 or absent CL → legitimate empty-body response,
        // classify as NO_BODY.
        if (cl > 0) {
            stream->response_head.framing = Framing::CONTENT_LENGTH;
            stream->response_head.expected_length = cl;
        } else {
            stream->response_head.framing = Framing::NO_BODY;
        }
    } else if (cl >= 0) {
        stream->response_head.framing = Framing::CONTENT_LENGTH;
        stream->response_head.expected_length = cl;
    } else {
        stream->response_head.framing = Framing::CHUNKED;
    }

    // Local keepalive — holds strong ref through OnHeaders call;
    // if mid-call Cleanup → ResetStream → DetachSink clears the callback
    // field, this local prevents ~ProxyTransaction inside the call.
    auto keepalive = stream->streaming_abort_callback;  // NOLINT
    if (!stream->sink->OnHeaders(stream->response_head)) {
        // Sink rejected the response head (e.g. client disconnect during
        // commit). Cancel the stream — same semantic as H1 returning
        // false from the headers_complete callback.
        ResetStream(stream_id);
    }
}

void UpstreamH2Connection::OnTrailersComplete(int32_t stream_id) {
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) return;
    auto& stream = it->second;
    if (!stream || !stream->sink) return;
    // Elide an empty trailers HEADERS block (legal per RFC 9113 §8.1):
    // sinks observe stream completion via OnComplete (driven by
    // OnStreamClose), so dispatching a zero-pair OnTrailers here would
    // be a no-op for every existing sink.
    if (stream->trailers.empty()) return;
    // Local keepalive — holds strong ref through OnTrailers call.
    auto keepalive = stream->streaming_abort_callback;  // NOLINT
    stream->sink->OnTrailers(stream->trailers);
}

UpstreamH2Stream* UpstreamH2Connection::GetStream(int32_t stream_id) {
    auto it = streams_.find(stream_id);
    return it == streams_.end() ? nullptr : it->second.get();
}

void UpstreamH2Connection::BeginShutdownDrain(int deadline_ms) {
    if (shutdown_drain_active_) return;  // idempotent
    // Capture peer-GOAWAY state BEFORE we set goaway_seen_ ourselves.
    // The emit/flush below is skipped when the peer already sent GOAWAY:
    // queuing a second GOAWAY onto a transport about to be torn down is
    // wasted work (nghttp2 would happily enqueue it; we skip it instead,
    // mirroring DestroyOnDispatcher and ~UpstreamH2Connection).
    const bool peer_goaway_already = goaway_seen_;
    shutdown_drain_active_ = true;
    // Mark the session as no-longer-usable BEFORE any I/O. The same
    // goaway_seen_ field used by peer-emitted GOAWAY: setting it here
    // means IsUsable() returns false on the very next selection call
    // (saturation routing / FindUsable / SubmitRequest) so no new
    // stream is admitted onto a session we are about to GOAWAY.
    // goaway_seen_at_ is set for Tick's independent drain-timeout
    // consultation; the per-session shutdown deadline below is a
    // distinct safety net specific to the shutdown path.
    const auto now = std::chrono::steady_clock::now();
    if (!goaway_seen_) {
        goaway_seen_ = true;
        goaway_seen_at_ = now;
    }
    shutdown_drain_deadline_ = now + std::chrono::milliseconds(deadline_ms);

    // Emit a local GOAWAY(NO_ERROR) and push it onto the wire only when
    // the peer has not yet sent its own GOAWAY. The peer learns its
    // `last_stream_id` and can choose to terminate any in-flight streams
    // or finish them cleanly.
    if (session_ && !peer_goaway_already) {
        nghttp2_session_terminate_session(session_, NGHTTP2_NO_ERROR);
        if (!in_receive_data_) FlushSend();
    }
}

bool UpstreamH2Connection::IsShutdownDrainComplete(
        std::chrono::steady_clock::time_point now) const {
    if (dead_) return true;
    if (streams_.empty()) return true;
    if (shutdown_drain_active_ && now >= shutdown_drain_deadline_) return true;
    return false;
}

bool UpstreamH2Connection::IsUsable() const {
    if (dead_ || !session_ || goaway_seen_ || !cfg_) return false;
    const uint32_t cap = EffectiveMaxStreams();
    if (cap == 0) return false;
    return static_cast<uint32_t>(active_streams_) < cap;
}

uint32_t UpstreamH2Connection::EffectiveMaxStreams() const {
    if (!cfg_ || !session_) return 0;
    if (cfg_->max_concurrent_streams_pref == 0) return 0;
    uint32_t cap = cfg_->max_concurrent_streams_pref;
    uint32_t peer = nghttp2_session_get_remote_settings(
        session_, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
    if (peer > 0 && peer < cap) cap = peer;
    return cap;
}

void UpstreamH2Connection::MarkDead() {
    dead_ = true;
}

void UpstreamH2Connection::SetPartition(PoolPartition* partition) {
    partition_ = partition;
    partition_alive_ = partition ? partition->alive_token() : nullptr;
}

void UpstreamH2Connection::AdoptLease(UpstreamLease lease) {
    // Convert a per-request lease bump into long-lived H2 donation so
    // the drain predicate (which consults inflight_leases_ only) does
    // not stall observability flush on idle H2 sessions. Skip the swap
    // for empty leases (no bump to convert) and when partition_ has
    // not been wired yet (unit tests that construct sessions without
    // installing them into a partition).
    if (!lease.empty() && partition_ != nullptr && !lease.IsDonatedToH2()) {
        partition_->ConvertLeaseBumpToDonatedH2();
        lease.MarkDonatedToH2();
    }
    lease_ = std::move(lease);
}

void UpstreamH2Connection::FailAllStreams(int error_code,
                                          const std::string& reason) {
    if (streams_.empty()) {
        active_streams_ = 0;
        return;
    }
    auto streams = std::move(streams_);
    streams_.clear();
    active_streams_ = 0;
    // Drain queue entries for these streams are now stale — sinks are
    // about to be invoked via OnError and must not fire request-side
    // virtuals afterwards. Clear the whole queue: no other streams are
    // left to attribute drained bytes to.
    drain_queue_.clear();
    bytes_in_drain_queue_ = 0;
    // Stream ids in the deferred-erase queue are now stale.
    pending_erase_streams_.clear();
    for (auto& kv : streams) {
        if (kv.second && kv.second->sink) {
            // Local keepalive — holds strong ref through OnError;
            // the local `streams` map destructs at scope-exit, releasing each
            // UpstreamH2Stream (and its streaming_abort_callback) AFTER the
            // loop — redundant for the ~UpstreamH2Stream release path but
            // necessary for the mid-OnError Cleanup → ResetStream reentrant
            // path (which calls DetachSink → clears the field synchronously).
            auto keepalive = kv.second->streaming_abort_callback;  // NOLINT
            kv.second->sink->OnError(error_code, reason);
        }
    }
}

void UpstreamH2Connection::ResetStream(int32_t stream_id) {
    if (!session_) return;
    // dead_ guard: during dtor teardown, MarkDead runs before
    // FailAllStreams fan-out; if any sink's OnError closure reentrantly
    // calls ResetStream, the submit below would warn-spam against an
    // about-to-be-freed session.
    if (dead_) return;
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) return;
    if (it->second &&
        (it->second->pending_erase_ || it->second->peer_already_closed_)) {
        // The stream is already terminal from nghttp2's point of view
        // (for example Cleanup re-entered from OnStreamClose). Detach the
        // sink so the transaction can complete safely, but do not submit an
        // invalid RST_STREAM against a closed stream.
        DetachSink(stream_id);
        DropDrainEntriesForStream(stream_id);
        return;
    }
    // Detach the sink before submitting RST_STREAM so the eventual
    // OnStreamClose does not fire OnError on a transaction that has
    // already moved on (e.g. a retry in progress). The drain-queue
    // sweep removes any not-yet-fired progress/submitted entries for
    // this stream so they don't later dispatch to the nulled sink.
    DetachSink(stream_id);
    DropDrainEntriesForStream(stream_id);
    int rv = nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, stream_id, NGHTTP2_CANCEL);

    if (rv != 0) {
        logging::Get()->warn(
            "UpstreamH2Connection: submit_rst_stream sid={} rv={}",
            stream_id, rv);
    }
    if (!in_receive_data_) FlushSend();
}

void UpstreamH2Connection::DetachSink(int32_t stream_id) {
    auto it = streams_.find(stream_id);
    if (it == streams_.end() || !it->second) return;
    it->second->sink = nullptr;
    // Symmetric clear: detaching the sink also releases the per-stream txn
    // keepalive (streaming_abort_callback). The mid-callback UAF this would
    // otherwise cause is prevented by the local-keepalive guard at every
    // raw-sink dispatch site.
    //
    // EXCEPTION: when StreamingDataSourceReadCallback's ABORTED branch has
    // already stored a terminal classification (streaming_abort_pending),
    // the callback is the ONLY surviving channel that delivers OnError to
    // the txn. A concurrent peer DATA frame whose sink->OnBodyChunk returns
    // false will call ResetStream → DetachSink in the same recv batch; if we
    // cleared the callback here, OnStreamClose's streaming_abort branch
    // would find both deferred_cb and raw_sink null and silently drop the
    // terminal error — txn hangs until response timeout. Preserve the
    // callback so OnStreamClose can still dispatch.
    if (!it->second->streaming_abort_pending) {
        it->second->streaming_abort_callback = {};
    }
    if (it->second->peer_already_closed_ && !it->second->pending_erase_) {
        it->second->pending_erase_ = true;
        pending_erase_streams_.push_back(stream_id);
    }
}

void UpstreamH2Connection::RunDeferredEraseWalk() {
    bool slot_freed = false;
    while (!pending_erase_streams_.empty()) {
        int32_t sid = pending_erase_streams_.front();
        pending_erase_streams_.pop_front();
        auto it = streams_.find(sid);
        if (it == streams_.end()) continue;
        if (!it->second || !it->second->pending_erase_) continue;
        streams_.erase(it);
        if (active_streams_ <= 0) {
            logging::Get()->warn(
                "UpstreamH2Connection: active_streams_ underflow on "
                "sid={} — invariant violated", sid);
        } else {
            --active_streams_;
            slot_freed = true;
        }
    }
    // Wake H2_STREAM_SLOT waiters when a slot frees. TODO: no enqueuer
    // in production yet (waits on ProxyTransaction → UpstreamLease
    // h2_lease_ migration).
    if (slot_freed && partition_ && transport_ && !dead_ && !goaway_seen_) {
        partition_->DrainH2StreamWaitersForHost(
            partition_->service_name(), transport_->upstream_port());
        // ANY-kind waiters (TotalCount-cap dedup) can multiplex onto the
        // freshly-vacated slot via the empty-lease fast path.
        partition_->DrainAnyWaitersForFastH2();
    }
}

void UpstreamH2Connection::EnqueueFrameForDrain(int32_t stream_id,
                                                size_t bytes,
                                                bool is_data_frame,
                                                bool is_end_stream,
                                                bool is_control) {
    drain_queue_.push_back(
        PendingFrameDrain{stream_id, bytes, is_data_frame, is_end_stream,
                          is_control});
    bytes_in_drain_queue_ += bytes;
}

void UpstreamH2Connection::FireSinkForDrainEntry(const PendingFrameDrain& entry) {
    // Control frames are tracked for byte accounting only — never
    // dispatch sink virtuals for them (no stream to look up; the
    // sentinel stream_id is meaningless).
    if (entry.is_control) return;
    // Stream may have been reset between serialization and drain — the
    // sink is nulled by ResetStream / FailAllStreams in that case, so
    // a stale lookup short-circuits here.
    auto it = streams_.find(entry.stream_id);
    if (it == streams_.end() || !it->second || !it->second->sink) return;
    // Local keepalive — holds strong ref through the sink virtual call;
    // if mid-call Cleanup → ResetStream → DetachSink clears
    // streaming_abort_callback, this local prevents ~ProxyTransaction inside.
    auto keepalive = it->second->streaming_abort_callback;  // NOLINT
    if (entry.is_end_stream) {
        it->second->sink->OnRequestSubmitted();
    } else if (entry.is_data_frame) {
        it->second->sink->OnRequestBodyProgress(entry.bytes);
    }
}

void UpstreamH2Connection::DropDrainEntriesForStream(int32_t stream_id) {
    if (drain_queue_.empty()) return;
    // TOMBSTONE — do NOT erase. The reset stream's bytes are already
    // sitting in the shared transport buffer ahead of (or interleaved
    // with) sibling streams' bytes; erasing the entries and subtracting
    // their bytes would skew bytes_in_drain_queue_ vs transport's
    // `remaining` count, causing OnTransportWriteProgress's
    // `remaining >= bytes_in_drain_queue_` early-return to skip
    // attribution while the reset stream's leftover bytes drain. That
    // starves sibling streams' OnRequestBodyProgress / OnRequestSubmitted
    // until the reset stream's bytes fully clear — and if the reset
    // stream's transport-buffered tail stalls, sibling streams can hit
    // false send-stall timeouts. Convert the entries to is_control so
    // FireSinkForDrainEntry skips dispatch, but keep their bytes in the
    // FIFO sum so accounting stays byte-accurate to the wire.
    for (auto& e : drain_queue_) {
        if (!e.is_control && e.stream_id == stream_id) {
            e.is_control = true;
            e.is_data_frame = false;
            e.is_end_stream = false;
        }
    }
}

void UpstreamH2Connection::OnTransportWriteProgress(size_t remaining) {
    if (dead_) return;
    if (drain_queue_.empty()) return;
    // The transport buffer may contain bytes we did NOT push through
    // on_frame_send (e.g. the 24-byte HTTP/2 client connection preface
    // magic string at session start). When `remaining` exceeds our
    // tracked queue total, those untracked bytes are still draining
    // ahead of our first queued frame — leave the queue total alone
    // and wait. Updating bytes_in_drain_queue_ = remaining here would
    // inflate the tracked sum and over-attribute drained bytes to the
    // front entry on the next fire.
    if (remaining >= bytes_in_drain_queue_) return;
    size_t drained = bytes_in_drain_queue_ - remaining;
    bytes_in_drain_queue_ = remaining;
    while (drained > 0 && !drain_queue_.empty()) {
        PendingFrameDrain& front = drain_queue_.front();
        if (drained >= front.bytes) {
            drained -= front.bytes;
            PendingFrameDrain entry = front;
            drain_queue_.pop_front();
            // Fire AFTER pop so a sink callback that re-enters
            // (e.g., Cleanup → ResetStream → DropDrainEntriesForStream)
            // does not invalidate `front`.
            FireSinkForDrainEntry(entry);
        } else {
            // Partial drain: refresh the per-stream stall timestamp via
            // OnRequestBodyProgress regardless of END_STREAM. A single
            // DATA frame body or the trailing DATA frame of a multi-
            // frame upload would otherwise never see progress while
            // its bytes are actively leaving the socket — the stall
            // budget would expire mid-drain even though the wire is
            // healthy. OnRequestSubmitted is reserved for the
            // FULL-drain branch above, so firing progress here cannot
            // race the submitted dispatch. Control-frame entries
            // (is_control=true) skip dispatch via FireSinkForDrainEntry.
            const size_t partial_drained = drained;
            front.bytes -= drained;
            drained = 0;
            if (front.is_data_frame && !front.is_control) {
                PendingFrameDrain partial_entry{
                    front.stream_id, partial_drained, /*is_data=*/true,
                    /*is_end_stream=*/false, /*is_control=*/false};
                FireSinkForDrainEntry(partial_entry);
            }
        }
    }
}

void UpstreamH2Connection::OnTransportWriteComplete() {
    if (dead_) return;
    if (drain_queue_.empty()) {
        bytes_in_drain_queue_ = 0;
        return;
    }
    // Transport buffer is empty — every queued frame is on the wire.
    auto pending = std::move(drain_queue_);
    drain_queue_.clear();
    bytes_in_drain_queue_ = 0;
    for (auto& entry : pending) {
        FireSinkForDrainEntry(entry);
    }
}

namespace {

// Hop-by-hop and pseudo-header gate for outbound H2 requests. Reuses
// HeaderRewriter::IsHopByHopHeader for the RFC 7230 hop-by-hop set
// (which already includes connection / keep-alive / proxy-connection /
// te / transfer-encoding / upgrade / trailer / proxy-authenticate /
// proxy-authorization). Also strips Host because the H2 wire conveys
// it via :authority.
//
// content-length is NOT hop-by-hop (it is end-to-end per RFC 9110 §8.6).
// For BUFFERED submission, the body size is known at submit time and
// inbound CL invariably equals the captured body's size (the inbound
// layer would not have produced a buffered body of N bytes if CL said
// M); RFC 9113 §8.1.2.6 explicitly permits content-length on H2 requests
// for this case. Preserve it so upstreams that key admission on CL
// (e.g. early-reject on Content-Length > limit) get the information.
// For STREAMING submission, the inbound CL is unreliable — the actual
// emitted-body length is not known until END_STREAM and a mid-stream
// abort/truncation would leave a framing inconsistency. Strip in that
// path; END_STREAM is the only authoritative end-of-body signal.
bool IsForbiddenH2RequestHeader(const std::string& lower_name, bool streaming) {
    if (HeaderRewriter::IsHopByHopHeader(lower_name) ||
        lower_name == "host" ||
        lower_name == "expect") {
        return true;
    }
    if (streaming && lower_name == "content-length") return true;
    return false;
}

}  // namespace

int32_t UpstreamH2Connection::SubmitRequest(
    const std::string& method,
    const std::string& scheme,
    const std::string& authority,
    const std::string& path,
    const std::map<std::string, std::string>& headers,
    const std::string& body,
    UPSTREAM_CALLBACKS_NAMESPACE::UpstreamResponseSink* sink,
    bool client_te_trailers)
{
    if (!IsUsable()) return -1;

    // Secondary CONNECT-rejection gate. Primary gate lives in
    // ProxyTransaction::DispatchH2; this catches direct callers that
    // bypass it (unit tests / future code paths). Sink->OnError fires
    // here, so callers that also run their own rollback on a -1 return
    // must be idempotent on the error path.
    if (method == "CONNECT") {
        const std::string host = transport_ ? transport_->upstream_host()
                                            : std::string("?");
        logging::Get()->warn(
            "UpstreamH2Connection: rejecting CONNECT secondary gate "
            "(primary gate bypassed?) host={}", host);
        if (sink) {
            sink->OnError(
                ProxyTransaction::RESULT_H2_METHOD_NOT_SUPPORTED,
                "CONNECT not supported on H2 upstream");
        }
        return -1;
    }

    // Build lowercased header-name backing store FIRST so the nghttp2_nv
    // pointers we build next stay valid for the synchronous submit call.
    std::vector<std::string> lower_names;
    lower_names.reserve(headers.size());
    for (const auto& kv : headers) {
        std::string lower = kv.first;
        // RFC 9113 §8.2 mandates ASCII-lowercase header names. std::tolower
        // is locale-dependent (e.g. Turkish locale would lowercase 'I' to
        // 'ı', producing a non-ASCII byte sequence that nghttp2 rejects).
        // The explicit branch is locale-independent and faster.
        for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c | 0x20);
        }
        lower_names.push_back(std::move(lower));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(4 + headers.size());
    // Pointer-and-length API only: passing pseudo-header NAMES as const
    // std::string& would create per-call temporaries (the literal bytes
    // copied into a stack-local string), and the pointers we store into
    // `nva` would dangle after the statement ends. nghttp2_submit_request2
    // memcpy's the bytes synchronously below — but ASan sees the read of
    // freed-scope storage between push and submit (stack-use-after-scope).
    // String literals have static storage duration; passing them directly
    // sidesteps the issue, and value-side pointers come from caller-owned
    // std::string refs (method/scheme/authority/path/headers) that outlive
    // this function.
    auto push_nv = [&nva](const char* name, size_t namelen,
                          const char* value, size_t valuelen) {
        nghttp2_nv nv;
        nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name));
        nv.namelen = namelen;
        nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(value));
        nv.valuelen = valuelen;
        nv.flags = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    };

    push_nv(":method", 7, method.data(), method.size());
    push_nv(":scheme", 7, scheme.data(), scheme.size());
    push_nv(":authority", 10, authority.data(), authority.size());
    push_nv(":path", 5, path.data(), path.size());

    size_t i = 0;
    for (const auto& kv : headers) {
        const std::string& lower = lower_names[i++];
        if (IsForbiddenH2RequestHeader(lower, /*streaming=*/false)) continue;
        push_nv(lower.data(), lower.size(),
                kv.second.data(), kv.second.size());
    }

    // Re-emit te: trailers after the rewriter's strip pass. RFC 9113
    // §8.2.2 permits exactly this token; gRPC clients require it for
    // trailer support negotiation. Static literals have program-lifetime
    // storage, safe to reference for the synchronous submit call.
    if (client_te_trailers) {
        push_nv("te", 2, "trailers", 8);
    }

    auto stream = std::make_shared<UpstreamH2Stream>();
    stream->sink = sink;
    stream->request_method = method;

    nghttp2_data_provider2 provider = {};
    nghttp2_data_provider2* data_prd = nullptr;
    if (!body.empty()) {
        // body_source lifetime equals this streams_ entry; nghttp2 stops
        // invoking the read_callback once on_stream_close fires.
        // Body is COPIED into body_source rather than aliased: the caller
        // (ProxyTransaction) owns the original `request_body_` for retry
        // replay, and an alias would couple body_source's lifetime to a
        // ProxyTransaction member that may outlive the H2 stream (or, on
        // retry-then-detach, be moved out from under us). Same memory
        // profile as the H1 path during dispatch (txn copy + transport
        // buffer copy); H2 holds the body_source until nghttp2 has read
        // the full body, which can be slow with small per-stream windows.
        stream->body_source = std::make_unique<UpstreamH2BodySource>();
        stream->body_source->body = body;
        provider.source.ptr = stream->body_source.get();
        provider.read_callback = &H2BodyReadCallback;
        data_prd = &provider;
        // nghttp2_submit_request2 copies the provider2 into the session's
        // stream state — the stack-local provider is not referenced after
        // this call returns.
    }

    int32_t stream_id = nghttp2_submit_request2(
        session_, nullptr, nva.data(), nva.size(),
        data_prd, stream.get());
    if (stream_id < 0) {
        logging::Get()->warn(
            "UpstreamH2Connection: submit_request2 failed rv={}", stream_id);
        return -1;
    }

    stream->stream_id = stream_id;
    streams_[stream_id] = std::move(stream);
    ++active_streams_;
    last_activity_at_ = std::chrono::steady_clock::now();

    if (!in_receive_data_) {
        if (!FlushSend()) {
            // Session is in a bad state — detach the sink and erase the
            // stream so the eventual session-teardown OnStreamClose
            // can't fire OnError on a transaction that already moved on
            // to a fresh attempt with a new stream_id (the caller treats
            // -1 as CONNECT_FAILURE and retries). Mark the connection
            // dead so FindUsable evicts it instead of handing it to
            // another caller for SubmitRequest, which would also fail.
            auto it = streams_.find(stream_id);
            if (it != streams_.end() && it->second) {
                it->second->sink = nullptr;
                it->second->peer_already_closed_ = true;
                if (!it->second->pending_erase_) {
                    it->second->pending_erase_ = true;
                    pending_erase_streams_.push_back(stream_id);
                }
            }
            MarkDead();
            // Without this drain `active_streams_` stays >0 and IsExpired
            // never trips — the dead session pins its partition slot
            // until shutdown.
            RunDeferredEraseWalk();
            return -1;
        }
    }
    return stream_id;
}

int32_t UpstreamH2Connection::SubmitStreamingRequest(
    UPSTREAM_CALLBACKS_NAMESPACE::UpstreamResponseSink* sink,
    const std::string& method,
    const std::string& scheme,
    const std::string& authority,
    const std::string& path_with_query,
    const std::map<std::string, std::string>& rewritten_headers,
    bool client_te_trailers,
    std::shared_ptr<http::BodyStream> body_stream)
{
    if (!IsUsable()) return -1;

    // Build lowercased header-name backing store — must stay alive until
    // nghttp2_submit_request2 copies the bytes synchronously. ASCII-only
    // bitwise lowercasing (RFC 9113 §8.2); std::tolower is locale-dependent.
    std::vector<std::string> lower_names;
    lower_names.reserve(rewritten_headers.size());
    for (const auto& kv : rewritten_headers) {
        std::string lower = kv.first;
        for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c | 0x20);
        }
        lower_names.push_back(std::move(lower));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(4 + rewritten_headers.size() + (client_te_trailers ? 1 : 0));
    auto push_nv = [&nva](const char* name, size_t namelen,
                          const char* value, size_t valuelen) {
        nghttp2_nv nv;
        nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name));
        nv.namelen = namelen;
        nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(value));
        nv.valuelen = valuelen;
        nv.flags = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    };
    push_nv(":method", 7, method.data(), method.size());
    push_nv(":scheme", 7, scheme.data(), scheme.size());
    push_nv(":authority", 10, authority.data(), authority.size());
    push_nv(":path", 5, path_with_query.data(), path_with_query.size());
    size_t i = 0;
    for (const auto& kv : rewritten_headers) {
        const std::string& lower = lower_names[i++];
        // IsForbiddenH2RequestHeader (streaming=true) covers hop-by-hop
        // (TE, transfer-encoding, trailer, upgrade, etc.) plus host,
        // expect, and content-length. CL is stripped on the streaming
        // path because the emitted body length is not known at submit
        // time and a mid-stream abort/truncation would leave a framing
        // inconsistency. The H1 SendH1StreamingRequest_ path additionally
        // erases content-length / transfer-encoding / trailer from
        // rewritten_headers_ upstream of the codec; this gate enforces
        // the same invariant for the H2 streaming path without relying
        // on caller bookkeeping.
        if (IsForbiddenH2RequestHeader(lower, /*streaming=*/true)) continue;
        push_nv(lower.data(), lower.size(),
                kv.second.data(), kv.second.size());
    }
    if (client_te_trailers) {
        push_nv("te", 2, "trailers", 8);
    }

    // Three-shape decision from a single atomic snapshot. PureBodyless:
    // EOS already set + no trailers + no bytes queued — END_STREAM rides
    // the HEADERS frame. EmptyBodyWithTrailers and Bodied both use the
    // non-null-provider path (StreamingDataSourceReadCallback).
    const auto snap = body_stream->SnapshotForSubmit();

    const bool pure_bodyless =
        snap.eos && !snap.has_trailers && snap.bytes_queued == 0;

    auto stream = std::make_shared<UpstreamH2Stream>();
    stream->sink = sink;
    // CRITICAL: construct the per-stream txn keepalive + deferred terminal
    // callback at submit time while OnCheckoutReady's strong-self capture is
    // on the stack so sink->MakeDeferredErrorCallback() reaches
    // shared_from_this() safely. The WOULD_BLOCK-then-resume path re-enters
    // the ABORTED branch AFTER DispatchH2 returns — lazy construction there
    // would UAF on the raw sink pointer before shared_from_this() is reached.
    stream->streaming_abort_callback = sink->MakeDeferredErrorCallback();
    stream->request_method = method;
    stream->body_stream = std::move(body_stream);
    stream->headers_submitted_callback_fired_ = false;

    nghttp2_data_provider2 provider = {};
    nghttp2_data_provider2* data_prd = nullptr;
    if (!pure_bodyless) {
        provider.source.ptr = stream.get();
        provider.read_callback = &UpstreamH2Connection::StreamingDataSourceReadCallback;
        data_prd = &provider;
    }
    // pure_bodyless: data_prd stays nullptr → END_STREAM rides HEADERS frame.

    int32_t stream_id = nghttp2_submit_request2(
        session_, /*priority=*/nullptr,
        nva.data(), nva.size(),
        data_prd,
        /*stream_user_data=*/stream.get());
    if (stream_id < 0) {
        logging::Get()->warn(
            "UpstreamH2Connection: submit_request2 (streaming) failed rv={}",
            stream_id);
        return -1;
    }

    stream->stream_id = stream_id;
    if (pure_bodyless && stream->body_stream) {
        // Pure-bodyless: EOS already on the wire; close the BodyStream to
        // satisfy the sink contract (downstream OnResponseComplete chain).
        stream->body_stream->CloseEmpty();
    }

    streams_[stream_id] = std::move(stream);
    ++active_streams_;
    last_activity_at_ = std::chrono::steady_clock::now();

    if (!in_receive_data_) {
        if (!FlushSend()) {
            auto it = streams_.find(stream_id);
            if (it != streams_.end() && it->second) {
                it->second->sink = nullptr;
                // Clear the keepalive alongside the raw sink detach.
                // Without this, the txn would live until RunDeferredEraseWalk
                // erases the stream entry.
                it->second->streaming_abort_callback = {};
                it->second->peer_already_closed_ = true;
                if (!it->second->pending_erase_) {
                    it->second->pending_erase_ = true;
                    pending_erase_streams_.push_back(stream_id);
                }
            }
            MarkDead();
            RunDeferredEraseWalk();
            return -1;
        }
    }
    return stream_id;
}

ssize_t UpstreamH2Connection::StreamingDataSourceReadCallback(
    nghttp2_session* /*session*/, int32_t stream_id,
    uint8_t* buf, size_t length, uint32_t* data_flags,
    nghttp2_data_source* /*source*/, void* user_data)
{
    // user_data carries UpstreamH2Connection* (set by nghttp2 session
    // callbacks). Use streams_.find — NEVER operator[] (default-constructs
    // a phantom entry on stale-stream access, masking UAF as silent no-op).
    auto* self = static_cast<UpstreamH2Connection*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it == self->streams_.end() || !it->second) {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    auto& s = *it->second;
    if (!s.body_stream || !s.sink) {
        // Race: sink detached or body_stream cleared between submit and
        // callback fire (FlushSend-failure rollback, Cleanup, abort).
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }

    size_t bytes_read = 0;
    auto rc = s.body_stream->Read(
        reinterpret_cast<char*>(buf), length, &bytes_read);
    switch (rc) {
        case http::BodyStreamResult::OK: {
            if (bytes_read > 0) {
                // Local keepalive — guards the OnRequestBodySourceConsumed
                // call in case it re-enters Cleanup → ResetStream → DetachSink.
                auto keepalive = s.streaming_abort_callback;  // NOLINT
                s.sink->OnRequestBodySourceConsumed(bytes_read);
            }
            return static_cast<ssize_t>(bytes_read);
        }

        case http::BodyStreamResult::WOULD_BLOCK: {
            // WaitForData is one-shot — re-arm on every WOULD_BLOCK.
            // The SubmitStreamingRequest path does not install it; the
            // FIRST gap arms it HERE; each subsequent gap re-arms it.
            // Without re-arm, the SECOND gap in a streaming upload stalls
            // forever (producer Push wakes nobody).
            auto alive = self->alive_token();
            s.body_stream->WaitForData(
                [self, alive, stream_id]() {
                    if (!alive || !alive->load(std::memory_order_acquire))
                        return;
                    nghttp2_session_resume_data(self->session_, stream_id);
                    // Gate on in_receive_data_ so we never call FlushSend
                    // from inside a receive callback (HTTP_WS.md pitfall).
                    if (!self->in_receive_data_) self->FlushSend();
                });
            return NGHTTP2_ERR_DEFERRED;
        }

        case http::BodyStreamResult::END_OF_STREAM: {
            if (bytes_read > 0) {
                // Local keepalive — guards the OnRequestBodySourceConsumed
                // call in case it re-enters Cleanup → ResetStream → DetachSink.
                auto keepalive = s.streaming_abort_callback;  // NOLINT
                s.sink->OnRequestBodySourceConsumed(bytes_read);
            }
            const auto& trailers = s.body_stream->Trailers();
            if (trailers.empty()) {
                *data_flags = NGHTTP2_DATA_FLAG_EOF;
                return static_cast<ssize_t>(bytes_read);
            }
            // Submit trailers INSIDE the callback. SubmitTrailer MUST NOT
            // call FlushSend — the outer mem_send2 pass serializes the
            // trailer HEADERS frame naturally.
            auto status = self->SubmitTrailer(stream_id, trailers);
            switch (status) {
                case SubmitTrailerResult::OK:
                    *data_flags = NGHTTP2_DATA_FLAG_EOF |
                                  NGHTTP2_DATA_FLAG_NO_END_STREAM;
                    break;
                case SubmitTrailerResult::NoTrailersSubmitted:
                    *data_flags = NGHTTP2_DATA_FLAG_EOF;
                    break;
                case SubmitTrailerResult::NoSuchStream:
                case SubmitTrailerResult::InvalidTrailer:
                case SubmitTrailerResult::SubmitFailed:
                default:
                    logging::Get()->warn(
                        "H2 SubmitTrailer failed stream={} status={}",
                        stream_id, static_cast<int>(status));
                    *data_flags = NGHTTP2_DATA_FLAG_EOF;
                    break;
            }
            return static_cast<ssize_t>(bytes_read);
        }

        case http::BodyStreamResult::ABORTED: {
            // Store the abort classification; do NOT call sink->OnError
            // inline. The read callback runs inside nghttp2's serialization
            // pass (nghttp2_session_mem_send2); a synchronous OnError →
            // DeliverTerminalError → Cleanup → ResetStream → FlushSend
            // would re-enter mem_send2 from inside its own callback —
            // forbidden by nghttp2 (corrupts the outgoing frame serializer).
            //
            // Correct shape: store here + TEMPORAL_CALLBACK_FAILURE.
            // nghttp2 issues RST_STREAM internally; OnStreamClose then
            // dispatches the terminal sink->OnError on a clean call stack
            // via the deferred EnQueue path.
            const std::string& reason = s.body_stream->AbortReason();
            int result_code;
            bool breaker_neutral = false;
            if (reason == "body_size_limit_exceeded" ||
                reason == "content_length_overrun" ||
                reason == "content_length_underrun") {
                result_code = ProxyTransaction::RESULT_REQUEST_BODY_LIMIT_EXCEEDED;
            } else if (GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason(reason)) {
                // Client-shape decode failure (malformed base64 in
                // gRPC-Web text mode). Wire-side maps to RESULT_PARSE_ERROR
                // → INTERNAL via MapProxyResultToGrpcStatus (no dedicated
                // RESULT_* code for bridge decode failures). Breaker-side is
                // gateway-traffic-shape, NOT upstream health, so the
                // txn-side closure releases the admission as neutral.
                result_code = ProxyTransaction::RESULT_PARSE_ERROR;
                breaker_neutral = true;
            } else {
                result_code = ProxyTransaction::RESULT_SEND_FAILED;
            }
            logging::Get()->warn(
                "H2 streaming body_stream aborted stream={} reason={} "
                "code={} neutral={} (deferring sink dispatch to OnStreamClose)",
                stream_id, reason, result_code, breaker_neutral);
            s.streaming_abort_pending = true;
            s.streaming_abort_code = result_code;
            s.streaming_abort_breaker_neutral = breaker_neutral;
            s.streaming_abort_message = "streaming body aborted: " + reason;
            // streaming_abort_callback was already populated at submit time.
            // Do NOT construct it lazily here: on the WOULD_BLOCK-then-resume
            // path this branch can fire AFTER DispatchH2 returns, when no
            // strong ref to the ProxyTransaction exists on the stack.
            // Constructing the callback here would UAF on the raw sink pointer
            // before shared_from_this() is reached.
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
    }
    // Defensive fallthrough (enum exhausted above; reachable only on future
    // enum addition). Per-stream, not session-fatal.
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
}

UpstreamH2Connection::SubmitTrailerResult UpstreamH2Connection::SubmitTrailer(
    int32_t stream_id,
    const std::vector<std::pair<std::string, std::string>>& trailers)
{
    if (dead_ || !session_) {
        return SubmitTrailerResult::SubmitFailed;
    }
    auto* nghttp2_stream = nghttp2_session_find_stream(session_, stream_id);
    if (!nghttp2_stream) {
        return SubmitTrailerResult::NoSuchStream;
    }

    auto filtered = http::SanitizeHttp2TrailerFieldsForOutboundEmit(trailers);
    if (filtered.empty()) {
        return SubmitTrailerResult::NoTrailersSubmitted;
    }

    // NGHTTP2_NV_FLAG_NONE so nghttp2 copies the bytes. `filtered` is a
    // local that dies on function return; NO_COPY flags would require backing
    // memory to live until the matching on_frame_send. Live response-trailer
    // code at server/http2_session.cc:825 documents this same decision.
    std::vector<nghttp2_nv> nva;
    nva.reserve(filtered.size());
    for (const auto& [name, value] : filtered) {
        nghttp2_nv nv;
        nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name.data()));
        nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(value.data()));
        nv.namelen = name.size();
        nv.valuelen = value.size();
        nv.flags = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    }

    int rv = nghttp2_submit_trailer(session_, stream_id,
                                    nva.data(), nva.size());
    if (rv < 0) {
        logging::Get()->warn(
            "nghttp2_submit_trailer failed stream={} rv={}",
            stream_id, nghttp2_strerror(rv));
        return rv == NGHTTP2_ERR_INVALID_ARGUMENT
                ? SubmitTrailerResult::InvalidTrailer
                : SubmitTrailerResult::SubmitFailed;
    }
    return SubmitTrailerResult::OK;
    // NO FlushSend here — caller's data-source callback is inside
    // mem_send2's outer pass; the trailer HEADERS frame is serialized
    // naturally as part of that same pass.
}
