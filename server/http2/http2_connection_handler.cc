#include "http2/http2_connection_handler.h"
#include "http/http_response.h"
#include "http/http_status.h"
#include "http/streaming_response_sender_utils.h"
#include "log/logger.h"
#include <nghttp2/nghttp2.h>
#include <new>

namespace {

static constexpr size_t DEFAULT_STREAM_HIGH_WATER_BYTES = 1024 * 1024;
static constexpr size_t DEFAULT_STREAM_LOW_WATER_BYTES =
    DEFAULT_STREAM_HIGH_WATER_BYTES / 2;

bool IsBodySuppressedStreamingResponse(
    Http2Session* session,
    int32_t stream_id,
    const HttpResponse& response) {
    auto* stream = session ? session->FindStream(stream_id) : nullptr;
    if (!stream) {
        return false;
    }
    int status_code = response.GetStatusCode();
    const HttpRequest& req = stream->GetRequest();
    return req.method == "HEAD" ||
           status_code == HttpStatus::NO_CONTENT ||
           status_code == HttpStatus::RESET_CONTENT ||
           status_code == HttpStatus::NOT_MODIFIED;
}

class StreamingH2DataSource final : public ResponseDataSource,
                                    public std::enable_shared_from_this<StreamingH2DataSource> {
public:
    // Callable injected at construction by H2StreamingResponseSenderImpl.
    // Captures handler weak_ptr + stream_id by value; called from inside the
    // data-source read callback (inside nghttp2_session_mem_send2 on the
    // handler's dispatcher). Dispatcher-thread-only.
    using TrailerSubmitFn =
        std::function<Http2Session::SubmitTrailersResult(
            const std::vector<std::pair<std::string, std::string>>&)>;

    explicit StreamingH2DataSource(std::shared_ptr<ConnectionHandler> conn,
                                    TrailerSubmitFn trailer_submit)
        : conn_(std::move(conn)),
          trailer_submit_(std::move(trailer_submit)) {}

    void ConfigureWatermarks(size_t high_water_bytes) {
        if (high_water_bytes == 0) return;
        high_water_ = high_water_bytes;
        low_water_ = high_water_ / 2;
        if (buffer_.empty()) {
            return;
        }
        size_t target = std::max(size_, high_water_);
        if (buffer_.size() == target) {
            return;
        }
        if (!RebuildBuffer(target)) {
            Abort();
        }
    }

    HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult Append(
        const char* data, size_t len) {
        if (aborted_ || finished_) {
            return HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult::CLOSED;
        }
        if (len == 0) {
            return EvaluateOccupancy();
        }
        if (len > SIZE_MAX - size_) {
            logging::Get()->error(
                "H2 streaming relay size overflow size={} append={} high_water={}",
                size_, len, high_water_);
            Abort();
            return HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult::CLOSED;
        }
        size_t required = size_ + len;
        if (buffer_.empty()) {
            if (!RebuildBuffer(std::max(high_water_, required))) {
                Abort();
                logging::Get()->debug(
                    "H2 streaming relay failed to allocate initial buffer size={} required={}",
                    size_, required);
                return HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult::CLOSED;
            }
        } else if (required > buffer_.size()) {
            // `high_water_` is a backpressure threshold, not a hard append cap:
            // SendData must keep accepting bytes and report ABOVE_HIGH_WATER so
            // the caller can pause upstream reads, matching the H1 sender
            // contract. Grow only to the exact required size to avoid
            // overshooting more than the already-buffered payload demands.
            if (!RebuildBuffer(required)) {
                Abort();
                logging::Get()->debug(
                    "H2 streaming relay failed to grow buffer current_cap={} required={}",
                    buffer_.size(), required);
                return HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult::CLOSED;
            }
        }
        size_t first = std::min(len, buffer_.size() - write_off_);
        std::memcpy(buffer_.data() + write_off_, data, first);
        if (len > first) {
            std::memcpy(buffer_.data(), data + first, len - first);
        }
        write_off_ = (write_off_ + len) % buffer_.size();
        size_ += len;
        return EvaluateOccupancy();
    }

    void Finish() {
        finished_ = true;
    }

    void FinishWithTrailers(
        std::vector<std::pair<std::string, std::string>> trailers) {
        pending_trailers_ = std::move(trailers);
        Finish();
    }

    void Abort() {
        aborted_ = true;
        finished_ = true;
        size_ = 0;
        read_off_ = 0;
        write_off_ = 0;
    }

    ssize_t ReadChunk(uint8_t* buf, size_t length,
                      uint32_t* data_flags) override {
        if (size_ == 0) {
            if (finished_) {
                EmitEofFlags_(data_flags);
                return 0;
            }
            logging::Get()->debug(
                "H2 streaming data source deferred stream read waiting for more bytes");
            return NGHTTP2_ERR_DEFERRED;
        }

        size_t to_copy = std::min(length, size_);
        size_t first = std::min(to_copy, buffer_.size() - read_off_);
        std::memcpy(buf, buffer_.data() + read_off_, first);
        if (to_copy > first) {
            std::memcpy(buf + first, buffer_.data(), to_copy - first);
        }
        read_off_ = (read_off_ + to_copy) % buffer_.size();
        size_ -= to_copy;

        if (size_ == 0 && finished_) {
            EmitEofFlags_(data_flags);
        }
        return static_cast<ssize_t>(to_copy);
    }

    HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult
    EvaluateOccupancy() {
        using SendResult =
            HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult;
        if (aborted_) {
            return SendResult::CLOSED;
        }
        if (size_ >= high_water_) {
            above_high_water_ = true;
            return SendResult::ACCEPTED_ABOVE_HIGH_WATER;
        }
        above_high_water_ = false;
        return SendResult::ACCEPTED_BELOW_WATER;
    }

    size_t BufferedBytes() const { return size_; }
    size_t LowWatermark() const { return low_water_; }

private:
    bool RebuildBuffer(size_t new_cap) {
        try {
            std::vector<char> new_buf(new_cap);
            if (size_ > 0 && !buffer_.empty()) {
                size_t first = std::min(size_, buffer_.size() - read_off_);
                std::memcpy(new_buf.data(), buffer_.data() + read_off_, first);
                if (size_ > first) {
                    std::memcpy(new_buf.data() + first, buffer_.data(), size_ - first);
                }
            }
            buffer_.swap(new_buf);
            read_off_ = 0;
            write_off_ = size_;
            return true;
        } catch (const std::bad_alloc&) {
            logging::Get()->error(
                "H2 streaming relay buffer allocation failed cap={}",
                new_cap);
            return false;
        }
    }

    // Called when size_==0 && finished_. If pending_trailers_ is non-empty,
    // invokes trailer_submit_ and sets EOF|NO_END_STREAM on success so nghttp2
    // knows to expect a trailing HEADERS frame. On an empty or failed submit,
    // sets EOF alone. Clears pending_trailers_ after the attempt.
    void EmitEofFlags_(uint32_t* data_flags) {
        if (pending_trailers_.empty() || !trailer_submit_) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            return;
        }
        const size_t trailer_count = pending_trailers_.size();
        auto status = trailer_submit_(pending_trailers_);
        pending_trailers_.clear();
        switch (status) {
            case Http2Session::SubmitTrailersResult::OK:
                // Trailer HEADERS frame is now queued; signal that END_STREAM
                // comes with the trailers, not with this DATA frame.
                *data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
                break;
            case Http2Session::SubmitTrailersResult::NoTrailersSubmitted:
                // Post-sanitize set was empty — emit plain EOF.
                *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                break;
            default:
                logging::Get()->warn(
                    "H2 SubmitTrailers failed status={} count={}",
                    static_cast<int>(status), trailer_count);
                *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                break;
        }
    }

    std::shared_ptr<ConnectionHandler> conn_;
    TrailerSubmitFn trailer_submit_;
    std::vector<std::pair<std::string, std::string>> pending_trailers_;
    std::vector<char> buffer_;
    size_t read_off_ = 0;
    size_t write_off_ = 0;
    size_t size_ = 0;
    size_t high_water_ = DEFAULT_STREAM_HIGH_WATER_BYTES;
    size_t low_water_ = DEFAULT_STREAM_LOW_WATER_BYTES;
    bool finished_ = false;
    bool aborted_ = false;
    bool above_high_water_ = false;
};

class H2StreamingResponseSenderImpl final
    : public HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::Impl,
      public std::enable_shared_from_this<H2StreamingResponseSenderImpl> {
public:
    using SendResult =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::SendResult;
    using AbortReason =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::AbortReason;
    using DrainListener =
        HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender::DrainListener;

    H2StreamingResponseSenderImpl(
        std::weak_ptr<Http2ConnectionHandler> handler,
        int32_t stream_id,
        std::function<bool()> claim_response,
        std::function<void()> release_response_claim,
        std::function<void(int, uint64_t, std::string)> finalize_request)
        : handler_(std::move(handler)),
          stream_id_(stream_id),
          claim_response_(std::move(claim_response)),
          release_response_claim_(std::move(release_response_claim)),
          finalize_request_(std::move(finalize_request)) {}

    int SendHeaders(const HttpResponse& headers_only_response) override {
        auto self = handler_.lock();
        auto* session = self && self->GetSession() ? self->GetSession() : nullptr;
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !session || !conn || conn->IsClosing()) {
            logging::Get()->debug(
                "H2 streaming SendHeaders rejected stream={} handler/session/conn unavailable",
                stream_id_);
            return -1;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming SendHeaders called off dispatcher stream={}",
                stream_id_);
            return -1;
        }
        if (terminal_ || programmer_error_ || headers_sent_) {
            logging::Get()->debug(
                "H2 streaming SendHeaders rejected stream={} terminal={} programmer_error={} headers_sent={}",
                stream_id_, terminal_, programmer_error_, headers_sent_);
            return -1;
        }
        if (!claimed_response_) {
            if (!claim_response_ || !claim_response_()) {
                terminal_ = true;
                logging::Get()->debug(
                    "H2 streaming SendHeaders failed to claim final response stream={}",
                    stream_id_);
                return -1;
            }
            claimed_response_ = true;
        }
        if (!data_source_) {
            // Capture handler weak_ptr + stream_id for the trailer-submit
            // callable. The data source can outlive the sender impl (the stream
            // owns the data source via Http2Stream::data_source_; sender impl is
            // held only by weak ref in active_stream_sender_impls_). Locking
            // the weak_ptr at submit time is the correctness gate — returns
            // NoSuchStream if the handler is already gone.
            std::weak_ptr<Http2ConnectionHandler> handler_weak = handler_;
            const int32_t sid = stream_id_;
            data_source_ = std::make_shared<StreamingH2DataSource>(
                conn,
                [handler_weak, sid](
                    const std::vector<std::pair<std::string, std::string>>& tr)
                    -> Http2Session::SubmitTrailersResult {
                    auto h = handler_weak.lock();
                    if (!h) return Http2Session::SubmitTrailersResult::NoSuchStream;
                    auto* sess = h->GetSession();
                    if (!sess) return Http2Session::SubmitTrailersResult::NoSuchStream;
                    return sess->SubmitTrailers(sid, tr);
                });
            data_source_->ConfigureWatermarks(high_water_);
        }
        body_suppressed_ = IsBodySuppressedStreamingResponse(
            session, stream_id_, headers_only_response);
        if (session->SubmitStreamingResponse(
                stream_id_, headers_only_response, data_source_) != 0) {
            logging::Get()->warn(
                "H2 streaming SendHeaders submit failed stream={}",
                stream_id_);
            terminal_ = true;
            body_suppressed_ = false;
            if (data_source_) {
                data_source_->Abort();
                data_source_.reset();
            }
            drain_listener_ = nullptr;
            if (claimed_response_ && release_response_claim_) {
                release_response_claim_();
                claimed_response_ = false;
            }
            return -1;
        }
        headers_sent_ = true;
        last_status_code_ = headers_only_response.GetStatusCode();
        if (body_suppressed_) {
            // Body-suppressed responses (HEAD / 204 / 205 / 304) are
            // submitted as a headers-only frame with END_STREAM already
            // set. The next flush (inline below, or OnRawData's tail
            // flush when we're called from inside a receive callback)
            // can drive nghttp2's on_stream_close synchronously — and
            // if the peer batched RST_STREAM behind their request, the
            // queued response is silently discarded. The dispatch site
            // installs a per-stream abort hook AFTER the streaming
            // handler returns; if we erase it AND record success
            // unconditionally, observability locks a clean status onto
            // a response that never reached the wire.
            //
            // Defer the finalize via the same outcome-checked closure
            // used by End(): after the post-receive flush (or inline
            // for non-InReceiveData callers) it consults
            // WasStreamClosedSuccessfully and records success or
            // client_disconnect accordingly.
            terminal_ = true;
            data_source_.reset();
            self->EraseStreamAbortHook(stream_id_);

            auto stream_id_copy = stream_id_;
            auto status_copy    = last_status_code_;
            auto bytes_copy     = bytes_sent_;
            auto finalize_copy  = finalize_request_;
            auto handler_weak   = handler_;
            auto outcome_finalize =
                [stream_id_copy, status_copy, bytes_copy,
                 finalize_copy, handler_weak]() mutable {
                if (!finalize_copy) return;
                auto h = handler_weak.lock();
                if (!h) {
                    finalize_copy(/*status_code=*/0, /*bytes_sent=*/0,
                                  /*error_type=*/"client_disconnect");
                    return;
                }
                if (h->WasStreamClosedSuccessfully(stream_id_copy)) {
                    finalize_copy(status_copy, bytes_copy,
                                  std::string{});
                } else {
                    finalize_copy(/*status_code=*/0, /*bytes_sent=*/0,
                                  /*error_type=*/"client_disconnect");
                }
            };

            if (session->InReceiveData()) {
                self->EnqueuePostReceiveTask(std::move(outcome_finalize));
                // Don't call SendPendingFrames here — the post-receive
                // tail flush in OnRawData handles it AND will drain the
                // task we just enqueued.
            } else {
                session->SendPendingFrames();
                self->RecheckShutdownDrainAfterFlush();
                // Outside ReceiveData — close callback (if any) for
                // this stream has fired; outcome map is current.
                outcome_finalize();
            }
            return 0;
        }
        if (!session->InReceiveData()) {
            session->SendPendingFrames();
            self->RecheckShutdownDrainAfterFlush();
        }
        return 0;
    }

    SendResult SendData(const char* data, size_t len) override {
        if (!headers_sent_) {
            return HandleProgrammerError("SendData");
        }
        auto self = handler_.lock();
        auto* session = self && self->GetSession() ? self->GetSession() : nullptr;
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !session || !conn || conn->IsClosing()) {
            logging::Get()->debug(
                "H2 streaming SendData rejected stream={} handler/session/conn unavailable len={}",
                stream_id_, len);
            return SendResult::CLOSED;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming SendData called off dispatcher stream={}",
                stream_id_);
            return SendResult::CLOSED;
        }
        // Body-suppressed (HEAD / 204 / 205 / 304) silently drops body
        // bytes — there is no body on the wire. Must run BEFORE the
        // terminal_/data_source_ guard because SendHeaders for body-
        // suppressed responses sets terminal_=true and resets
        // data_source_, and a handler that follows SendHeaders with
        // SendData (a benign no-op for body-suppressed status) must
        // see ACCEPTED rather than CLOSED. Must run AFTER the
        // dispatcher-thread guard so the documented H2 contract
        // ("SendData is dispatcher-thread-only") is enforced for
        // body-suppressed streams too — otherwise an off-thread caller
        // would silently observe ACCEPTED while reading sender state
        // off-loop.
        if (body_suppressed_) {
            return SendResult::ACCEPTED_BELOW_WATER;
        }
        if (terminal_ || programmer_error_ || !data_source_) {
            logging::Get()->debug(
                "H2 streaming SendData rejected stream={} terminal={} programmer_error={} has_data_source={} len={}",
                stream_id_, terminal_, programmer_error_, data_source_ != nullptr, len);
            return SendResult::CLOSED;
        }
        if (data_source_->Append(data, len) == SendResult::CLOSED) {
            logging::Get()->warn(
                "H2 streaming SendData failed to append stream={} len={}",
                stream_id_, len);
            return SendResult::CLOSED;
        }
        // While we're still inside nghttp2_session_mem_recv2, the stream has
        // not yet had a chance to return NGHTTP2_ERR_DEFERRED from the data
        // provider. Resuming before that point returns INVALID_ARGUMENT and
        // would incorrectly reset a healthy inline-streamed response.
        if (!session->InReceiveData()) {
            int rv = session->ResumeStreamData(stream_id_);
            if (rv != 0) {
                logging::Get()->warn(
                    "H2 streaming SendData resume failed stream={} rv={}",
                    stream_id_, rv);
                AbortInternal(false, AbortReason::CLIENT_DISCONNECT);
                return SendResult::CLOSED;
            }
            session->SendPendingFrames();
        }
        // Account bytes only after BOTH Append AND (when applicable)
        // ResumeStreamData have succeeded. Either failure path tears
        // the stream down before any bytes reach the wire, so they
        // must not contribute to http.server.response.body.size.
        bytes_sent_ += len;
        return EvaluateCombinedOccupancy();
    }

    SendResult End(
        const std::vector<std::pair<std::string, std::string>>& trailers) override {
        if (!headers_sent_) {
            HandleProgrammerError("End");
            return SendResult::CLOSED;
        }
        if (terminal_ || programmer_error_ || !data_source_) {
            logging::Get()->debug(
                "H2 streaming End rejected stream={} terminal={} programmer_error={} has_data_source={}",
                stream_id_, terminal_, programmer_error_, data_source_ != nullptr);
            return SendResult::CLOSED;
        }
        auto self = handler_.lock();
        auto* session = self && self->GetSession() ? self->GetSession() : nullptr;
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !session || !conn || conn->IsClosing()) {
            logging::Get()->debug(
                "H2 streaming End rejected stream={} handler/session/conn unavailable",
                stream_id_);
            return SendResult::CLOSED;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming End called off dispatcher stream={}",
                stream_id_);
            return SendResult::CLOSED;
        }
        terminal_ = true;
        // Erase the abort hook BEFORE flushing EOF. data_source_->Finish()
        // + SendPendingFrames may close the stream synchronously and fire
        // the stream-close callback (which would otherwise call
        // FireAndEraseStreamAbortHook → run a stale hook → record
        // status=0/client_disconnect on a normal completion). Erasing
        // makes the close-callback's hook lookup a no-op regardless of
        // when the close actually lands.
        self->EraseStreamAbortHook(stream_id_);

        // The success/error finalize decision must be deferred until
        // AFTER the post-receive flush. If the peer batched
        // [END_STREAM headers] + [RST_STREAM] in the same recv buffer,
        // nghttp2 may have already marked the stream as reset by the
        // time our queued response frames flush — they get discarded
        // silently, and observability must NOT record a clean status
        // for a response that never reached the wire. The deferred
        // closure reads `WasStreamClosedSuccessfully(stream_id)` (which
        // consults FindStream + the stream_close_error_codes_ map) to
        // pick the right finalize. Same shape for body-suppressed
        // SendHeaders (no body, response is the headers frame).
        auto stream_id_copy   = stream_id_;
        auto status_copy      = last_status_code_;
        auto bytes_copy       = bytes_sent_;
        auto finalize_copy    = finalize_request_;
        auto handler_weak     = handler_;
        auto outcome_finalize = [stream_id_copy, status_copy, bytes_copy,
                                  finalize_copy,
                                  handler_weak]() mutable {
            if (!finalize_copy) return;
            auto h = handler_weak.lock();
            if (!h) {
                // Connection gone — record as client_disconnect.
                finalize_copy(/*status_code=*/0, /*bytes_sent=*/0,
                              /*error_type=*/"client_disconnect");
                return;
            }
            if (h->WasStreamClosedSuccessfully(stream_id_copy)) {
                finalize_copy(status_copy, bytes_copy, std::string{});
            } else {
                finalize_copy(/*status_code=*/0, /*bytes_sent=*/0,
                              /*error_type=*/"client_disconnect");
            }
        };

        if (body_suppressed_) {
            data_source_.reset();
            if (session->InReceiveData()) {
                self->EnqueuePostReceiveTask(std::move(outcome_finalize));
            } else {
                // Already outside ReceiveData. The previous flush in
                // SendHeaders has run; on_stream_close (if any) has
                // already recorded into stream_close_error_codes_.
                // Fire the outcome check inline.
                outcome_finalize();
            }
            return SendResult::ACCEPTED_BELOW_WATER;
        }

        // For body-bearing streams the success finalize must NOT fire
        // until ResumeStreamData succeeds. If Resume fails (stream no
        // longer resumable / RST_STREAM observed / nghttp2 lost the
        // stream), the response never emitted a successful END_STREAM
        // and observability must record an error. Fire the error finalize
        // explicitly on the Resume-failure branch (AbortInternal early-
        // returns on `terminal_ && !from_programmer_error`, and the CAS
        // gate inside finalize_request_ would silently drop a later
        // override).
        if (trailers.empty()) {
            data_source_->Finish();
        } else {
            data_source_->FinishWithTrailers(trailers);
        }
        if (!session->InReceiveData()) {
            int rv = session->ResumeStreamData(stream_id_);
            if (rv != 0) {
                logging::Get()->warn(
                    "H2 streaming End resume failed stream={} rv={}",
                    stream_id_, rv);
                if (finalize_request_) {
                    finalize_request_(/*status_code=*/0, /*bytes_sent=*/0,
                                        /*error_type=*/"client_disconnect");
                }
                AbortInternal(false, AbortReason::CLIENT_DISCONNECT);
                return SendResult::CLOSED;
            }
            session->SendPendingFrames();
            self->RecheckShutdownDrainAfterFlush();
            // Outside ReceiveData — the close callback (if any) for
            // this stream has already fired during SendPendingFrames,
            // so the outcome map is up to date.
            outcome_finalize();
        } else {
            // Inside ReceiveData — defer until OnRawData's tail flush.
            self->EnqueuePostReceiveTask(std::move(outcome_finalize));
        }
        return SendResult::ACCEPTED_BELOW_WATER;
    }

    void Abort(AbortReason reason) override {
        auto self = handler_.lock();
        auto* session = self && self->GetSession() ? self->GetSession() : nullptr;
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !session || !conn || conn->IsClosing()) {
            return;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming Abort called off dispatcher stream={}",
                stream_id_);
            return;
        }
        AbortInternal(false, reason);
    }

    void SetDrainListener(DrainListener listener) override {
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !conn || conn->IsClosing()) {
            return;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming SetDrainListener called off dispatcher stream={}",
                stream_id_);
            return;
        }
        drain_listener_ = std::move(listener);
        ++drain_listener_generation_;
        drain_listener_scheduled_ = false;
        if (!drain_listener_) {
            above_high_water_ = false;
            return;
        }
        MaybeScheduleDrain();
    }

    void ConfigureWatermarks(size_t high_water_bytes) override {
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !conn || conn->IsClosing()) {
            return;
        }
        if (!conn->IsOnDispatcherThread()) {
            logging::Get()->error(
                "H2 streaming ConfigureWatermarks called off dispatcher stream={}",
                stream_id_);
            return;
        }
        high_water_ = high_water_bytes;
        if (data_source_) {
            data_source_->ConfigureWatermarks(high_water_bytes);
        }
    }

    Dispatcher* GetDispatcher() override {
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        return conn ? conn->GetDispatcher() : nullptr;
    }

    void OnDownstreamWriteProgress(size_t /*remaining_bytes*/) override {
        MaybeScheduleDrain();
    }

    void OnDownstreamWriteComplete() override {
        MaybeScheduleDrain();
    }

private:
    SendResult HandleProgrammerError(const char* op) {
        if (!programmer_error_) {
            logging::Get()->error(
                "H2 streaming {} called before SendHeaders — programmer error stream={}",
                op, stream_id_);
            programmer_error_ = true;
            AbortInternal(true, AbortReason::UPSTREAM_ERROR);
        }
        return SendResult::CLOSED;
    }

    void AbortInternal(bool from_programmer_error, AbortReason reason) {
        if (terminal_ && !from_programmer_error) return;
        terminal_ = true;
        drain_listener_ = nullptr;
        ++drain_listener_generation_;
        above_high_water_ = false;
        drain_listener_scheduled_ = false;

        if (!claimed_response_) {
            if (!claim_response_ || !claim_response_()) {
                return;
            }
            claimed_response_ = true;
        }

        auto self = handler_.lock();
        auto* session = self && self->GetSession() ? self->GetSession() : nullptr;
        if (data_source_) {
            data_source_->Abort();
        }
        logging::Get()->debug(
            "H2 streaming abort stream={} reason={} programmer_error={}",
            stream_id_,
            StreamingAbortReasonToString(reason),
            from_programmer_error);
        if (session) {
            session->ResetStream(
                stream_id_, HTTP2_CONSTANTS::ERROR_INTERNAL_ERROR);
        }
        if (finalize_request_) {
            finalize_request_(last_status_code_, bytes_sent_,
                                StreamingAbortReasonToString(reason));
        }
    }

    size_t CombinedBufferedBytes() const {
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        size_t stream_bytes = data_source_ ? data_source_->BufferedBytes() : 0;
        size_t transport_bytes = conn ? conn->OutputBufferSize() : 0;
        if (stream_bytes > SIZE_MAX - transport_bytes) {
            return SIZE_MAX;
        }
        return stream_bytes + transport_bytes;
    }

    SendResult EvaluateCombinedOccupancy() {
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        if (!self || !conn || conn->IsClosing() || !data_source_) {
            return SendResult::CLOSED;
        }
        size_t buffered = CombinedBufferedBytes();
        if (buffered >= high_water_) {
            above_high_water_ = true;
            return SendResult::ACCEPTED_ABOVE_HIGH_WATER;
        }
        return SendResult::ACCEPTED_BELOW_WATER;
    }

    void MaybeScheduleDrain() {
        if (!above_high_water_ || !drain_listener_ || drain_listener_scheduled_ ||
            terminal_ || programmer_error_ || !data_source_) {
            return;
        }
        if (CombinedBufferedBytes() > data_source_->LowWatermark()) {
            return;
        }
        above_high_water_ = false;
        drain_listener_scheduled_ = true;
        auto listener = drain_listener_;
        const uint64_t generation = drain_listener_generation_;
        auto self = handler_.lock();
        auto conn = self ? self->GetConnection() : nullptr;
        if (!conn) {
            drain_listener_scheduled_ = false;
            return;
        }
        std::weak_ptr<H2StreamingResponseSenderImpl> weak_self =
            shared_from_this();
        conn->RunOnDispatcher(
            [weak_self, listener = std::move(listener), generation]() mutable {
                if (auto self = weak_self.lock()) {
                    if (self->drain_listener_generation_ != generation) {
                        return;
                    }
                    self->drain_listener_scheduled_ = false;
                    if (listener) listener();
                }
            });
    }

    std::weak_ptr<Http2ConnectionHandler> handler_;
    int32_t stream_id_;
    std::function<bool()> claim_response_;
    std::function<void()> release_response_claim_;
    std::function<void(int, uint64_t, std::string)> finalize_request_;
    // State observed by SendHeaders/SendData/Abort and replayed to
    // finalize_request_ on End/Abort. Dispatcher-thread-only writes
    // and reads — no synchronization needed.
    int last_status_code_ = 0;
    uint64_t bytes_sent_ = 0;
    std::shared_ptr<StreamingH2DataSource> data_source_;
    DrainListener drain_listener_;
    bool claimed_response_ = false;
    bool headers_sent_ = false;
    bool terminal_ = false;
    bool programmer_error_ = false;
    bool body_suppressed_ = false;
    bool above_high_water_ = false;
    bool drain_listener_scheduled_ = false;
    uint64_t drain_listener_generation_ = 0;
    size_t high_water_ = DEFAULT_STREAM_HIGH_WATER_BYTES;
};

}  // namespace

Http2ConnectionHandler::Http2ConnectionHandler(
    std::shared_ptr<ConnectionHandler> conn,
    const Http2Session::Settings& settings)
    : conn_(std::move(conn))
    , settings_(settings) {}

Http2ConnectionHandler::~Http2ConnectionHandler() = default;

Http2ConnectionHandler::StreamCloseCallback
Http2ConnectionHandler::WrapStreamCloseCallback(StreamCloseCallback callback) {
    return [callback = std::move(callback)](
               std::shared_ptr<Http2ConnectionHandler> self,
               int32_t stream_id,
               uint32_t error_code) mutable {
        // During session teardown nghttp2 can close any remaining live
        // streams after Http2Session::Owner() has already expired. The
        // server compensates that path separately, so never forward a null
        // handler into callbacks that assume a live owner.
        if (!self) {
            return;
        }
        self->active_stream_sender_impls_.erase(stream_id);
        // Record the close outcome BEFORE the user callback runs so
        // any deferred finaliser pumped from the user callback (or from
        // the upcoming post-receive task drain) can read the actual
        // error_code rather than guessing from FindStream alone.
        self->stream_close_error_codes_[stream_id] = error_code;
        // Bound the map to prevent unbounded growth on long-lived H2
        // connections where a stream closes without an outcome
        // consumer reading back (e.g. sync H2 dispatch with
        // observability disabled — neither the streaming-finalize
        // path, the abort hook, nor the obs post-receive task is
        // installed). Stream IDs are monotonic per RFC 9113 §5.1.1,
        // so the smallest key is the oldest entry. The cap protects
        // against a misconfigured max_concurrent_streams >= 256;
        // default 100 never triggers it. If an operator pushes that
        // ceiling above 256, post-receive consumers (which run after
        // mem_recv2 returns) could lose entries and observability
        // records `client_disconnect` instead of the actual outcome
        // — graceful degradation, not data loss.
        constexpr size_t kMaxStreamCloseEntries = 256;
        if (self->stream_close_error_codes_.size() >
            kMaxStreamCloseEntries) {
            auto min_it = std::min_element(
                self->stream_close_error_codes_.begin(),
                self->stream_close_error_codes_.end(),
                [](const auto& a, const auto& b) {
                    return a.first < b.first;
                });
            if (min_it != self->stream_close_error_codes_.end()) {
                self->stream_close_error_codes_.erase(min_it);
            }
        }
        if (callback) {
            callback(std::move(self), stream_id, error_code);
        }
    };
}

bool Http2ConnectionHandler::WasStreamClosedSuccessfully(int32_t stream_id) {
    // Stream still in flight ⇒ response not yet finalized at the wire,
    // but no observed error either ⇒ treat as success-bound. The deferred
    // finaliser is run after the post-receive flush, so a stream that's
    // still alive at that point either has its response queued behind
    // backpressure (HALF_CLOSED_LOCAL waiting on peer END_STREAM) or
    // genuinely in flight — neither is an error.
    if (session_ && session_->FindStream(stream_id) != nullptr) {
        return true;
    }
    auto it = stream_close_error_codes_.find(stream_id);
    if (it == stream_close_error_codes_.end()) {
        // Stream gone AND no close was recorded by the wrapped close
        // callback. The most common reason is connection teardown:
        // OnStreamCloseCallback bails out on a null Owner(), so the
        // wrap (which records the error code) never runs. Treat as a
        // failure rather than a success — the response did not reach a
        // clean END_STREAM on the wire from the server's perspective.
        return false;
    }
    const uint32_t error_code = it->second;
    stream_close_error_codes_.erase(it);
    return error_code == HTTP2_CONSTANTS::ERROR_NO_ERROR;
}

void Http2ConnectionHandler::EnqueuePostReceiveTask(
        std::function<void()> task) {
    if (task) {
        pending_post_receive_tasks_.emplace_back(std::move(task));
    }
}

void Http2ConnectionHandler::DrainPostReceiveTasks() {
    if (pending_post_receive_tasks_.empty()) return;
    auto tasks = std::move(pending_post_receive_tasks_);
    pending_post_receive_tasks_.clear();
    for (auto& task : tasks) {
        if (!task) continue;
        try {
            task();
        } catch (const std::exception& e) {
            logging::Get()->error(
                "H2 post-receive task threw: {}", e.what());
        } catch (...) {
            logging::Get()->error(
                "H2 post-receive task threw an unknown exception");
        }
    }
}

void Http2ConnectionHandler::SetRequestCallback(RequestCallback callback) {
    pending_request_cb_ = callback;  // Store for Initialize()
    if (session_) {
        session_->SetRequestCallback(std::move(callback));
    }
}

void Http2ConnectionHandler::SetStreamCloseCallback(StreamCloseCallback callback) {
    auto wrapped = WrapStreamCloseCallback(std::move(callback));
    pending_stream_close_cb_ = wrapped;  // Store for Initialize()
    if (session_) {
        session_->SetStreamCloseCallback(std::move(wrapped));
    }
}

void Http2ConnectionHandler::SetStreamOpenCallback(StreamOpenCallback callback) {
    pending_stream_open_cb_ = callback;  // Store for Initialize()
    if (session_) {
        session_->SetStreamOpenCallback(std::move(callback));
    }
}

void Http2ConnectionHandler::SetRequestCountCallback(
    HTTP2_CALLBACKS_NAMESPACE::Http2RequestCountCallback callback) {
    pending_request_count_cb_ = callback;
    if (session_) {
        session_->SetRequestCountCallback(std::move(callback));
    }
}

void Http2ConnectionHandler::SetResolveRouteOptionsCallback(
    HTTP2_CALLBACKS_NAMESPACE::ResolveRouteOptionsCallback callback) {
    pending_resolve_route_options_cb_ = std::move(callback);
    if (session_) {
        session_->SetResolveRouteOptionsCallback(pending_resolve_route_options_cb_);
    }
}

void Http2ConnectionHandler::SetMaxBodySize(size_t max) {
    max_body_size_ = max;
    if (session_) {
        session_->SetMaxBodySize(max);
    }
}

void Http2ConnectionHandler::SetMaxHeaderSize(size_t max) {
    max_header_size_ = max;
    if (session_) {
        session_->SetMaxHeaderListSize(max);
    }
}

void Http2ConnectionHandler::SetMaxAsyncDeferredSec(int sec) {
    max_async_deferred_sec_ = sec;
}

void Http2ConnectionHandler::SetStreamingWatermarks(
    size_t high_water_bytes, size_t low_water_bytes,
    size_t window_update_bytes) {
    // ConfigLoader::Validate enforces high > low > 0 + window_update > 0.
    streaming_high_water_   = high_water_bytes;
    streaming_low_water_    = low_water_bytes;
    streaming_window_update_= window_update_bytes;
    // If session is already initialized (live-reload path), push the new
    // values into the active session. Initialize() applies them via
    // SetStreamingConfig from these members otherwise.
    if (session_) {
        session_->SetStreamingConfig(
            streaming_high_water_, streaming_low_water_,
            streaming_window_update_);
    }
}

void Http2ConnectionHandler::SetRequestTimeout(int seconds) {
    request_timeout_sec_ = seconds;
    // Reconcile deadline state with the new timeout value. At
    // initialization time deadline_armed_ is false, so this is a no-op.
    // During live reload, stale deadlines must be updated.
    if (!session_) return;  // Initialize() will arm the initial deadline
    if (seconds <= 0 && deadline_armed_) {
        // Timeout disabled — clear the stale deadline first so
        // UpdateDeadline recomputes from scratch. Don't just leave
        // the deadline cleared: when active streams still exist,
        // UpdateDeadline's has_active branch arms the
        // ASYNC_HEARTBEAT_FALLBACK_SEC heartbeat so the deadline-
        // driven timer keeps firing. That heartbeat is the only
        // thing that drives ResetExpiredStreams for the
        // max_async_deferred_sec_ safety cap; without it a stuck
        // async stream could live forever after a live reload from
        // positive → 0 request_timeout_sec.
        conn_->ClearDeadline();
        deadline_armed_ = false;
    }
    // Always recompute. When seconds > 0 this re-anchors parse-timeout
    // and/or heartbeat deadlines. When seconds == 0, UpdateDeadline
    // installs the active-stream heartbeat (or leaves the connection
    // idle if no streams are active).
    UpdateDeadline();
}

void Http2ConnectionHandler::Initialize(const std::string& initial_data) {
    if (initialized_) {
        logging::Get()->debug("H2 Initialize called twice fd={}", conn_ ? conn_->fd() : -1);
        return;
    }
    initialized_ = true;
    initializing_ = true;  // suppress OnSendComplete drain during init

    // Create the HTTP/2 session
    session_ = std::make_unique<Http2Session>(conn_, settings_);
    session_->SetOwner(weak_from_this());

    // Apply stored callbacks, then clear them (no longer needed)
    if (pending_request_cb_) {
        session_->SetRequestCallback(std::move(pending_request_cb_));
        pending_request_cb_ = nullptr;
    }
    if (pending_stream_close_cb_) {
        session_->SetStreamCloseCallback(std::move(pending_stream_close_cb_));
        pending_stream_close_cb_ = nullptr;
    }
    if (pending_stream_open_cb_) {
        session_->SetStreamOpenCallback(std::move(pending_stream_open_cb_));
        pending_stream_open_cb_ = nullptr;
    }
    if (pending_request_count_cb_) {
        session_->SetRequestCountCallback(std::move(pending_request_count_cb_));
        pending_request_count_cb_ = nullptr;
    }
    if (pending_resolve_route_options_cb_) {
        session_->SetResolveRouteOptionsCallback(pending_resolve_route_options_cb_);
        // Don't move — keep the stored copy so reloads can reinstall it.
    }

    // Push streaming watermark config into the session.
    session_->SetStreamingConfig(streaming_high_water_, streaming_low_water_, streaming_window_update_);

    // Apply body size limit. Header list size comes from h2_settings_
    // (passed to Http2Session constructor) and is advertised in SETTINGS.
    if (max_body_size_ > 0) {
        session_->SetMaxBodySize(max_body_size_);
    }

    // Send server connection preface (SETTINGS)
    session_->SendServerPreface();

    // Connection is confirmed HTTP/2 — bump
    // `reactor.http.connections.active{protocol=h2}`. The matching -1
    // fires from `~ConnectionHandler` (or `HandOffToWebSocket` if we
    // later add an H2-to-WS upgrade path).
    if (conn_) {
        conn_->MarkApplicationProtocolConfirmed("h2");
    }

    // Install HTTP/2 deadline timeout callback. Always installed (not gated
    // on request_timeout_sec_) because it also handles shutdown drain logic.
    // Per-stream RST only runs when request_timeout_sec_ > 0.
    {
        std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
        conn_->SetDeadlineTimeoutCb([weak_self]() -> bool {
            auto self = weak_self.lock();
            if (!self || !self->session_) return false;

            // ResetExpiredStreams enforces two independent caps:
            //   - parse_timeout: request_timeout_sec (0 = skip).
            //   - async_cap: max_async_deferred_sec (0 = skip). This
            //     is a last-resort safety net for async streams whose
            //     handler never submits a response.
            // Run whenever either is set so the async cap still applies
            // when request_timeout_sec is disabled. The async-cap-reset
            // stream IDs are captured so we can fire per-stream abort
            // hooks — without that, a stuck handler's stored complete()
            // closure would keep active_requests_ elevated even after
            // the stream has been RST'd off the wire.
            size_t reset = 0;
            std::vector<int32_t> async_cap_reset_ids;
            if (self->request_timeout_sec_ > 0 ||
                self->max_async_deferred_sec_ > 0) {
                reset = self->session_->ResetExpiredStreams(
                    self->request_timeout_sec_,
                    self->max_async_deferred_sec_,
                    &async_cap_reset_ids);
                // Fire abort hooks BEFORE flushing frames. SendPendingFrames
                // can synchronously drive nghttp2's on_stream_close callback,
                // which fires our stream-close callback, which also fires
                // the abort hook. The hook is one-shot (internal exchange
                // on `completed`), so double-firing is safe, but we must
                // not MISS firing it — if SendPendingFrames erased the
                // hook before we ran the loop, active_requests_ would be
                // permanently leaked for the stuck handler.
                for (int32_t id : async_cap_reset_ids) {
                    self->FireAndEraseStreamAbortHook(id);
                }
                if (reset > 0) {
                    self->session_->SendPendingFrames();
                }
            }
            // Handle graceful shutdown on dispatcher thread
            if (self->shutdown_requested_.load(std::memory_order_acquire) &&
                !self->session_->IsGoawaySent()) {
                self->session_->SendGoaway(HTTP2_CONSTANTS::ERROR_NO_ERROR);
                self->session_->SendPendingFrames();
            }

            self->UpdateDeadline();

            // Preface-only idle client — close
            if (self->session_->LastStreamId() == 0) {
                return false;
            }

            // During shutdown: if all active streams completed, start flushing.
            // NotifyDrainComplete deferred to OnSendComplete (wire drain).
            if (self->shutdown_requested_.load(std::memory_order_acquire) &&
                self->session_->ActiveStreamCount() == 0 &&
                !self->drain_notified_) {
                self->conn_->CloseAfterWrite();
                return true;  // keep alive until OnSendComplete fires
            }

            // During shutdown drain, keep alive until all streams finish
            // (WaitForH2Drain provides the bounded timeout, not idle timeout).
            if (self->shutdown_requested_.load(std::memory_order_acquire)) {
                return true;
            }

            // If we just reset expired streams, keep the connection alive.
            // Re-arm a safety deadline only when the connection is truly idle
            // (no incomplete AND no active streams) to handle idle_timeout_sec=0.
            // Don't re-arm when active streams exist — the connection-wide
            // deadline would tear down healthy sibling streams.
            if (reset > 0) {
                if (!self->deadline_armed_ && self->request_timeout_sec_ > 0 &&
                    self->session_->ActiveStreamCount() == 0) {
                    self->conn_->SetDeadline(
                        std::chrono::steady_clock::now() +
                        std::chrono::seconds(self->request_timeout_sec_));
                    self->deadline_armed_ = true;
                }
                return true;
            }

            // deadline_armed_ reflects whether incomplete streams exist.
            // If true, keep alive. If false, let idle timeout proceed.
            return self->deadline_armed_;
        });
    }

    // Arm initial deadline for SETTINGS exchange / first request.
    if (request_timeout_sec_ > 0) {
        conn_->SetDeadline(std::chrono::steady_clock::now() +
                           std::chrono::seconds(request_timeout_sec_));
        deadline_armed_ = true;
    }

    // If there's initial data (buffered during detection), process it now.
    // This MUST happen before GOAWAY: requests in the buffered packet were
    // already accepted (the client sent them before the server announced
    // shutdown). Sending GOAWAY first would reject them with REFUSED_STREAM,
    // which is the opposite of graceful drain.
    if (!initial_data.empty()) {
        ssize_t consumed = session_->ReceiveData(initial_data.data(),
                                                  initial_data.size());
        if (consumed < 0) {
            logging::Get()->error("HTTP/2 initial data processing failed");
            initializing_ = false;
            session_->SendPendingFrames();
            conn_->CloseAfterWrite();
            return;
        }

        // Send any pending frames (SETTINGS ACK, responses, etc.)
        session_->SendPendingFrames();

        UpdateDeadline();
    }

    // If shutdown was requested before session_ existed (race with Stop()),
    // replay the shutdown now. Done AFTER initial_data processing so any
    // buffered request is dispatched before GOAWAY closes the session.
    if (shutdown_requested_.load(std::memory_order_acquire)) {
        logging::Get()->debug("H2 shutdown replay: sending GOAWAY fd={}", conn_ ? conn_->fd() : -1);
        if (!session_->IsGoawaySent()) {
            session_->SendGoaway(HTTP2_CONSTANTS::ERROR_NO_ERROR);
            session_->SendPendingFrames();
        }
        if (session_->ActiveStreamCount() == 0) {
            // Flush deferred output BEFORE arming CloseAfterWrite.
            // If the initial request's response or the GOAWAY write hit
            // nghttp2's high-water mark, SendPendingFrames left deferred
            // output queued. CloseAfterWrite suppresses OnSendComplete,
            // so those deferred frames would never be resumed and the
            // tail of a large first response would be silently dropped.
            if (session_->HasDeferredOutput()) {
                session_->ResumeOutput();
            }
            conn_->CloseAfterWrite();
        }
    }
    initializing_ = false;
}

void Http2ConnectionHandler::OnRawData(
    std::shared_ptr<ConnectionHandler> conn, std::string& data) {

    if (!initialized_ || !session_) {
        logging::Get()->error("HTTP/2 OnRawData called before Initialize()");
        return;
    }

    // If shutdown requested but GOAWAY not yet sent (RequestShutdown's enqueued
    // task hasn't run yet), send it now before feeding new frames. This prevents
    // HEADERS in the current batch from being accepted as new requests.
    if (shutdown_requested_.load(std::memory_order_acquire) &&
        session_ && !session_->IsGoawaySent()) {
        session_->SendGoaway(HTTP2_CONSTANTS::ERROR_NO_ERROR);
        session_->SendPendingFrames();
    }

    // Feed data to nghttp2 — during shutdown drain, we continue processing
    // frames so that WINDOW_UPDATE/SETTINGS/RST_STREAM reach nghttp2 and
    // in-flight responses can complete.
    ssize_t consumed = session_->ReceiveData(data.data(), data.size());
    if (consumed < 0) {
        // ReceiveData failures are almost always caused by malformed peer
        // frames (bad preface, protocol violations, etc.). Use PROTOCOL_ERROR
        // so clients get the correct retry/diagnostic signal.
        logging::Get()->error("HTTP/2 session recv error fd={}, closing connection",
                              conn_ ? conn_->fd() : -1);
        // Flush ALL deferred response frames before GOAWAY. A single
        // ResumeOutput may not drain everything under backpressure (nghttp2
        // defers when the output buffer is full). Loop until empty so
        // CloseAfterWrite (which suppresses complete_callback) doesn't
        // strand remaining frames.
        resume_scheduled_ = false;
        static constexpr int MAX_RESUME_ROUNDS = 64;  // prevent infinite loop
        for (int i = 0; i < MAX_RESUME_ROUNDS && session_->HasDeferredOutput(); ++i) {
            session_->ResumeOutput();
        }
        if (session_->HasDeferredOutput()) {
            // Still deferred after max rounds — drop remaining to avoid hang
            session_->ClearDeferredOutput();
        }
        session_->SendGoaway(HTTP2_CONSTANTS::ERROR_PROTOCOL_ERROR);
        session_->SendPendingFrames();
        conn_->CloseAfterWrite();
        return;
    }

    // Send pending frames (responses, WINDOW_UPDATEs, etc.)
    session_->SendPendingFrames();

    // After the initial flush, send deferred RST_STREAMs for rejected
    // buffered-route streams (e.g. Expect-reject with a gRPC-Web body).
    // These were marked RstPendingAfterResponse() instead of submitting
    // RST inline so the RST arrives AFTER the response DATA + END_STREAM
    // rather than racing them. SendPendingFrames above has now serialized
    // the complete response; DrainRstPendingAfterResponse submits the RST
    // and flushes it in one additional SendPendingFrames call.
    session_->DrainRstPendingAfterResponse();

    // Drain post-receive tasks (e.g. streaming-sender finalisers
    // deferred from inside ReceiveData). Runs AFTER the flush so
    // FindStream / stream_close_error_codes_ reflect the final state
    // for any stream the peer reset in this same recv batch.
    DrainPostReceiveTasks();

    // Manage deadline based on the OLDEST incomplete stream's creation time.
    // The deadline = oldest_start + request_timeout_sec. New streams cannot
    // extend the deadline for older stalled streams, which closes the bypass
    // where fresh streams keep a stalled stream alive indefinitely.
    UpdateDeadline();

    // Check if session wants to close
    if (!session_->IsAlive()) {
        logging::Get()->debug("H2 session not alive fd={}, closing", conn_ ? conn_->fd() : -1);
        conn_->CloseAfterWrite();
        return;
    }

    // During shutdown drain: when all streams complete, start flushing.
    // If deferred output exists, resume it first — CloseAfterWrite skips
    // complete_callback so OnSendComplete would never fire to pull remaining
    // frames. Only close once nghttp2 has no more deferred output.
    if (shutdown_requested_.load(std::memory_order_acquire) &&
        session_->ActiveStreamCount() == 0 && !drain_notified_) {
        if (session_->HasDeferredOutput()) {
            session_->ResumeOutput();
        }
        if (!session_->HasDeferredOutput()) {
            conn_->CloseAfterWrite();
        }
        // else: still deferred — OnSendComplete/OnWriteProgress will retry
    }
}

void Http2ConnectionHandler::RequestShutdown() {
    if (shutdown_requested_.exchange(true)) return;  // already requested
    if (!conn_) return;
    logging::Get()->debug("H2 shutdown requested fd={}", conn_->fd());

    // Enqueue GOAWAY + drain check on the dispatcher thread.
    // RunOnDispatcher uses EnQueue — runs on the next event loop iteration.
    // This avoids touching nghttp2 from the stopper thread.
    std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
    conn_->RunOnDispatcher([weak_self]() {
        auto self = weak_self.lock();
        if (!self || !self->session_) return;

        // Send GOAWAY via nghttp2 (on dispatcher thread — safe)
        if (!self->session_->IsGoawaySent()) {
            self->session_->SendGoaway(HTTP2_CONSTANTS::ERROR_NO_ERROR);
            self->session_->SendPendingFrames();
        }

        // If already idle, start flushing GOAWAY. If deferred output
        // exists (watermark hit), resume it first — CloseAfterWrite skips
        // complete_callback so OnSendComplete would never flush deferred frames.
        if (self->session_->ActiveStreamCount() == 0) {
            if (self->session_->HasDeferredOutput()) {
                self->session_->ResumeOutput();
            }
            if (!self->session_->HasDeferredOutput()) {
                self->conn_->CloseAfterWrite();
            }
            // else: still deferred — OnSendComplete/OnWriteProgress will retry
        }
        // else: active streams exist — drain continues via OnRawData.
        // They'll call NotifyDrainComplete when ActiveStreamCount() == 0.
    });
}

void Http2ConnectionHandler::SetDrainCompleteCallback(DrainCompleteCallback cb) {
    drain_complete_cb_ = std::move(cb);
}

int Http2ConnectionHandler::SubmitStreamResponse(int32_t stream_id,
                                                  const HttpResponse& response) {
    if (!session_) {
        logging::Get()->warn(
            "SubmitStreamResponse called on destroyed H2 session (stream={})",
            stream_id);
        // Defensive: still fire the per-stream post-write notifier (if
        // any) so a shutdown-route pump waiting on this stream's slot
        // observes "framework gave up" rather than hanging. Match
        // FireStreamPostWriteNotify's symmetric `if (slot)` null
        // check so a stream registered with a null slot doesn't UB.
        auto it = stream_post_write_notify_.find(stream_id);
        if (it != stream_post_write_notify_.end()) {
            if (it->second) {
                it->second->store(true, std::memory_order_release);
            }
            stream_post_write_notify_.erase(it);
        }
        return -1;
    }
    const int submit_rv = session_->SubmitResponse(stream_id, response);
    // Flush nghttp2's outgoing frame queue onto the transport. The sync H2
    // path hits the SendPendingFrames call at the tail of OnRawData after
    // ReceiveData → OnRequest → SubmitResponse returns. Async completions
    // come from outside that loop (user code via RunOnDispatcher), so if
    // we don't flush here the response sits queued until some unrelated
    // inbound frame, shutdown, or timeout happens to flush it — hanging
    // any async H2 route.
    session_->SendPendingFrames();
    RecheckShutdownDrainAfterFlush();

    // Deferred RST_STREAM for body-size overflow on streaming routes.
    // OnDataChunkRecvCallback marks RstPendingAfterResponse when the
    // inbound body exceeds max_body_size; the handler then delivers a
    // terminal 413 (or other terminal status) here. The response is now
    // serialized — the RST closes the stream slot without racing the
    // response frames on the wire. nghttp2_session_add_rst_stream
    // transitions the stream to CLOSING immediately, so this MUST run
    // AFTER SubmitResponse + SendPendingFrames above.
    if (submit_rv == 0) {
        auto* stream = session_->FindStream(stream_id);
        if (stream && stream->RstPendingAfterResponse()) {
            session_->ResetStream(stream_id, NGHTTP2_NO_ERROR);
            session_->SendPendingFrames();
        }
    }

    // Fire the per-stream post-write notifier: response frames are
    // committed to nghttp2's output buffer. Lookup-and-erase keeps
    // the operation idempotent across stream-id reuse.
    auto it = stream_post_write_notify_.find(stream_id);
    if (it != stream_post_write_notify_.end()) {
        if (it->second) {
            it->second->store(true, std::memory_order_release);
        }
        stream_post_write_notify_.erase(it);
    }
    return submit_rv;
}

void Http2ConnectionHandler::SetPostWriteNotifyOnce(
    int32_t stream_id,
    std::shared_ptr<std::atomic<bool>> notify_sent) {
    if (!notify_sent) {
        stream_post_write_notify_.erase(stream_id);
        return;
    }
    stream_post_write_notify_[stream_id] = std::move(notify_sent);
}

void Http2ConnectionHandler::RecheckShutdownDrainAfterFlush() {
    if (!session_) return;
    if (shutdown_requested_.load(std::memory_order_acquire) &&
        session_->ActiveStreamCount() == 0 && !drain_notified_) {
        // Do NOT call UpdateDeadline() here. Clearing has_deadline_ during
        // shutdown drain would expose the connection to idle-timeout closure
        // while response/GOAWAY bytes are still buffered to a slow client.
        // The existing deadline keeps has_deadline_ true, which suppresses
        // idle timeout in IsTimeOut(). NotifyDrainComplete → CloseAfterWrite
        // takes over the connection lifecycle once all bytes are flushed.
        if (session_->HasDeferredOutput()) {
            session_->ResumeOutput();
        }
        // Only signal drain completion if the transport output buffer is
        // also empty. SendPendingFrames may have written response/GOAWAY
        // bytes that haven't been flushed to the kernel yet (slow client,
        // backpressure). NotifyDrainComplete fires drain_complete_cb_
        // which releases WaitForH2Drain → NetServer::Stop proceeds →
        // StopEventLoop can run before the buffered bytes are written.
        // When the buffer IS non-empty, OnSendComplete will fire once
        // the write completes and re-check this same condition — at that
        // point OutputBufferSize() is guaranteed 0 because OnSendComplete
        // only fires on a fully-drained buffer.
        if (!session_->HasDeferredOutput() && !session_->WantWrite() &&
            conn_->OutputBufferSize() == 0) {
            NotifyDrainComplete();
        }
        return;
    }

    // Normal operation or shutdown with active streams remaining:
    // recompute deadline so it tracks the oldest incomplete stream,
    // or clears it when no streams remain (idle keep-alive).
    UpdateDeadline();
}

HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender
Http2ConnectionHandler::CreateStreamingResponseSender(
    int32_t stream_id,
    std::function<bool()> claim_response,
    std::function<void()> release_response_claim,
    std::function<void(int, uint64_t, std::string)> finalize_request) {
    std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
    auto finalize_with_unregister =
        [weak_self, stream_id, finalize_request = std::move(finalize_request)]
            (int status_code, uint64_t bytes_sent, std::string error_type) {
            if (auto self = weak_self.lock()) {
                self->active_stream_sender_impls_.erase(stream_id);
            }
            if (finalize_request) {
                finalize_request(status_code, bytes_sent,
                                  std::move(error_type));
            }
        };
    auto impl = std::make_shared<H2StreamingResponseSenderImpl>(
        weak_from_this(), stream_id, std::move(claim_response),
        std::move(release_response_claim),
        std::move(finalize_with_unregister));
    active_stream_sender_impls_[stream_id] = impl;
    return HTTP_CALLBACKS_NAMESPACE::StreamingResponseSender(std::move(impl));
}

bool Http2ConnectionHandler::SendInterimResponse(
    int32_t stream_id, int status_code,
    const std::vector<std::pair<std::string, std::string>>& headers) {
    // Dispatcher-thread-only contract. An off-thread caller would race
    // nghttp2's non-thread-safe session state against sync request
    // processing, so refuse rather than silently corrupting the session.
    if (!conn_) return false;
    // Off-dispatcher callers (async handlers resuming on a worker
    // thread after an upstream completion) auto-hop so the API is
    // actually usable from async code — consistent with HTTP/1.1.
    // Previously this returned false and logged a warn, which meant
    // any real-world async handler could never emit 103 Early Hints
    // because it had no public dispatcher handle to satisfy a manual
    // RunOnDispatcher() requirement. The hopped re-entry runs on the
    // dispatcher and either submits (stream still open, no final
    // response yet) or drops silently (stream closed, final already
    // submitted) — matching the sync-on-dispatcher code path.
    if (!conn_->IsOnDispatcherThread()) {
        std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
        auto headers_copy = headers;
        conn_->RunOnDispatcher(
            [weak_self, stream_id, status_code,
             headers_copy = std::move(headers_copy)]() {
            if (auto self = weak_self.lock()) {
                self->SendInterimResponse(stream_id, status_code, headers_copy);
            }
        });
        return true;  // queued; actual drop/emit decided on dispatcher
    }
    if (!session_) {
        logging::Get()->debug(
            "H2 SendInterimResponse on destroyed session stream={}; drop",
            stream_id);
        return false;
    }
    if (session_->SubmitInterimHeaders(stream_id, status_code, headers) != 0) {
        return false;
    }
    // Flush EXCEPT when we're inside nghttp2_session_mem_recv2 — an
    // inline sync handler emitting a 103 would otherwise cause a
    // reentrant mem_send2 call (the same hazard the flood branches
    // avoid). OnRawData's tail always flushes after ReceiveData
    // returns, so the 103 still reaches the wire without an inline
    // flush here. Non-recv contexts (async completion, worker-hop
    // re-entry) need the inline flush because no outer code guarantees
    // a follow-up flush.
    if (!session_->InReceiveData()) {
        session_->SendPendingFrames();
    }
    return true;
}

int32_t Http2ConnectionHandler::PushResource(
    int32_t parent_stream_id,
    const std::string& method, const std::string& scheme,
    const std::string& authority, const std::string& path,
    const HttpResponse& response) {
    if (!conn_) return -1;
    if (!conn_->IsOnDispatcherThread()) {
        logging::Get()->debug(
            "PushResource called off dispatcher parent={}; drop",
            parent_stream_id);
        return -1;
    }
    if (!session_) {
        logging::Get()->debug(
            "PushResource on destroyed session parent={}; drop",
            parent_stream_id);
        return -1;
    }
    if (shutdown_requested_.load(std::memory_order_acquire)) {
        logging::Get()->debug(
            "PushResource: shutdown requested parent={}", parent_stream_id);
        return -1;
    }
    int32_t promised = session_->SubmitPushPromise(
        parent_stream_id, method, scheme, authority, path, response);
    // NOTE: stream-counter accounting (local_stream_count_ and the
    // server-wide active_h2_streams_) is handled inside
    // Http2Session::CreateServerInitiatedStream via the shared
    // stream_open_callback, symmetric with the close path. We must NOT
    // increment here or the counters would drift +1 per push.

    // Flush EXCEPT when we're inside nghttp2_session_mem_recv2. See
    // SendInterimResponse above for the same reasoning — an inline
    // sync handler issuing a push must not reenter mem_send2. The
    // OnRawData tail flushes after ReceiveData returns, so the
    // PUSH_PROMISE + response still reach the wire.
    if (!session_->InReceiveData()) {
        session_->SendPendingFrames();
    }
    return promised;
}

void Http2ConnectionHandler::NotifyDrainComplete() {
    if (drain_notified_) return;
    drain_notified_ = true;
    logging::Get()->debug("H2 drain complete fd={}", conn_ ? conn_->fd() : -1);
    resume_scheduled_ = false;  // no more resumes needed
    conn_->CloseAfterWrite();
    if (drain_complete_cb_) {
        try { drain_complete_cb_(); }
        catch (const std::exception& e) {
            logging::Get()->error("Exception in H2 drain-complete callback: {}", e.what());
        }
        catch (...) {
            logging::Get()->error("Unknown exception in H2 drain-complete callback");
        }
    }
}

void Http2ConnectionHandler::OnSendComplete() {
    if (!session_) return;
    // Suppress during Initialize() — SendServerPreface can trigger this
    // callback synchronously before initial_data is processed.
    if (initializing_) return;

    // If deferred output exists, resume — pull remaining frames from nghttp2.
    if (session_->HasDeferredOutput()) {
        if (resume_scheduled_) return;
        resume_scheduled_ = true;
        std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
        conn_->RunOnDispatcher([weak_self]() {
            auto self = weak_self.lock();
            if (!self) return;
            self->resume_scheduled_ = false;
            if (!self->session_) return;
            self->session_->ResumeOutput();
            // If ResumeOutput added bytes, the next OnSendComplete (buffer
            // empty) will re-check. But if it was a no-op (mem_send2==0 and
            // buffer already empty), no write event will fire, so check now.
            if (self->conn_->OutputBufferSize() == 0) {
                self->OnSendComplete();  // re-enter — resume_scheduled_ is false
            }
        });
        return;
    }

    NotifyActiveStreamSendersWriteComplete();

    // Output buffer drained to zero AND no deferred nghttp2 frames AND
    // nghttp2 has nothing more to send. All bytes are on the wire.
    // If shutdown drain is active and all streams completed, drain is done.
    if (shutdown_requested_.load(std::memory_order_acquire) &&
        session_->ActiveStreamCount() == 0 &&
        !resume_scheduled_ &&
        !session_->HasDeferredOutput() &&
        !session_->WantWrite()) {
        NotifyDrainComplete();
    }
}

void Http2ConnectionHandler::OnWriteProgress(size_t remaining_bytes) {
    if (!session_ || initializing_) return;
    // Resume deferred output when buffer drops below the high watermark.
    // This lets multiplexed streams make progress without waiting for the
    // buffer to fully drain to zero.
    if (session_->HasDeferredOutput() &&
        remaining_bytes <= session_->OutputHighWatermark()) {
        if (resume_scheduled_) return;
        resume_scheduled_ = true;
        std::weak_ptr<Http2ConnectionHandler> weak_self = weak_from_this();
        conn_->RunOnDispatcher([weak_self]() {
            auto self = weak_self.lock();
            if (!self) return;
            self->resume_scheduled_ = false;
            if (self->session_) {
                self->session_->ResumeOutput();
            }
            self->NotifyActiveStreamSendersWriteProgress(
                self->conn_ ? self->conn_->OutputBufferSize() : 0);
        });
        return;
    }
    NotifyActiveStreamSendersWriteProgress(remaining_bytes);
}

void Http2ConnectionHandler::NotifyActiveStreamSendersWriteProgress(
    size_t remaining_bytes) {
    for (auto it = active_stream_sender_impls_.begin();
         it != active_stream_sender_impls_.end();) {
        if (auto impl = it->second.lock()) {
            impl->OnDownstreamWriteProgress(remaining_bytes);
            ++it;
        } else {
            it = active_stream_sender_impls_.erase(it);
        }
    }
}

void Http2ConnectionHandler::NotifyActiveStreamSendersWriteComplete() {
    for (auto it = active_stream_sender_impls_.begin();
         it != active_stream_sender_impls_.end();) {
        if (auto impl = it->second.lock()) {
            impl->OnDownstreamWriteComplete();
            ++it;
        } else {
            it = active_stream_sender_impls_.erase(it);
        }
    }
}


void Http2ConnectionHandler::UpdateDeadline() {
    if (!session_) return;

    auto oldest = session_->OldestIncompleteStreamStart();
    bool has_incomplete =
        (oldest != std::chrono::steady_clock::time_point::max());
    bool has_active = (session_->ActiveStreamCount() > 0);

    // Fallback heartbeat interval used when request_timeout_sec is disabled
    // (0) but active streams still need idle_timeout suppression.
    static constexpr int ASYNC_HEARTBEAT_FALLBACK_SEC = 60;

    if (has_incomplete && request_timeout_sec_ > 0) {
        // Per-stream request-parsing timeout — anchor at the oldest
        // incomplete stream's creation time. New streams cannot extend
        // the deadline for older stalled streams.
        auto deadline = oldest + std::chrono::seconds(request_timeout_sec_);
        if (!deadline_armed_ || deadline != last_deadline_) {
            conn_->SetDeadline(deadline);
            deadline_armed_ = true;
            last_deadline_ = deadline;
        }
    } else if (has_active) {
        // Either:
        //  (a) has_incomplete && request_timeout_sec_ == 0 — no hard parse
        //      timeout, but we still need to suppress idle_timeout so
        //      slow-but-legitimate parses aren't dropped.
        //  (b) !has_incomplete — all streams are past parsing and waiting
        //      on async handler work (e.g., proxy upstream response).
        // In both cases, arm a rolling heartbeat deadline from NOW. The
        // actual response-wait bound is enforced by the handler itself
        // (proxy.response_timeout_ms for proxies). When this heartbeat
        // fires and streams are still active, the timeout callback
        // re-arms it — effectively a keep-alive.
        //
        // NOTE: This branch is ALSO reached when request_timeout_sec_ == 0
        // and has_incomplete is true. Without this, a stale heartbeat
        // from a prior "all-active" state could expire and keep firing
        // the callback every scan tick, because the incomplete branch
        // above wouldn't touch the deadline — creating a tight retry
        // loop where the deadline stays in the past.
        int heartbeat_sec = request_timeout_sec_ > 0
                          ? request_timeout_sec_
                          : ASYNC_HEARTBEAT_FALLBACK_SEC;
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(heartbeat_sec);
        conn_->SetDeadline(deadline);
        deadline_armed_ = true;
        last_deadline_ = deadline;
    } else if (deadline_armed_ && session_->LastStreamId() > 0) {
        // No active streams at all — idle keep-alive, let idle_timeout
        // take over.
        conn_->ClearDeadline();
        deadline_armed_ = false;
    }
    // If no streams ever opened (preface-only), keep the initial deadline.
}
