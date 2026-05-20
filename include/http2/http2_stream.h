#pragma once

#include "http/http_request.h"
#include "http/http_response.h"
#include "http/route_options.h"
// <string>, <cstdint>, <memory>, <vector> provided by common.h (via http_request.h)

class ResponseDataSource {
public:
    virtual ~ResponseDataSource() = default;
    virtual ssize_t ReadChunk(uint8_t* buf, size_t length,
                              uint32_t* data_flags) = 0;
};

class BufferedResponseDataSource final : public ResponseDataSource {
public:
    // Result of the trailer-submit callable invoked at EOF. Mirrors
    // Http2Session::SubmitTrailersResult; declared as an int here to
    // avoid pulling the session header into this lightweight stream
    // header. The session-side helper translates the enum to/from int
    // when binding the callback. Values match Http2Session::
    // SubmitTrailersResult::{OK, NoTrailersSubmitted, NoSuchStream,
    // InvalidTrailer, SubmitFailed}.
    using TrailerSubmitFn = std::function<int(
        const std::vector<std::pair<std::string, std::string>>&)>;

    explicit BufferedResponseDataSource(std::string body)
        : body_(std::move(body)) {}

    // Attach trailer-submit hook so EOF fires nghttp2_submit_trailer at
    // the correct nghttp2 phase (inside the data-source read callback,
    // after the final DATA frame's bytes are committed). Calling
    // submit_trailer earlier — eagerly from the SubmitResponse path —
    // queues the trailer HEADERS frame against a stream nghttp2 has not
    // yet sent END_STREAM transitions for, which is rejected at
    // send-time. The streaming sender uses this same pattern (see
    // http2_connection_handler.cc StreamingH2DataSource::EmitEofFlags_).
    void SetPendingTrailers(
        std::vector<std::pair<std::string, std::string>> trailers,
        TrailerSubmitFn submit_fn) {
        pending_trailers_ = std::move(trailers);
        trailer_submit_ = std::move(submit_fn);
    }

    ssize_t ReadChunk(uint8_t* buf, size_t length,
                      uint32_t* data_flags) override;

private:
    std::string body_;
    size_t offset_ = 0;
    std::vector<std::pair<std::string, std::string>> pending_trailers_;
    TrailerSubmitFn trailer_submit_;
};

class Http2Stream {
public:
    // Stream states (RFC 9113 Section 5.1)
    enum class State {
        IDLE,
        OPEN,
        HALF_CLOSED_REMOTE,   // Client sent END_STREAM
        HALF_CLOSED_LOCAL,    // Server sent END_STREAM
        CLOSED
    };

    explicit Http2Stream(int32_t stream_id);
    ~Http2Stream();

    // Non-copyable, movable
    Http2Stream(const Http2Stream&) = delete;
    Http2Stream& operator=(const Http2Stream&) = delete;
    Http2Stream(Http2Stream&&) = default;
    Http2Stream& operator=(Http2Stream&&) = default;

    // Header accumulation (called from nghttp2 on_header_callback).
    // Handles pseudo-headers (:method, :path, :scheme, :authority).
    // Returns 0 on success, -1 if the header value is invalid (e.g., bad content-length).
    int AddHeader(const std::string& name, const std::string& value);

    // Body accumulation (called from nghttp2 on_data_chunk_recv_callback)
    void AppendBody(const char* data, size_t len);

    // Mark headers complete (END_HEADERS received)
    void MarkHeadersComplete();

    // Mark stream as END_STREAM received from client
    void MarkEndStream();
    bool IsEndStreamReceived() const { return end_stream_received_; }

    // Check if request is ready for dispatch
    bool IsRequestComplete() const;

    // State transitions
    void SetState(State new_state);
    State GetState() const { return state_; }
    bool IsClosed() const { return state_ == State::CLOSED; }

    // Accessors
    int32_t StreamId() const { return stream_id_; }
    HttpRequest& GetRequest() { return request_; }
    const HttpRequest& GetRequest() const { return request_; }
    HttpRequest* GetRequestPtr() { return &request_; }
    const HttpRequest* GetRequestPtr() const { return &request_; }

    // Per-stream request mode resolved at HEADERS-complete.
    http::RouteRequestMode route_mode() const { return route_mode_; }
    void set_route_mode(http::RouteRequestMode m) { route_mode_ = m; }

    // Pending request trailers accumulated during the trailer HEADERS block.
    // At END_STREAM the session moves these into body_stream via
    // PushTrailersAndClose; handlers read them through BodyStream::Trailers().
    std::vector<std::pair<std::string, std::string>>& pending_trailers() {
        return pending_trailers_;
    }

    // Sub-threshold WINDOW_UPDATE batching. Bytes consumed by the outbound
    // Read() path accumulate here; when the threshold is reached (or at
    // stream end), ConsumeStreamingRequestBytes / ForceFlushStreamConsume
    // emits the WINDOW_UPDATE and resets the counter.
    void AccumulateConsumedBytes(size_t n) {
        consumed_since_last_window_update_ += n;
    }
    size_t consumed_since_last_window_update() const {
        return consumed_since_last_window_update_;
    }
    void reset_consumed_since_last_window_update() {
        consumed_since_last_window_update_ = 0;
    }

    // Bytes recv'd-and-queued minus bytes credited back to nghttp2.
    // Residue is refunded to the connection window on abort/RST per
    // RFC 9113 §6.9.1.
    void AddRecvBytesUncredited(size_t n) { recv_bytes_uncredited_ += n; }
    void SubRecvBytesUncredited(size_t n) {
        recv_bytes_uncredited_ = (recv_bytes_uncredited_ > n)
            ? (recv_bytes_uncredited_ - n) : 0;
    }
    size_t recv_bytes_uncredited() const { return recv_bytes_uncredited_; }
    void reset_recv_bytes_uncredited() { recv_bytes_uncredited_ = 0; }

    // Latched by the body_stream high-water callback; suppresses
    // WINDOW_UPDATE emission until low-water clears it, so the peer's
    // per-stream window drains.
    void SetWindowUpdateSuspended(bool s) { window_update_suspended_ = s; }
    bool IsWindowUpdateSuspended() const { return window_update_suspended_; }

    // Track response state
    bool IsResponseHeadersSent() const { return response_headers_sent_; }
    void MarkResponseHeadersSent() { response_headers_sent_ = true; }
    bool IsResponseComplete() const { return response_complete_; }
    void MarkResponseComplete() { response_complete_ = true; }

    // Final (>=200) response has been handed to nghttp2. Tracked separately
    // from response_headers_sent_ because that flag is also set by the
    // upcoming SubmitInterimHeaders path for non-final 1xx responses.
    // SubmitInterimHeaders refuses to submit when this is true so a stray
    // late interim cannot reopen a stream nghttp2 considers half-closed.
    // Dispatcher-thread-only — no synchronization needed.
    bool FinalResponseSubmitted() const { return final_response_submitted_; }
    void MarkFinalResponseSubmitted() { final_response_submitted_ = true; }

    // Streaming-route body-size enforcement: set in OnDataChunkRecvCallback
    // when the inbound body exceeds max_body_size. The handler will deliver
    // a 413 response via the normal async path; SubmitResponse must then
    // queue a RST_STREAM AFTER the response has been serialized so the
    // peer can't keep streaming bytes into a half-closed stream slot. A
    // direct RST_STREAM submission at chunk-recv time would transition the
    // stream to CLOSING in nghttp2 (third_party/nghttp2/nghttp2_session.c:1164)
    // and cancel the pending 413 — see the analogous fix at
    // server/http2_session.cc::DispatchStreamRequestStreaming for the
    // deferred-RST pattern. Dispatcher-thread-only.
    bool RstPendingAfterResponse() const { return rst_pending_after_response_; }
    void MarkRstPendingAfterResponse() { rst_pending_after_response_ = true; }

    // Body size tracking for limit enforcement
    size_t AccumulatedBodySize() const { return accumulated_body_size_; }

    // Header size tracking (name + value + 32 per RFC 7541 Section 4.1).
    // Tracks per header block (reset between request headers and trailers).
    size_t AccumulatedHeaderSize() const { return accumulated_header_size_; }
    void AddHeaderBytes(size_t name_len, size_t value_len) {
        accumulated_header_size_ += name_len + value_len + 32;
    }
    void ResetHeaderSize() { accumulated_header_size_ = 0; }

    // Mark stream as rejected (RST_STREAM sent) — prevents dispatch
    void MarkRejected() { rejected_ = true; }
    bool IsRejected() const { return rejected_; }

    // Track whether the incomplete-stream counter was already decremented
    // for this stream (by DispatchStreamRequest). Prevents double-decrement
    // in OnStreamCloseCallback. Also anchors the async-deferred safety
    // cap timer — the moment a stream transitions from "being parsed"
    // to "awaiting async response", so that slow uploads do not eat
    // into the handler's own response budget.
    void MarkCounterDecremented() {
        counter_decremented_ = true;
        dispatched_at_ = std::chrono::steady_clock::now();
    }
    bool IsCounterDecremented() const { return counter_decremented_; }

    // Pseudo-header presence tracking (required for validation)
    bool HasPath() const { return has_path_; }
    bool HasScheme() const { return has_scheme_; }
    const std::string& Scheme() const { return scheme_; }

    // Content-length tracking
    bool HasContentLength() const { return has_content_length_; }

    // :authority tracking (for conflict detection with host header)
    bool HasAuthority() const { return has_authority_; }
    const std::string& Authority() const { return authority_; }

    // When this stream was created (for oldest-incomplete-stream timeout)
    std::chrono::steady_clock::time_point CreatedAt() const { return created_at_; }

    // When this stream was dispatched (counter decremented) — used as the
    // baseline for the async-deferred safety cap so that slow upload time
    // does not count against the handler's response budget. Returns
    // steady_clock::time_point::max() if the stream was never dispatched.
    std::chrono::steady_clock::time_point DispatchedAt() const { return dispatched_at_; }

    // Owns the ResponseDataSource for this stream's response body.
    // nghttp2 holds a raw pointer to it via nghttp2_data_source.ptr;
    // we keep ownership here so it is freed when the stream is destroyed.
    void SetDataSource(std::shared_ptr<ResponseDataSource> src) {
        data_source_ = std::move(src);
    }

private:
    int32_t stream_id_;
    State state_ = State::IDLE;
    HttpRequest request_;
    bool headers_complete_ = false;
    bool end_stream_received_ = false;
    bool response_headers_sent_ = false;
    bool response_complete_ = false;
    bool final_response_submitted_ = false;
    bool rst_pending_after_response_ = false;
    size_t accumulated_body_size_ = 0;
    size_t accumulated_header_size_ = 0;
    bool rejected_ = false;
    bool counter_decremented_ = false;
    bool has_content_length_ = false;
    bool seen_regular_header_ = false;  // true after first non-pseudo header
    bool has_method_ = false;
    bool has_path_ = false;
    bool has_scheme_ = false;
    std::string scheme_;
    bool has_authority_ = false;
    std::string authority_;
    std::shared_ptr<ResponseDataSource> data_source_;
    std::chrono::steady_clock::time_point created_at_;
    // Sentinel = max() when the stream has not been dispatched yet.
    // Anchors the async-deferred safety cap so body-upload time is not
    // counted against the handler's response budget.
    std::chrono::steady_clock::time_point dispatched_at_ =
        std::chrono::steady_clock::time_point::max();

    // Streaming-route request mode (resolved at HEADERS-complete via
    // resolve_route_options_callback). Defaults to Buffered so the
    // existing code paths are unaffected when streaming is not configured.
    http::RouteRequestMode route_mode_ = http::RouteRequestMode::Buffered;

    // Accumulates trailer name/value pairs from the per-header callback.
    // At END_STREAM these are moved into the body_stream via
    // PushTrailersAndClose; handlers access them through
    // BodyStream::Trailers() once END_OF_STREAM is observed.
    std::vector<std::pair<std::string, std::string>> pending_trailers_;

    // Bytes consumed by the consumer since the last WINDOW_UPDATE emission.
    // Threshold-batched to avoid per-chunk WINDOW_UPDATE floods.
    size_t consumed_since_last_window_update_ = 0;

    // Bytes recv'd on streaming DATA that have not yet been credited back to
    // nghttp2 via consume_stream/consume_connection. See AddRecvBytesUncredited.
    size_t recv_bytes_uncredited_ = 0;

    // Latched true when body_stream crosses the high-water mark; suppresses
    // WINDOW_UPDATE emission via ConsumeStreamingRequestBytes so the peer's
    // per-stream window drains and back-pressure flows upstream.
    bool window_update_suspended_ = false;
};
