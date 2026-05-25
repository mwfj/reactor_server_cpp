#include "http2/http2_session.h"
#include "http2/http2_connection_handler.h"
#include "grpc/grpc_synthesis.h"
#include "grpc/grpc_web_bridge.h"
#include "http/http_response.h"
#include "http/http_server.h"  // HttpServer::FinalizeIfSnapshot
#include "http/http_status.h"
#include "http/http2_trailer_sanitizer.h"
#include "http/body_stream_impl.h"
#include "log/logger.h"

#include <nghttp2/nghttp2.h>

// --- nghttp2 Pimpl ---

struct Http2Session::Impl {
    nghttp2_session* session = nullptr;
    nghttp2_session_callbacks* callbacks = nullptr;
    nghttp2_option* option = nullptr;

    ~Impl() {
        if (session) nghttp2_session_del(session);
        if (callbacks) nghttp2_session_callbacks_del(callbacks);
        if (option) nghttp2_option_del(option);
    }
};

// Construct and wire a ChunkQueueBodyStream for an inbound H2 streaming
// route. Captures the producer-side dispatcher and installs the
// session-level callbacks (on_bytes_consumed → ConsumeStreamingRequestBytes;
// on_above_high_water / on_below_low_water → Suspend/Resume per-stream
// WINDOW_UPDATE batching). Returns nullptr when the connection or its
// dispatcher is unavailable — caller must reject the stream rather than
// fall back to inline off-dispatcher calls. Used by both the normal
// HEADERS-complete streaming dispatch and the pre-dispatch CL-overflow
// 413 path (docs/streaming_request.md §body-size enforcement).
static std::shared_ptr<http::ChunkQueueBodyStream>
CreateStreamingBodyStreamForRecv(Http2Session* self, int32_t stream_id) {
    auto owner = self->Owner();
    auto cc = owner ? owner->GetConnection() : nullptr;
    if (!cc) return nullptr;
    auto owner_weak = self->WeakOwner();

    http::ChunkQueueBodyStream::Config bscfg;
    bscfg.high_water_bytes = self->StreamingHighWaterBytes();
    bscfg.low_water_bytes  = self->StreamingLowWaterBytes();
    bscfg.producer_dispatcher = cc->dispatcher_ptr();
    // on_bytes_consumed: drain-time WINDOW_UPDATE emission. The helper
    // batches sub-threshold drains and flushes the queued frame to the
    // wire internally (gated on !InReceiveData). Sub-threshold accumulated
    // bytes are force-flushed at stream EOS/abort sites so the
    // connection-level window never permanently leaks.
    auto thr = self->StreamingWindowUpdateBytes();
    bscfg.on_bytes_consumed =
        [owner_weak, stream_id, thr](size_t n) {
            auto handler = owner_weak.lock();
            if (!handler) return;
            auto s = handler->GetSession();
            if (!s) return;
            s->ConsumeStreamingRequestBytes(stream_id, n, thr);
        };
    // Cross high-water: latch WINDOW_UPDATE suppression on the session so
    // the peer's per-stream window drains.
    bscfg.on_above_high_water =
        [owner_weak, stream_id]() {
            auto handler = owner_weak.lock();
            if (!handler) return;
            auto s = handler->GetSession();
            if (!s) return;
            s->SuspendWindowUpdateForStream(stream_id);
        };
    // Cross low-water: clear suspension and catch peer up with
    // accumulated credit.
    bscfg.on_below_low_water =
        [owner_weak, stream_id]() {
            auto handler = owner_weak.lock();
            if (!handler) return;
            auto s = handler->GetSession();
            if (!s) return;
            s->ResumeWindowUpdateForStream(stream_id);
        };
    return std::make_shared<http::ChunkQueueBodyStream>(std::move(bscfg));
}

// Data source read callback: nghttp2 calls this to pull response body chunks.
static ssize_t DataSourceReadCallback(
    nghttp2_session* /*session*/, int32_t /*stream_id*/,
    uint8_t* buf, size_t length, uint32_t* data_flags,
    nghttp2_data_source* source, void* /*user_data*/) {

    if (!source || !source->ptr) {
        logging::Get()->error("H2 data source callback invoked with null source");
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    auto* src = static_cast<ResponseDataSource*>(source->ptr);
    return src->ReadChunk(buf, length, data_flags);
}

bool IsForbiddenSubmittedResponseHeader(const std::string& lower_name,
                                        bool strip_trailer) {
    if (lower_name == "connection" || lower_name == "keep-alive" ||
        lower_name == "proxy-connection" || lower_name == "te" ||
        lower_name == "transfer-encoding" || lower_name == "upgrade" ||
        lower_name == "content-length" ||
        (lower_name.size() >= 6 && lower_name.compare(0, 6, "proxy-") == 0)) {
        return true;
    }
    if (strip_trailer && lower_name == "trailer") {
        return true;
    }
    return !lower_name.empty() && lower_name.front() == ':';
}

// --- Static nghttp2 callback functions ---
// Each retrieves Http2Session* via nghttp2_session_get_user_data().

static int OnBeginHeadersCallback(
    nghttp2_session* session, const nghttp2_frame* frame, void* user_data) {
    auto* self = static_cast<Http2Session*>(user_data);

    if (frame->hd.type != NGHTTP2_HEADERS) {
        return 0;
    }

    if (frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        // During shutdown drain, reject new streams. Control frames
        // (WINDOW_UPDATE, SETTINGS, RST_STREAM) are still processed so
        // in-flight responses can complete.
        // Also check owner's shutdown_requested_ for the race window where
        // the atomic flag is set but GOAWAY hasn't been submitted yet.
        auto owner = self->Owner();
        // During Initialize (initializing_), don't reject streams based on
        // owner's shutdown flag — the initial_data contains pre-shutdown
        // requests that should be processed. The shutdown replay at the end
        // of Initialize sends GOAWAY after those requests are dispatched.
        bool owner_shutting_down = owner && owner->IsShutdownRequested()
                                   && !owner->IsInitializing();
        // Don't use IsCloseDeferred() here — it's also set on peer EOF,
        // and streams in the same read batch as FIN should be serviced.
        bool shutdown_in_progress = self->IsGoawaySent() ||
            owner_shutting_down;
        if (shutdown_in_progress) {
            logging::Get()->debug("H2 stream {} rejected during shutdown fd={}",
                                  frame->hd.stream_id, self->GetConnection()->fd());
            nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                      frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
            return 0;
        }

        // New request — create stream
        int32_t stream_id = frame->hd.stream_id;
        auto* stream = self->CreateStream(stream_id);
        if (!stream) {
            logging::Get()->error("H2 failed to create stream {} fd={}",
                                  stream_id, self->GetConnection()->fd());
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        stream->SetState(Http2Stream::State::OPEN);
    } else {
        // Trailer headers — reset per-block header size counter.
        // SETTINGS_MAX_HEADER_LIST_SIZE applies per header block, not
        // cumulatively across all header blocks on a stream.
        auto* stream = self->FindStream(frame->hd.stream_id);
        if (stream) {
            stream->ResetHeaderSize();
        }
    }

    return 0;
}

static int OnHeaderCallback(
    nghttp2_session* session, const nghttp2_frame* frame,
    const uint8_t* name, size_t namelen,
    const uint8_t* value, size_t valuelen,
    uint8_t /*flags*/, void* user_data) {

    auto* self = static_cast<Http2Session*>(user_data);

    if (frame->hd.type != NGHTTP2_HEADERS) {
        return 0;
    }

    auto* stream = self->FindStream(frame->hd.stream_id);
    if (!stream) return 0;

    // Skip remaining headers if this stream was already rejected (RST queued).
    // Without this, a malformed HEADERS block continues accumulating strings
    // past the configured limit until the block ends.
    if (stream->IsRejected()) {
        logging::Get()->debug("H2 stream {} rejected, skipping header fd={}",
                              frame->hd.stream_id, self->GetConnection()->fd());
        return 0;
    }

    std::string hdr_name(reinterpret_cast<const char*>(name), namelen);
    std::string hdr_value(reinterpret_cast<const char*>(value), valuelen);

    // Helper: mark stream rejected, submit RST_STREAM(PROTOCOL_ERROR), return 0.
    // We use explicit RST + return 0 instead of NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE
    // because TEMPORAL makes nghttp2 send RST(INTERNAL_ERROR), which misrepresents
    // client protocol violations as server faults. MarkRejected() prevents
    // OnFrameRecvCallback from dispatching the malformed request.
    auto reject_protocol_error = [&]() -> int {
        // Only count as a request for initial headers, not trailers
        if (!stream->IsRejected() && !stream->GetRequest().headers_complete
            && self->Callbacks().request_count_callback)
            self->Callbacks().request_count_callback();
        stream->MarkRejected();
        nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                  frame->hd.stream_id, NGHTTP2_PROTOCOL_ERROR);
        return 0;
    };

    // Helper: when a trailer-context rejection fires (forbidden field,
    // header-list overflow during HCAT_HEADERS), the streaming handler is
    // already dispatched and may be parked in BodyStream::Read() /
    // WaitForData(). The OnFrameRecv trailer branch is gated on
    // !IsRejected so once we MarkRejected here it silently skips its
    // PushTrailersAndClose / CloseEmpty path — leaving the handler hung.
    // Abort the body_stream so the handler unblocks with ABORTED, clear
    // any partial trailers we'd accumulated under the assumption the
    // block would complete cleanly, and refund the per-stream flow
    // control residue before RST. Caller MUST ensure frame->headers.cat
    // != NGHTTP2_HCAT_REQUEST — request-header rejection paths have no
    // body_stream to abort.
    auto reject_trailer_block = [&](uint32_t error_code,
                                    const char* abort_reason) -> int {
        if (stream->route_mode() == http::RouteRequestMode::Streaming) {
            auto* body_stream = stream->GetRequest().body_stream.get();
            if (body_stream) body_stream->Abort(abort_reason);
            self->FinalizeAbortedStreamFlowControl(frame->hd.stream_id);
        }
        stream->pending_trailers().clear();
        stream->MarkRejected();
        nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                  frame->hd.stream_id, error_code);
        return 0;
    };

    // Enforce max_header_list_size on ALL header frames (request + trailers).
    // RFC 7541 Section 4.1: entry size = name + value + 32.
    // nghttp2 advertises this in SETTINGS but does NOT enforce it on the receive side.
    stream->AddHeaderBytes(namelen, valuelen);
    if (self->MaxHeaderListSize() > 0 &&
        stream->AccumulatedHeaderSize() > self->MaxHeaderListSize()) {
        logging::Get()->warn("HTTP/2 stream {} header list size ({}) exceeds limit ({})",
                             frame->hd.stream_id, stream->AccumulatedHeaderSize(),
                             self->MaxHeaderListSize());
        // Trailer-context overflow: streaming handler may be parked on
        // body_stream — route through the trailer-cleanup helper.
        if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
            return reject_trailer_block(NGHTTP2_ENHANCE_YOUR_CALM,
                                        "trailer_header_list_overflow");
        }
        // Request-context overflow: body_stream doesn't exist yet (streaming
        // dispatch happens in OnFrameRecv after all headers parse).
        if (!stream->IsRejected() && !stream->GetRequest().headers_complete
            && self->Callbacks().request_count_callback)
            self->Callbacks().request_count_callback();
        stream->MarkRejected();
        nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                  frame->hd.stream_id, NGHTTP2_ENHANCE_YOUR_CALM);
        return 0;
    }

    // RFC 9113 Section 8.1 / RFC 9110 Section 6.5.1: trailers MUST NOT
    // contain pseudo-headers or fields used for message framing, routing,
    // authentication, or representation metadata that must precede the
    // body. Route every trailer field through the shared sanitizer so the
    // forbidden set stays in one place (include/http/http2_trailer_sanitizer.h);
    // diverging local lists are how `trailer` ended up silently accepted
    // on the streaming path before this gate ran the sanitizer.
    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        auto result = http::SanitizeHttp2TrailerField(hdr_name, hdr_value);
        if (result.classification == http::H2TrailerClassification::Forbidden) {
            logging::Get()->warn(
                "HTTP/2 stream {} forbidden field in trailers: {}",
                frame->hd.stream_id, hdr_name);
            return reject_trailer_block(NGHTTP2_PROTOCOL_ERROR,
                                        "forbidden_trailer_field");
        }
        // Valid trailer — accumulate for streaming routes; buffered routes
        // do not forward request trailers to handlers, so the field is
        // discarded after classification.
        if (stream->route_mode() == http::RouteRequestMode::Streaming) {
            stream->pending_trailers().emplace_back(
                std::move(result.lower_name), hdr_value);
        }
        return 0;
    }

    // --- Request headers below ---

    // Validate forbidden HTTP/2 connection-level headers (RFC 9113 Section 8.2.2)
    if (hdr_name == "connection" || hdr_name == "keep-alive" ||
        hdr_name == "proxy-connection" || hdr_name == "transfer-encoding" ||
        hdr_name == "upgrade") {
        logging::Get()->warn("HTTP/2 stream {} received forbidden header: {}",
                             frame->hd.stream_id, hdr_name);
        return reject_protocol_error();
    }

    // TE header: only "trailers" is allowed in HTTP/2 (RFC 9113 Section 8.2.2).
    // Trim OWS (RFC 9110 Section 5.5) and compare case-insensitively.
    if (hdr_name == "te") {
        std::string te_lower = hdr_value;
        // Trim leading/trailing whitespace (OWS = SP / HTAB)
        size_t start = te_lower.find_first_not_of(" \t");
        size_t end = te_lower.find_last_not_of(" \t");
        if (start != std::string::npos) {
            te_lower = te_lower.substr(start, end - start + 1);
        }
        std::transform(te_lower.begin(), te_lower.end(), te_lower.begin(), [](unsigned char c){ return std::tolower(c); });
        if (te_lower != "trailers") {
            logging::Get()->warn("HTTP/2 stream {} received invalid TE value: {}",
                                 frame->hd.stream_id, hdr_value);
            return reject_protocol_error();
        }
    }

    int add_rv = stream->AddHeader(hdr_name, hdr_value);
    if (add_rv != 0) {
        logging::Get()->warn("HTTP/2 stream {} invalid header value for: {}",
                             frame->hd.stream_id, hdr_name);
        return reject_protocol_error();
    }
    return 0;
}

static int OnDataChunkRecvCallback(
    nghttp2_session* session, uint8_t flags,
    int32_t stream_id, const uint8_t* data, size_t len, void* user_data) {

    auto* self = static_cast<Http2Session*>(user_data);
    auto* stream = self->FindStream(stream_id);
    if (!stream) return 0;

    // If the stream is already rejected AND a final response was already
    // submitted (e.g. a CL-overflow or Expect-reject synthesized a gRPC-Web
    // trailer frame), silently refund the incoming DATA chunk to the
    // connection flow-control window and skip all further processing.
    // Without this gate the body-size overflow check below fires a SECOND
    // time (because already_seen is still 0 for buffered routes that never
    // called AppendBody) and falls through the "second SubmitResponse fails
    // → RST_STREAM" path, which races the DATA frames from the already-queued
    // response and prevents the client from receiving the body.
    if (stream->IsRejected() && stream->FinalResponseSubmitted()) {
        if (len > 0) {
            int rv = nghttp2_session_consume_connection(
                session, static_cast<size_t>(len));
            if (rv != 0) {
                logging::Get()->warn(
                    "nghttp2_session_consume_connection (post-final-submitted "
                    "refund) failed stream={} bytes={} rv={} ({})",
                    stream_id, len, rv, nghttp2_strerror(rv));
            }
        }
        return 0;
    }

    // Check body size limit. Streaming uses `pushed_body_bytes`; buffered
    // uses `AccumulatedBodySize`. The two are mutually exclusive (streaming
    // never calls AppendBody; buffered never bumps pushed_body_bytes), so
    // summing them works regardless of route_mode.
    const size_t already_seen =
        stream->AccumulatedBodySize() + stream->GetRequest().pushed_body_bytes;
    // Refund a rejected DATA chunk to the connection window — under
    // NO_AUTO_WINDOW_UPDATE the peer's connection credit is not auto-refunded,
    // and repeated rejects would drain the connection (RFC 9113 §6.9.1).
    auto refund_rejected_chunk = [&](const char* reason) {
        if (len <= 0) return;
        int rv_c = nghttp2_session_consume_connection(
            session, static_cast<size_t>(len));
        if (rv_c != 0) {
            logging::Get()->warn(
                "nghttp2_session_consume_connection ({} reject) failed "
                "stream={} bytes={} rv={}",
                reason, stream_id, len, rv_c);
        }
    };
    if (self->MaxBodySize() > 0 &&
        already_seen + len > self->MaxBodySize()) {
        logging::Get()->warn("HTTP/2 stream {} body exceeds max size ({})",
                             stream_id, self->MaxBodySize());
        refund_rejected_chunk("max-body");
        // Only count if not already counted: streaming dispatch (HEADERS-
        // complete in streaming mode) bumps the counter early via
        // MarkCounterDecremented; buffered routes only count at dispatch
        // time. IsRejected covers in-band rejection (header validation);
        // IsCounterDecremented covers streaming pre-dispatch.
        if (!stream->IsRejected() &&
            !stream->IsCounterDecremented() &&
            self->Callbacks().request_count_callback) {
            self->Callbacks().request_count_callback();
        }
        // Streaming path: defer the RST_STREAM. The handler reads body_stream;
        // when Read returns ABORTED it dispatches a terminal 413 back through
        // SubmitResponse. A synchronous RST here would transition the stream
        // to NGHTTP2_STREAM_CLOSING in nghttp2 (third_party/nghttp2/
        // nghttp2_session.c:1164), and the subsequent 413 SubmitResponse
        // would be rejected by session_predicate_response_headers_send with
        // STREAM_CLOSING — client never sees the documented 413
        // (docs/streaming_request.md:86, ProxyTransaction's
        // RESULT_REQUEST_BODY_LIMIT_EXCEEDED mapping).
        //
        // Mark RstPendingAfterResponse on the stream; abort body_stream so
        // the handler observes the limit and produces the terminal response.
        // Http2ConnectionHandler::SubmitStreamResponse drains the flag after
        // SendPendingFrames has serialized the response, guaranteeing the
        // 413 reaches the wire before the RST closes the slot.
        if (stream->route_mode() == http::RouteRequestMode::Streaming) {
            auto* body_stream = stream->GetRequest().body_stream.get();
            if (body_stream) body_stream->Abort("body_size_limit_exceeded");
            stream->MarkRejected();
            stream->MarkRstPendingAfterResponse();
            // DO NOT FinalizeAbortedStreamFlowControl here — that path is
            // for streams about to RST inline; we'll refund flow control
            // when the deferred RST fires.
            return 0;
        }
        // Buffered route: no handler is running yet (dispatch is at
        // message-complete). For gRPC/gRPC-Web requests, synthesize a
        // Trailers-Only RESOURCE_EXHAUSTED response so the client gets a
        // grpc-status frame instead of an opaque RST_STREAM. Classification
        // has already run (at HEADERS-complete, line ~818) so is_grpc_web_
        // is populated on the request.
        {
            const auto& r = stream->GetRequest();
            if (r.is_grpc_ || r.is_grpc_web_) {
                HttpResponse cap_err;
                cap_err.Status(HttpStatus::PAYLOAD_TOO_LARGE, "Payload Too Large");
                GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(r, cap_err);
                GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(r, cap_err);
                if (self->SubmitResponse(stream_id, cap_err) == 0) {
                    stream->MarkRejected();
                    // If the client has not yet sent END_STREAM, the request
                    // side is still open. Defer the RST so the response
                    // reaches the wire before the stream slot is released.
                    if (!(flags & NGHTTP2_FLAG_END_STREAM)) {
                        stream->MarkRstPendingAfterResponse();
                    }
                    self->FinalizeAbortedStreamFlowControl(stream_id);
                    return 0;
                }
                // SubmitResponse failed — fall through to RST.
            }
        }
        stream->MarkRejected();
        int rv = nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                           stream_id, NGHTTP2_CANCEL);
        if (rv < 0) {
            logging::Get()->error("nghttp2_submit_rst_stream failed: {}", nghttp2_strerror(rv));
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    // Skip body accumulation on rejected streams (RST_STREAM already sent
    // or pending). Refund the connection-level window: with
    // NO_AUTO_WINDOW_UPDATE enabled, post-rejection DATA chunks would
    // otherwise drain the connection window without ever being credited
    // back (the per-stream refund is irrelevant once the stream is on the
    // way out, but the connection-level credit is shared across siblings
    // and is critical under RFC 9113 §6.9.1). This matters most for the
    // streaming deferred-RST path — the rejection window stays open until
    // SubmitStreamResponse flushes the 413 — and is still meaningful in
    // the buffered inline-RST path because additional DATA frames can be
    // processed within the same nghttp2_session_mem_recv2 call before the
    // queued RST is serialized.
    // Skip body accumulation on rejected streams (RST_STREAM already sent
    // or pending). Refund the connection-level window: with
    // NO_AUTO_WINDOW_UPDATE enabled, post-rejection DATA chunks would
    // otherwise drain the connection window without ever being credited
    // back (the per-stream refund is irrelevant once the stream is on the
    // way out, but the connection-level credit is shared across siblings
    // and is critical under RFC 9113 §6.9.1). This matters most for the
    // streaming deferred-RST path — the rejection window stays open until
    // SubmitStreamResponse flushes the 413 — and is still meaningful in
    // the buffered inline-RST path because additional DATA frames can be
    // processed within the same nghttp2_session_mem_recv2 call before the
    // queued RST is serialized.
    if (stream->IsRejected()) {
        refund_rejected_chunk("post-rejection");
        return 0;
    }

    // Reject DATA that exceeds the declared Content-Length, or any DATA
    // when content-length: 0 was declared. Without this, a malformed peer
    // can force unbounded body buffering when max_body_size is high.
    // Same mutual-exclusion logic as max-body above.
    const auto& req = stream->GetRequest();
    bool cl_violated = false;
    if (stream->HasContentLength() && len > 0) {
        if (req.content_length == 0) {
            cl_violated = true;  // content-length: 0 but non-empty DATA
        } else if (already_seen + len > req.content_length) {
            cl_violated = true;  // body exceeds declared length
        }
    }
    if (cl_violated) {
        logging::Get()->warn("HTTP/2 stream {} DATA exceeds declared content-length {}",
                             stream_id, req.content_length);
        refund_rejected_chunk("CL-overrun");
        // Only count if not already counted (see max-body branch above
        // for the same rationale).
        if (!stream->IsRejected() &&
            !stream->IsCounterDecremented() &&
            self->Callbacks().request_count_callback) {
            self->Callbacks().request_count_callback();
        }
        // Streaming path: abort the body_stream BEFORE marking rejected so
        // the outbound consumer observes ABORTED rather than EOS-on-truncation.
        // Buffered path: nothing to abort — body buffer is in-process state.
        if (stream->route_mode() == http::RouteRequestMode::Streaming) {
            auto* body_stream = stream->GetRequest().body_stream.get();
            if (body_stream) {
                body_stream->Abort("content_length_overrun");
            }
            self->FinalizeAbortedStreamFlowControl(stream_id);
        }
        stream->MarkRejected();
        int rv = nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                           stream_id, NGHTTP2_PROTOCOL_ERROR);
        if (rv < 0) {
            logging::Get()->error("nghttp2_submit_rst_stream failed: {}", nghttp2_strerror(rv));
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    if (stream->route_mode() == http::RouteRequestMode::Streaming) {
        // Streaming path: push bytes into the BodyStream queue. DO NOT
        // emit WINDOW_UPDATE here — flow-control credit is consumed only
        // when the downstream consumer drains bytes via BodyStream::Read
        // (which fires on_bytes_consumed → ConsumeStreamingRequestBytes).
        // Crediting at recv time would defeat high-water backpressure
        // (peer keeps sending while our queue fills) and double-credits
        // bytes already counted by the drain-time path.
        auto* body_stream = stream->GetRequest().body_stream.get();
        if (body_stream) {
            body_stream->Push(std::string(reinterpret_cast<const char*>(data), len));
        }
        stream->GetRequest().pushed_body_bytes += len;
        // Residue is refunded to the connection window at abort/RST via
        // FinalizeAbortedStreamFlowControl.
        stream->AddRecvBytesUncredited(static_cast<size_t>(len));
    } else {
        // Buffered path: accumulate body and manually consume the bytes so
        // the peer's flow-control window advances (auto-window-update off).
        stream->AppendBody(reinterpret_cast<const char*>(data), len);
        int rv_c = nghttp2_session_consume_stream(session, stream_id,
                                                   static_cast<size_t>(len));
        if (rv_c != 0) {
            logging::Get()->warn("nghttp2_session_consume_stream failed "
                                 "stream={} rv={}", stream_id, rv_c);
        }
        int rv_cc = nghttp2_session_consume_connection(session,
                                                       static_cast<size_t>(len));
        if (rv_cc != 0) {
            logging::Get()->warn("nghttp2_session_consume_connection failed "
                                 "stream={} rv={}", stream_id, rv_cc);
        }
    }
    return 0;
}

static int OnFrameRecvCallback(
    nghttp2_session* session, const nghttp2_frame* frame, void* user_data) {
    auto* self = static_cast<Http2Session*>(user_data);

    // Flood protection check
    if (!self->CheckFloodProtection(frame->hd.type, frame->hd.flags,
                                    frame->hd.stream_id)) {
        // Flood detected — GOAWAY will be sent by CheckFloodProtection
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }

    switch (frame->hd.type) {
    case NGHTTP2_HEADERS: {
        auto* stream = self->FindStream(frame->hd.stream_id);
        if (!stream) break;
        // Short-circuit: stream already rejected in OnHeaderCallback
        // (header-list overflow, forbidden headers, bad TE, etc.)
        if (stream->IsRejected()) break;

        if (frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
            // Initial request headers
            stream->MarkHeadersComplete();

            // Validate required pseudo-headers (RFC 9113 Section 8.3.1).
            const auto& req = stream->GetRequest();
            bool valid = true;

            if (req.method == "CONNECT") {
                // CONNECT: MUST have :method + :authority. MUST NOT have :path/:scheme.
                // Check HasPath() (presence), not req.path.empty() (value) —
                // an explicit empty :path ("") is still a protocol error.
                if (!stream->HasAuthority()) valid = false;
                if (stream->HasPath() || stream->HasScheme()) valid = false;
            } else {
                // Non-CONNECT: MUST have :method, :path, :scheme (RFC 9113 §8.3.1).
                if (req.method.empty() || req.path.empty() || !stream->HasScheme()) {
                    valid = false;
                }
                // :authority/host is SHOULD, not MUST (RFC 9113 §8.3.1).
                // Don't reject — some valid requests (e.g., OPTIONS *) omit it.
            }

            if (!valid) {
                logging::Get()->warn("HTTP/2 stream {} invalid pseudo-headers for {} request",
                                     frame->hd.stream_id, req.method);
                if (self->Callbacks().request_count_callback)
                    self->Callbacks().request_count_callback();
                int rst_rv = nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                                       frame->hd.stream_id, NGHTTP2_PROTOCOL_ERROR);
                if (rst_rv < 0) {
                    logging::Get()->error("nghttp2_submit_rst_stream failed: {}",
                                          nghttp2_strerror(rst_rv));
                    return NGHTTP2_ERR_CALLBACK_FAILURE;
                }
                stream->MarkRejected();
                break;
            }
            // Early reject: if content-length exceeds body size limit, RST now
            // instead of waiting for DATA frames that will be rejected anyway.
            // Prevents stream slot exhaustion from impossible uploads.
            //
            // Streaming routes follow a different path: per
            // docs/streaming_request.md §body-size enforcement, the handler
            // must produce 413 and the RST is deferred until after the
            // response is on the wire. Resolve the route mode inline so a
            // CL-overflow on a streaming route reaches the documented 413
            // path rather than a raw RST_STREAM(CANCEL) the client cannot
            // distinguish from a generic protocol failure.
            if (self->MaxBodySize() > 0 && req.content_length > self->MaxBodySize()) {
                logging::Get()->warn("HTTP/2 stream {} content-length {} exceeds max body size {}",
                                     frame->hd.stream_id, req.content_length, self->MaxBodySize());
                bool routed_to_streaming_413 = false;
                if (self->Callbacks().resolve_route_options_callback &&
                    !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                    auto opts = self->Callbacks().resolve_route_options_callback(
                        req.method, req.path);
                    // Sets is_grpc_, grpc_timeout_ms, grpc_service_/grpc_method_, and the
                    // grpc_reject_kind_ sentinel if classification flags an
                    // invalid grammar / sub-ms timeout / non-POST method.
                    GRPC_NAMESPACE::ClassifyRequest(stream->GetRequest(), opts);
                    if (opts.request_mode == http::RouteRequestMode::Streaming) {
                        // Construct a streaming body_stream, pre-abort it,
                        // and dispatch. Handler reads body_stream → ABORTED
                        // (reason "body_size_limit_exceeded"), produces 413.
                        // SubmitStreamResponse drains MarkRstPendingAfterResponse
                        // so the RST follows the 413 onto the wire. The
                        // request count is bumped inside
                        // DispatchStreamRequestStreaming so we MUST NOT
                        // also call request_count_callback here.
                        auto body_stream = CreateStreamingBodyStreamForRecv(self, frame->hd.stream_id);
                        if (body_stream) {
                            stream->set_route_mode(http::RouteRequestMode::Streaming);
                            body_stream->Abort("body_size_limit_exceeded");
                            stream->GetRequest().body_stream = body_stream;
                            stream->MarkRstPendingAfterResponse();
                            self->DispatchStreamRequestStreaming(stream, frame->hd.stream_id);
                            // Mark rejected AFTER dispatch so racing DATA
                            // chunks hit the post-rejection refund path in
                            // OnDataChunkRecvCallback rather than being
                            // pushed into the aborted body_stream.
                            stream->MarkRejected();
                            routed_to_streaming_413 = true;
                        }
                    }
                }
                if (!routed_to_streaming_413) {
                    if (self->Callbacks().request_count_callback)
                        self->Callbacks().request_count_callback();
                    // Classify inline if not already done (e.g. END_STREAM
                    // was on HEADERS so the block above was skipped).
                    if (!req.is_grpc_ && !req.is_grpc_web_ &&
                        self->Callbacks().resolve_route_options_callback) {
                        auto opts_cl = self->Callbacks().resolve_route_options_callback(
                            req.method, req.path);
                        GRPC_NAMESPACE::ClassifyRequest(stream->GetRequest(), opts_cl);
                    }
                    // gRPC/gRPC-Web: emit Trailers-Only RESOURCE_EXHAUSTED
                    // instead of raw RST so the client gets a grpc-status.
                    if (req.is_grpc_ || req.is_grpc_web_) {
                        HttpResponse cap_err;
                        cap_err.Status(HttpStatus::PAYLOAD_TOO_LARGE, "Payload Too Large");
                        GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, cap_err);
                        GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, cap_err);
                        if (self->SubmitResponse(frame->hd.stream_id, cap_err) == 0) {
                            stream->MarkRejected();
                            // Defer RST if request side is still open so the
                            // response reaches the wire before the slot closes.
                            if (!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                                stream->MarkRstPendingAfterResponse();
                            }
                            break;
                        }
                        // SubmitResponse failed — fall through to RST.
                    }
                    nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                              frame->hd.stream_id, NGHTTP2_CANCEL);
                    stream->MarkRejected();
                }
                break;
            }

            // Handle Expect: 100-continue (RFC 9110 Section 10.1.1).
            // HTTP/2 clients may wait for 100 before sending the body.
            // Must respond before END_STREAM to avoid stalling the upload.
            if (req.HasHeader("expect")) {
                std::string expect = req.GetHeader("expect");
                std::transform(expect.begin(), expect.end(), expect.begin(), [](unsigned char c){ return std::tolower(c); });
                while (!expect.empty() && (expect.front() == ' ' || expect.front() == '\t'))
                    expect.erase(expect.begin());
                while (!expect.empty() && (expect.back() == ' ' || expect.back() == '\t'))
                    expect.pop_back();
                if (expect == "100-continue") {
                    // Send 100 Continue — the client can proceed with body.
                    // Silent-failure scenario: nghttp2_submit_headers could
                    // fail (NGHTTP2_ERR_NOMEM etc.). Without a check, the
                    // client waits forever for 100 before sending the body
                    // and the stream slot stays occupied until request
                    // timeout. RST the stream as a fallback so the client
                    // retries without Expect.
                    nghttp2_nv nva_100[] = {
                        {const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(":status")),
                         const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>("100")),
                         7, 3, NGHTTP2_NV_FLAG_NONE}
                    };
                    int rv100 = nghttp2_submit_headers(
                        session, NGHTTP2_FLAG_NONE,
                        frame->hd.stream_id, nullptr,
                        nva_100, 1, nullptr);
                    if (rv100 != 0) {
                        logging::Get()->warn(
                            "HTTP/2 100-Continue submit failed stream={} rv={} ({})",
                            frame->hd.stream_id, rv100, nghttp2_strerror(rv100));
                        int rv_rst = nghttp2_submit_rst_stream(
                            session, NGHTTP2_FLAG_NONE,
                            frame->hd.stream_id, NGHTTP2_INTERNAL_ERROR);
                        if (rv_rst != 0) {
                            // Dual-NOMEM path: neither the 100 nor the RST
                            // was queued, so nghttp2 will never fire
                            // on_stream_close for this stream. The
                            // stream_open_callback already fired in
                            // CreateStream, leaving active_h2_streams_ and
                            // local_stream_count_ both +1. Mirror the
                            // push-rollback reconciliation pattern: fire a
                            // synthetic stream_close_callback +
                            // MarkStreamForRemoval so counters stay
                            // balanced. FlushDeferredRemovals will erase
                            // the entry. Any later spurious nghttp2 close
                            // callback for this id is a FindStream no-op.
                            logging::Get()->warn(
                                "HTTP/2 100-Continue RST submit also failed "
                                "stream={} rv={} ({}) — firing synthetic "
                                "close_callback to reconcile counters",
                                frame->hd.stream_id, rv_rst,
                                nghttp2_strerror(rv_rst));
                            if (self->Callbacks().stream_close_callback) {
                                try {
                                    self->Callbacks().stream_close_callback(
                                        self->Owner(), frame->hd.stream_id,
                                        NGHTTP2_INTERNAL_ERROR);
                                } catch (const std::exception& e) {
                                    logging::Get()->error(
                                        "Synthetic close_callback threw: {}",
                                        e.what());
                                }
                            }
                            self->MarkStreamForRemoval(frame->hd.stream_id);
                        }
                        stream->MarkRejected();
                        break;
                    }
                } else {
                    // Unsupported Expect value — reject with 417.
                    // On gRPC / gRPC-Web routes, synthesize the Trailers-Only
                    // trailer frame so the client gets a grpc-status instead of
                    // a raw HTTP 417. ClassifyRequest runs inline here (normally
                    // it runs later at line ~803) so MaybeSynthesizeGrpcRejectFromHttpStatus
                    // can detect is_grpc_web_ / is_grpc_.
                    logging::Get()->warn("HTTP/2 stream {} unsupported Expect: {}",
                                         frame->hd.stream_id, expect);
                    if (self->Callbacks().request_count_callback)
                        self->Callbacks().request_count_callback();
                    if (self->Callbacks().resolve_route_options_callback) {
                        auto opts417 = self->Callbacks().resolve_route_options_callback(
                            req.method, req.path);
                        GRPC_NAMESPACE::ClassifyRequest(stream->GetRequest(), opts417);
                    }
                    {
                        HttpResponse err417;
                        err417.Status(HttpStatus::EXPECTATION_FAILED, "Expectation Failed");
                        GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, err417);
                        GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(
                            stream->GetRequest(), err417);
                        if (self->SubmitResponse(frame->hd.stream_id, err417) == 0) {
                            stream->MarkRejected();
                            // When the response has a body (gRPC-Web in-body
                            // trailer frame), submitting RST_STREAM inline
                            // transitions the stream to CLOSING inside nghttp2
                            // (nghttp2_session.c:1164) before SendPendingFrames
                            // runs.  nghttp2 then sends HEADERS → RST_STREAM
                            // from ob_reg — the DATA source is never consulted
                            // because the stream is already CLOSING by the time
                            // the stream scheduler is reached.  The client gets
                            // HEADERS + RST with no body.
                            //
                            // Fix: defer the RST to after SendPendingFrames via
                            // MarkRstPendingAfterResponse.  OnRawData drains this
                            // flag post-flush so RST goes out AFTER the DATA +
                            // END_STREAM are on the wire.  For bodyless responses
                            // (nghttp2_submit_response2 with no data provider —
                            // non-gRPC 417 fallback below), the HEADERS carry
                            // END_STREAM and the inline RST would be harmless; we
                            // still defer for consistency and to keep the code path
                            // identical regardless of response shape.
                            if (!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                                stream->MarkRstPendingAfterResponse();
                            }
                            break;
                        }
                        // SubmitResponse failed — fall through to raw nghttp2 submit.
                    }
                    // submit_response2 queues the HTTP response (END_STREAM).
                    // A silent failure here would leave the client hanging
                    // until request timeout; RST as fallback so the stream
                    // is cleanly torn down and the client fails fast.
                    nghttp2_nv nva_417[] = {
                        {const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(":status")),
                         const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>("417")),
                         7, 3, NGHTTP2_NV_FLAG_NONE}
                    };
                    int rv417 = nghttp2_submit_response2(
                        session, frame->hd.stream_id, nva_417, 1, nullptr);
                    if (rv417 != 0) {
                        logging::Get()->warn(
                            "HTTP/2 417 response submit failed stream={} rv={} ({})",
                            frame->hd.stream_id, rv417, nghttp2_strerror(rv417));
                        // Fall through to RST below — force stream teardown.
                    }
                    // RST only when the client side is still open (no END_STREAM
                    // on request). If HEADERS had END_STREAM, submit_response2
                    // closes both sides cleanly — RST would be redundant and
                    // some clients treat it as a transport failure. When the
                    // response submit itself failed, always RST so the client
                    // stops waiting on a response that will never arrive.
                    if (rv417 != 0 ||
                        !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                        uint32_t rst_code = (rv417 != 0)
                            ? NGHTTP2_INTERNAL_ERROR
                            : NGHTTP2_NO_ERROR;
                        int rv_rst = nghttp2_submit_rst_stream(
                            session, NGHTTP2_FLAG_NONE,
                            frame->hd.stream_id, rst_code);
                        if (rv_rst != 0) {
                            logging::Get()->warn(
                                "HTTP/2 417 RST submit failed stream={} rv={} ({})",
                                frame->hd.stream_id, rv_rst,
                                nghttp2_strerror(rv_rst));
                            // Dual-failure reconciliation: when both the
                            // response and the RST submits fail (NOMEM),
                            // nghttp2 never fires on_stream_close and the
                            // stream_open_callback's +1 on active_h2_streams_
                            // / local_stream_count_ leaks. Fire a synthetic
                            // close_callback to balance, matching the
                            // 100-Continue and push-rollback paths. Only
                            // reconcile when the response submit ALSO
                            // failed — if only the RST failed but the
                            // response succeeded, submit_response2 closes
                            // both sides cleanly and nghttp2 will fire
                            // close on its own via END_STREAM.
                            if (rv417 != 0) {
                                logging::Get()->warn(
                                    "HTTP/2 417 dual-failure stream={} — "
                                    "firing synthetic close_callback",
                                    frame->hd.stream_id);
                                if (self->Callbacks().stream_close_callback) {
                                    try {
                                        self->Callbacks().stream_close_callback(
                                            self->Owner(), frame->hd.stream_id,
                                            NGHTTP2_INTERNAL_ERROR);
                                    } catch (const std::exception& e) {
                                        logging::Get()->error(
                                            "Synthetic close_callback threw: {}",
                                            e.what());
                                    }
                                }
                                self->MarkStreamForRemoval(frame->hd.stream_id);
                            }
                        }
                    }
                    stream->MarkRejected();
                    break;
                }
            }
        }

        // NGHTTP2_HCAT_REQUEST — after pseudo-header validation and
        // Expect handling, resolve the route mode. If the route is Streaming
        // and the request expects a body, construct a ChunkQueueBodyStream,
        // attach it to the request, and dispatch now (without waiting for
        // the body to arrive). Buffered mode falls through to the standard
        // complete-then-dispatch path below.
        if (frame->headers.cat == NGHTTP2_HCAT_REQUEST && !stream->IsRejected()) {
            if (self->Callbacks().resolve_route_options_callback) {
                const auto& req = stream->GetRequest();
                auto opts = self->Callbacks().resolve_route_options_callback(req.method, req.path);

                GRPC_NAMESPACE::ClassifyRequest(stream->GetRequest(), opts);
                if (opts.request_mode == http::RouteRequestMode::Streaming &&
                    !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                    stream->set_route_mode(http::RouteRequestMode::Streaming);
                    // Producer-dispatcher lookup is defensive: unreachable
                    // today (we're inside a live recv callback) but if the
                    // helper ever returns nullptr, reject the stream
                    // instead of silently falling back to inline
                    // off-dispatcher calls.
                    auto body_stream = CreateStreamingBodyStreamForRecv(
                        self, frame->hd.stream_id);
                    if (!body_stream) {
                        logging::Get()->error(
                            "HTTP/2 stream {} streaming dispatch: producer "
                            "dispatcher unavailable; rejecting stream",
                            frame->hd.stream_id);
                        stream->MarkRejected();
                        int rv = nghttp2_submit_rst_stream(
                            session, NGHTTP2_FLAG_NONE,
                            frame->hd.stream_id, NGHTTP2_INTERNAL_ERROR);
                        if (rv < 0) {
                            logging::Get()->error(
                                "nghttp2_submit_rst_stream (streaming-dispatch-"
                                "no-dispatcher) failed: {}",
                                nghttp2_strerror(rv));
                        }
                        break;
                    }
                    stream->GetRequest().body_stream = body_stream;
                    self->DispatchStreamRequestStreaming(stream, frame->hd.stream_id);
                    break;
                }
            }
        }

        // NGHTTP2_HCAT_HEADERS (trailing headers): check END_STREAM and
        // dispatch the trailer notification to streaming routes.
        if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
            // RFC 9113 §8.1: trailing HEADERS MUST carry END_STREAM. Without
            // it, the stream is not yet ending — pushing trailers into the
            // BodyStream now would prematurely signal end-of-body to the
            // outbound consumer and the upstream would see a truncated
            // request as if it were complete. Reject with PROTOCOL_ERROR,
            // abort the BodyStream so the handler observes ABORTED, and
            // clear any trailers we'd already accumulated under the
            // assumption END_STREAM was coming.
            if (!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
                logging::Get()->warn(
                    "HTTP/2 stream {} trailer HEADERS without END_STREAM",
                    frame->hd.stream_id);
                stream->pending_trailers().clear();
                if (stream->route_mode() == http::RouteRequestMode::Streaming) {
                    auto* body_stream = stream->GetRequest().body_stream.get();
                    if (body_stream) {
                        body_stream->Abort("trailer_without_end_stream");
                    }
                    self->FinalizeAbortedStreamFlowControl(frame->hd.stream_id);
                }
                stream->MarkRejected();
                int rv = nghttp2_submit_rst_stream(
                    session, NGHTTP2_FLAG_NONE,
                    frame->hd.stream_id, NGHTTP2_PROTOCOL_ERROR);
                if (rv < 0) {
                    logging::Get()->error(
                        "nghttp2_submit_rst_stream (trailer-no-end-stream) "
                        "failed: {}", nghttp2_strerror(rv));
                }
                break;
            }
            stream->MarkEndStream();

            // Streaming trailer dispatch.
            if (stream->route_mode() == http::RouteRequestMode::Streaming &&
                !stream->IsRejected()) {
                // CL-UNDERRUN check: if a content-length was declared, verify
                // the streamed body matched before delivering trailers.
                // Underrun = peer-declared CL > what arrived — protocol error.
                // Abort + RST so the outbound consumer observes ABORTED
                // rather than EOS-on-truncation (which would forward
                // malformed partial body as a successful response).
                const auto& req = stream->GetRequest();
                if (req.content_length > 0 &&
                    stream->GetRequest().pushed_body_bytes < req.content_length) {
                    logging::Get()->warn(
                        "HTTP/2 stream {} streaming trailer: body underrun "
                        "pushed={} declared={}",
                        frame->hd.stream_id,
                        stream->GetRequest().pushed_body_bytes,
                        req.content_length);
                    auto* body_stream = stream->GetRequest().body_stream.get();
                    if (body_stream) {
                        body_stream->Abort("content_length_underrun");
                    }
                    self->FinalizeAbortedStreamFlowControl(frame->hd.stream_id);
                    stream->MarkRejected();
                    int rv = nghttp2_submit_rst_stream(
                        session, NGHTTP2_FLAG_NONE,
                        frame->hd.stream_id, NGHTTP2_PROTOCOL_ERROR);
                    if (rv < 0) {
                        logging::Get()->error(
                            "nghttp2_submit_rst_stream (CL-underrun trailer) "
                            "failed: {}", nghttp2_strerror(rv));
                    }
                    break;  // Skip normal close — body_stream is aborted.
                }
                // Flush any sub-threshold consumed bytes before delivering EOS.
                self->ForceFlushStreamConsume(frame->hd.stream_id);
                auto* body_stream = stream->GetRequest().body_stream.get();
                if (body_stream) {
                    if (!stream->pending_trailers().empty()) {
                        body_stream->PushTrailersAndClose(
                            std::move(stream->pending_trailers()));
                    } else {
                        body_stream->CloseEmpty();
                    }
                }
            }
            // Buffered routes do not forward request trailers, but the
            // trailing HEADERS frame still completes the request and must
            // dispatch the accumulated body. This branch breaks before the
            // generic complete-then-dispatch path below.
            if (stream->route_mode() != http::RouteRequestMode::Streaming &&
                stream->IsRequestComplete() && !stream->IsRejected() &&
                self->Callbacks().request_callback) {
                self->DispatchStreamRequest(stream, frame->hd.stream_id);
            }
            break;
        }

        // Check END_STREAM on initial request headers (no-body request).
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            stream->MarkEndStream();
        }

        // If request is complete (buffered path), dispatch now.
        // Skip if stream was rejected (RST_STREAM sent for body-too-large, etc.)
        if (stream->IsRequestComplete() && !stream->IsRejected() &&
            self->Callbacks().request_callback) {
            self->DispatchStreamRequest(stream, frame->hd.stream_id);
        }
        break;
    }
    case NGHTTP2_DATA: {
        auto* stream = self->FindStream(frame->hd.stream_id);
        if (!stream) break;

        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            stream->MarkEndStream();

            // Streaming path EOS — close body stream.
            if (stream->route_mode() == http::RouteRequestMode::Streaming &&
                !stream->IsRejected()) {
                // CL-UNDERRUN check for streaming path: declared CL > what
                // arrived is a protocol error. Abort + RST so the outbound
                // consumer observes ABORTED rather than EOS-on-truncation
                // (which would forward malformed partial body as success).
                const auto& req = stream->GetRequest();
                if (req.content_length > 0 &&
                    req.pushed_body_bytes < req.content_length) {
                    logging::Get()->warn(
                        "HTTP/2 stream {} streaming DATA END_STREAM: body "
                        "underrun pushed={} declared={}",
                        frame->hd.stream_id,
                        req.pushed_body_bytes, req.content_length);
                    auto* body_stream = req.body_stream.get();
                    if (body_stream) {
                        body_stream->Abort("content_length_underrun");
                    }
                    self->FinalizeAbortedStreamFlowControl(frame->hd.stream_id);
                    stream->MarkRejected();
                    int rv = nghttp2_submit_rst_stream(
                        session, NGHTTP2_FLAG_NONE,
                        frame->hd.stream_id, NGHTTP2_PROTOCOL_ERROR);
                    if (rv < 0) {
                        logging::Get()->error(
                            "nghttp2_submit_rst_stream (CL-underrun DATA) "
                            "failed: {}", nghttp2_strerror(rv));
                    }
                    break;
                }
                self->ForceFlushStreamConsume(frame->hd.stream_id);
                auto* body_stream = req.body_stream.get();
                if (body_stream) {
                    body_stream->CloseEmpty();
                }
                break;
            }

            // Request with body is now complete (buffered) — dispatch.
            // Skip if stream was rejected (RST_STREAM sent for body-too-large, etc.)
            if (stream->IsRequestComplete() && !stream->IsRejected() &&
                self->Callbacks().request_callback) {
                self->DispatchStreamRequest(stream, frame->hd.stream_id);
            }
        }
        break;
    }
    case NGHTTP2_GOAWAY:
        logging::Get()->info("H2 received GOAWAY fd={}", self->GetConnection()->fd());
        break;
    default:
        break;
    }

    return 0;
}

static int OnStreamCloseCallback(
    nghttp2_session* session, int32_t stream_id,
    uint32_t error_code, void* user_data) {
    auto* self = static_cast<Http2Session*>(user_data);

    auto* stream = self->FindStream(stream_id);
    if (stream) {
        // Decrement incomplete counter if not already done by DispatchStreamRequest.
        if (!stream->IsCounterDecremented()) {
            self->OnStreamNoLongerIncomplete();
        }
        stream->SetState(Http2Stream::State::CLOSED);
    }

    // Defer removal — never delete during nghttp2 callback
    self->MarkStreamForRemoval(stream_id);

    // Only notify if the stream was actually created (found in our map).
    // Refused shutdown streams (RST_STREAM in OnBeginHeadersCallback)
    // never call CreateStream(), so stream_open_callback never fired and
    // counters were never incremented. Firing close_callback here would
    // drive counters negative.
    if (stream && self->Callbacks().stream_close_callback) {
        try {
            self->Callbacks().stream_close_callback(self->Owner(), stream_id, error_code);
        } catch (const std::exception& e) {
            logging::Get()->error("Exception in stream close callback: {}", e.what());
        }
    }

    return 0;
}

static int OnFrameSendCallback(
    nghttp2_session* session, const nghttp2_frame* frame, void* user_data) {
    // Debug logging only
    logging::Get()->debug("HTTP/2 frame sent: type={} stream={} flags={}",
                          frame->hd.type, frame->hd.stream_id, frame->hd.flags);
    return 0;
}

static int OnInvalidFrameRecvCallback(
    nghttp2_session* session, const nghttp2_frame* frame,
    int lib_error_code, void* user_data) {
    logging::Get()->warn("HTTP/2 invalid frame: type={} stream={} error={}",
                         frame->hd.type, frame->hd.stream_id,
                         nghttp2_strerror(lib_error_code));
    return 0;
}

// --- Http2Session implementation ---

Http2Session::Http2Session(std::shared_ptr<ConnectionHandler> conn,
                           const Settings& settings)
    : impl_(std::make_unique<Impl>())
    , conn_(std::move(conn))
    , settings_(settings)
    , flood_window_start_(std::chrono::steady_clock::now()) {

    // Create callbacks — check for allocation failure (OOM)
    if (nghttp2_session_callbacks_new(&impl_->callbacks) != 0) {
        throw std::runtime_error("Failed to allocate nghttp2 session callbacks");
    }
    nghttp2_session_callbacks_set_on_begin_headers_callback(
        impl_->callbacks, OnBeginHeadersCallback);
    nghttp2_session_callbacks_set_on_header_callback(
        impl_->callbacks, OnHeaderCallback);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
        impl_->callbacks, OnDataChunkRecvCallback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(
        impl_->callbacks, OnFrameRecvCallback);
    nghttp2_session_callbacks_set_on_stream_close_callback(
        impl_->callbacks, OnStreamCloseCallback);
    nghttp2_session_callbacks_set_on_frame_send_callback(
        impl_->callbacks, OnFrameSendCallback);
    nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(
        impl_->callbacks, OnInvalidFrameRecvCallback);

    // Create options — check for allocation failure (OOM)
    if (nghttp2_option_new(&impl_->option) != 0) {
        throw std::runtime_error("Failed to allocate nghttp2 session options");
    }
    // Don't track closed streams for priority (saves memory)
    nghttp2_option_set_no_closed_streams(impl_->option, 1);
    // Disable automatic WINDOW_UPDATE emission so inbound DATA bytes are
    // consumed explicitly (buffered path: per-chunk; streaming path: batched
    // via ConsumeStreamingRequestBytes / ForceFlushStreamConsume). Without
    // this, nghttp2 emits a WINDOW_UPDATE for every DATA frame regardless of
    // whether the application has actually processed the bytes, which defeats
    // per-stream backpressure for streaming routes.
    nghttp2_option_set_no_auto_window_update(impl_->option, 1);

    // Create server session
    int rv = nghttp2_session_server_new2(
        &impl_->session, impl_->callbacks, this, impl_->option);
    if (rv != 0) {
        throw std::runtime_error(
            std::string("Failed to create nghttp2 session: ") +
            nghttp2_strerror(rv));
    }
}

Http2Session::~Http2Session() = default;

void Http2Session::SendServerPreface() {
    // Submit SETTINGS frame with our server settings.
    //
    // SETTINGS_ENABLE_PUSH (RFC 9113 §6.5.2 + §7) is direction-asymmetric on
    // the server: a server MUST NOT send a value of 1, and the absence of
    // an entry leaves the peer's view at the protocol default of 1. So:
    //   - enable_push = false (default): advertise {ENABLE_PUSH, 0} so the
    //     client knows we will never push and can reject a stray
    //     PUSH_PROMISE. nghttp2's local_settings ENABLE_PUSH stays 0,
    //     refusing PUSH_PROMISE submission.
    //   - enable_push = true: OMIT the entry entirely. nghttp2's local
    //     setting falls back to its internal default of 1, allowing
    //     PUSH_PROMISE emission, while we never write the forbidden value
    //     1 onto the wire.
    std::vector<nghttp2_settings_entry> iv;
    iv.reserve(5);
    iv.push_back({NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, settings_.max_concurrent_streams});
    iv.push_back({NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,    settings_.initial_window_size});
    iv.push_back({NGHTTP2_SETTINGS_MAX_FRAME_SIZE,         settings_.max_frame_size});
    iv.push_back({NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,   settings_.max_header_list_size});
    if (!settings_.enable_push) {
        iv.push_back({NGHTTP2_SETTINGS_ENABLE_PUSH, 0});
    }

    int rv = nghttp2_submit_settings(
        impl_->session, NGHTTP2_FLAG_NONE,
        iv.data(), iv.size());
    if (rv != 0) {
        logging::Get()->error("Failed to submit SETTINGS: {}",
                              nghttp2_strerror(rv));
        return;
    }

    SendPendingFrames();
}

ssize_t Http2Session::ReceiveData(const char* data, size_t len) {
    // Mark that we are inside nghttp2_session_mem_recv2 so that any
    // send_interim / push_resource invocation from an inline sync
    // handler (running inside an on_frame_recv callback) can skip its
    // inline SendPendingFrames() — calling nghttp2_session_mem_send2
    // reentrantly from a recv callback is unsafe. The caller of
    // ReceiveData() flushes on the way out (see OnRawData tail).
    // RAII guard covers both the normal return and the error return.
    in_receive_data_ = true;
    struct RecvGuard {
        bool& flag;
        ~RecvGuard() { flag = false; }
    } recv_guard{in_receive_data_};

    ssize_t rv = nghttp2_session_mem_recv2(
        impl_->session,
        reinterpret_cast<const uint8_t*>(data), len);

    // Always update last_stream_id_ — even on error, nghttp2 may have
    // processed valid streams before hitting the bad frame. Using a stale
    // value in GOAWAY would tell clients to retry already-processed requests.
    last_stream_id_.store(
        nghttp2_session_get_last_proc_stream_id(impl_->session),
        std::memory_order_release);

    if (rv < 0) {
        logging::Get()->error("nghttp2_session_mem_recv2 error: {}",
                              nghttp2_strerror(static_cast<int>(rv)));
        return rv;
    }

    // Flush deferred stream removals now that we're outside callbacks
    FlushDeferredRemovals();

    return rv;
}

bool Http2Session::SendPendingFrames() {
    // If already deferred (watermark exceeded on a previous call), don't
    // pull any frames. ResumeOutput clears this flag when the buffer drains.
    // Control frames queued by ReceiveData callbacks will be pulled on the
    // next ResumeOutput — delay is bounded by one buffer drain cycle.
    if (output_deferred_) return false;

    bool sent_any = false;
    for (;;) {
        // After ≥1 frame, check output buffer against watermark.
        // The first frame is always pulled so control frames (SETTINGS ACK,
        // GOAWAY, WINDOW_UPDATE) from THIS ReceiveData call are delivered.
        if (sent_any && conn_->OutputBufferSize() > OutputHighWatermark()) {
            output_deferred_ = true;
            break;
        }

        const uint8_t* data;
        ssize_t len = nghttp2_session_mem_send2(impl_->session, &data);
        if (len < 0) {
            logging::Get()->error("nghttp2_session_mem_send2 error: {}",
                                  nghttp2_strerror(static_cast<int>(len)));
            break;
        }
        if (len == 0) {
            output_deferred_ = false;
            break;
        }

        conn_->SendRaw(reinterpret_cast<const char*>(data),
                        static_cast<size_t>(len));
        sent_any = true;

        // Stop serializing if the transport is closing — remaining frames
        // would just be discarded, wasting CPU on aborted downloads.
        if (conn_->IsClosing()) break;
    }

    // Flush deferred stream removals. OnStreamCloseCallback can fire during
    // mem_send2 (when nghttp2 finalizes response frames). Without this,
    // closed streams and their ResponseDataSource stay resident until the
    // next ReceiveData call, which may not come on idle keep-alive connections.
    FlushDeferredRemovals();

    return sent_any;
}

void Http2Session::ResumeOutput() {
    if (!output_deferred_) return;
    output_deferred_ = false;  // clear before re-entering SendPendingFrames
    SendPendingFrames();
}

bool Http2Session::WantWrite() const {
    return nghttp2_session_want_write(impl_->session) != 0;
}

bool Http2Session::IsAlive() const {
    return nghttp2_session_want_read(impl_->session) != 0 ||
           nghttp2_session_want_write(impl_->session) != 0;
}

int Http2Session::SubmitResponse(int32_t stream_id, const HttpResponse& response) {
    auto* stream = FindStream(stream_id);
    if (!stream || stream->IsClosed()) {
        logging::Get()->debug("Cannot submit response: stream {} not found or closed",
                              stream_id);
        return -1;
    }

    int status_code = response.GetStatusCode();

    // 1xx informational responses must not come through SubmitResponse.
    // Internal 100-continue uses nghttp2_submit_headers in OnFrameRecvCallback.
    // 101 is invalid in HTTP/2 (RFC 9113 Section 8.6).
    // Other 1xx (103 Early Hints etc.) need a separate non-final API.
    // Reject all 1xx here — they would be sent as final with END_STREAM,
    // closing the stream before the real response.
    if (status_code < HttpStatus::OK) {
        logging::Get()->error("HTTP/2 stream {} SubmitResponse called with {} "
                              "(1xx not supported as app response)", stream_id, status_code);
        nghttp2_submit_rst_stream(impl_->session, NGHTTP2_FLAG_NONE,
                                  stream_id, NGHTTP2_INTERNAL_ERROR);
        return -1;
    }

    // Determine if the response body must be suppressed.
    // RFC 9110 Section 9.3.2: HEAD responses include headers as if GET but no body.
    // RFC 9110 Section 15.3.5/15.3.6/15.4.5: 204, 205, 304 MUST NOT contain a body.
    const HttpRequest& req = stream->GetRequest();
    bool suppress_body = (req.method == "HEAD" ||
                          status_code == HttpStatus::NO_CONTENT ||
                          status_code == HttpStatus::RESET_CONTENT ||
                          status_code == HttpStatus::NOT_MODIFIED);

    // Build nghttp2 header name-value pairs.
    // We do NOT use NGHTTP2_NV_FLAG_NO_COPY_NAME or NO_COPY_VALUE:
    // those flags skip nghttp2's internal copy, but we cannot guarantee
    // the string storage (status_str, content_length_str, and the
    // HttpResponse headers) outlives the nghttp2_submit_response2 call.
    // Without NO_COPY, nghttp2 copies the name/value data internally.
    std::string status_str = std::to_string(status_code);

    std::vector<nghttp2_nv> nva;
    // :status pseudo-header (required first)
    nva.push_back({
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(":status")),
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(status_str.c_str())),
        7, status_str.size(),
        NGHTTP2_NV_FLAG_NONE
    });

    // Regular headers — lowercase names (RFC 9113 Section 8.2: field names MUST
    // be lowercase). Skip forbidden and server-managed headers.
    const auto& headers = response.GetHeaders();
    std::vector<std::string> lowered_names;  // storage for lowered name strings
    lowered_names.reserve(headers.size());
    for (const auto& hdr : headers) {
        std::string key = hdr.first;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c){ return std::tolower(c); });
        // Skip HTTP/1.x connection-level headers (RFC 9113 Section 8.2.2)
        if (key == "connection" || key == "keep-alive" ||
            key == "proxy-connection" || key == "te" ||
            key == "transfer-encoding" || key == "upgrade") {
            continue;
        }
        if (key == "trailer") continue;
        // Always strip caller-set content-length — we compute the
        // authoritative value below via HttpResponse::ComputeWireContentLength
        // (which mirrors the HTTP/1 Serialize() rules: 304 metadata
        // preservation, 205 zeroing, HEAD auto-compute vs. preserve flag).
        // The previous "HEAD && empty body keeps caller value" special-case
        // let stale CL headers leak into HEAD responses without any
        // PreserveContentLength opt-in, and silently dropped 304 CL
        // metadata that HTTP/1 preserves.
        if (key == "content-length") continue;
        lowered_names.push_back(std::move(key));
        nva.push_back({
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(lowered_names.back().c_str())),
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(hdr.second.c_str())),
            lowered_names.back().size(), hdr.second.size(),
            NGHTTP2_NV_FLAG_NONE
        });
    }

    // Determine the effective body for the wire
    const std::string& raw_body = response.GetBody();
    bool has_body = !raw_body.empty() && !suppress_body;

    // Compute the Content-Length header via the shared helper so HTTP/2
    // stays in lockstep with HTTP/1 Serialize():
    //   - 1xx/101/204: no CL
    //   - 205:         CL = "0"
    //   - 304:         preserve first caller-set CL, else no CL
    //   - otherwise:   PreserveContentLength → first caller-set CL,
    //                  else auto-compute from body_.size()
    // For HEAD the helper returns body_.size() (auto) or the preserved
    // value — matching HTTP/1 which also computes CL from body_ before
    // stripping the body on the wire. `content_length_str` must live
    // until nghttp2_submit_response2 returns because nva holds raw
    // pointers into its storage.
    std::string content_length_str;
    if (auto effective_cl = response.ComputeWireContentLength(status_code)) {
        content_length_str = std::move(*effective_cl);
        nva.push_back({
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>("content-length")),
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(content_length_str.c_str())),
            14, content_length_str.size(),
            NGHTTP2_NV_FLAG_NONE
        });
    }

    // Note: 1xx informational responses (100-continue, 103 Early Hints) are
    // handled internally via nghttp2_submit_headers in OnFrameRecvCallback,
    // not through this method. If an app handler returns <200, it's treated
    // as a normal final response (which is likely a bug in the handler, but
    // sending it with END_STREAM is safer than leaving the stream open).
    //
    // Buffered response trailers, we MUST NOT close the stream 
    // on the response HEADERS or final DATA frame. The data
    // source carries the trailers via SetPendingTrailers and invokes
    // nghttp2_submit_trailer FROM INSIDE ReadChunk on EOF — that's the
    // only nghttp2 phase at which submit_trailer queues a frame the
    // stream state machine accepts. Submitting trailers eagerly here
    // (before the data source has yielded the last DATA frame) queues a
    // trailer HEADERS frame against a stream nghttp2 hasn't transitioned
    // to the trailers phase, and the trailer frame is rejected at send
    // time. The streaming sender uses the same EOF-callback pattern (see
    // StreamingH2DataSource::EmitEofFlags_ in http2_connection_handler.cc).
    const bool has_trailers = !response.GetTrailers().empty();
    int rv;
    if (!has_body && !has_trailers) {
        // No body (or body suppressed for HEAD/204/304) and no trailers —
        // submit headers with END_STREAM.
        rv = nghttp2_submit_response2(impl_->session, stream_id,
                                      nva.data(), nva.size(), nullptr);
    } else {
        // Body present OR trailers follow — either case needs a data
        // provider. For trailers-without-body, the provider yields zero
        // bytes; ReadChunk's EOF branch fires submit_trailer when the
        // first read drains the empty body.
        auto src_owned = std::make_shared<BufferedResponseDataSource>(
            has_body ? raw_body : std::string{});

        if (has_trailers) {
            // Capture session pointer by raw — the data source lives in
            // Http2Stream::data_source_, which is owned (transitively)
            // by `this` (Http2Session). The callback can ONLY fire from
            // inside nghttp2_session_mem_send2 via SendPendingFrames, so
            // `this` is guaranteed alive on every invocation. stream_id
            // is captured by value so a torn-down + re-created stream
            // can't accidentally inherit the trailers.
            auto trailers_copy = response.GetTrailers();
            Http2Session* self = this;
            const int32_t sid = stream_id;
            src_owned->SetPendingTrailers(
                std::move(trailers_copy),
                [self, sid](
                    const std::vector<std::pair<std::string, std::string>>& tr)
                    -> int {
                    return static_cast<int>(self->SubmitTrailers(sid, tr));
                });
        }

        ResponseDataSource* src = src_owned.get();
        nghttp2_data_provider2 data_prd;
        data_prd.source.ptr = src;
        data_prd.read_callback = DataSourceReadCallback;

        rv = nghttp2_submit_response2(impl_->session, stream_id,
                                      nva.data(), nva.size(), &data_prd);
        if (rv == 0) {
            stream->SetDataSource(std::move(src_owned));
        }
    }

    if (rv != 0) {
        logging::Get()->error("Failed to submit response for stream {}: {}",
                              stream_id, nghttp2_strerror(rv));
        return rv;
    }

    stream->MarkResponseHeadersSent();
    // Final response (>=200) is now in nghttp2's send queue. Lock out any
    // late SubmitInterimHeaders so a stray 1xx cannot interleave with — or
    // race ahead of — the final block on the wire.
    stream->MarkFinalResponseSubmitted();
    return 0;
}

int Http2Session::SubmitInterimHeaders(
    int32_t stream_id, int status_code,
    const std::vector<std::pair<std::string, std::string>>& headers) {
    // Valid range: [PROCESSING (102), OK). 100 is framework-managed
    // (auto-emitted for Expect: 100-continue); 101 is an HTTP/1 Upgrade
    // status and MUST NOT appear in HTTP/2 (RFC 9113 Section 8.6).
    if (status_code < HttpStatus::PROCESSING || status_code >= HttpStatus::OK) {
        logging::Get()->warn(
            "H2 SubmitInterimHeaders invalid status {} stream={}",
            status_code, stream_id);
        return -1;
    }
    auto* stream = FindStream(stream_id);
    if (!stream || stream->IsClosed()) {
        logging::Get()->debug(
            "H2 SubmitInterimHeaders: stream {} missing/closed; drop",
            stream_id);
        return -1;
    }
    if (stream->FinalResponseSubmitted()) {
        logging::Get()->warn(
            "H2 SubmitInterimHeaders after final stream={} status={}; drop",
            stream_id, status_code);
        return -1;
    }

    // Build the nva. nghttp2 copies bytes because we do not use
    // NGHTTP2_NV_FLAG_NO_COPY_NAME/VALUE, so local storage is safe.
    std::string status_str = std::to_string(status_code);
    std::vector<nghttp2_nv> nva;
    nva.reserve(1 + headers.size());
    nva.push_back({
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(":status")),
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(status_str.c_str())),
        7, status_str.size(),
        NGHTTP2_NV_FLAG_NONE
    });

    // Forbidden-header strip: same list SubmitResponse enforces, plus
    // pseudo-headers which are response-only on the server side (":status")
    // or request-only but defensively scrubbed here.
    std::vector<std::string> lowered_names;
    lowered_names.reserve(headers.size());
    for (const auto& [key, value] : headers) {
        std::string lower = key;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (IsForbiddenSubmittedResponseHeader(lower, false)) {
            logging::Get()->debug(
                "H2 interim: forbidden header '{}' stripped stream={}",
                key, stream_id);
            continue;
        }
        lowered_names.push_back(std::move(lower));
        nva.push_back({
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(lowered_names.back().c_str())),
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.c_str())),
            lowered_names.back().size(), value.size(),
            NGHTTP2_NV_FLAG_NONE
        });
    }

    // NGHTTP2_FLAG_NONE — no END_STREAM so the stream stays open for the
    // subsequent final response. nghttp2 itself treats 1xx headers as
    // non-final and allows further HEADERS on the same stream.
    int rv = nghttp2_submit_headers(impl_->session, NGHTTP2_FLAG_NONE,
                                    stream_id, nullptr,
                                    nva.data(), nva.size(), nullptr);
    if (rv != 0) {
        logging::Get()->warn(
            "nghttp2_submit_headers(interim) stream={} status={} rv={} ({})",
            stream_id, status_code, rv, nghttp2_strerror(rv));
        return -1;
    }
    logging::Get()->debug(
        "H2 SubmitInterimHeaders queued stream={} status={}",
        stream_id, status_code);
    return 0;
}

int Http2Session::SubmitStreamingResponse(
    int32_t stream_id,
    const HttpResponse& response,
    std::shared_ptr<ResponseDataSource> data_source) {
    auto* stream = FindStream(stream_id);
    if (!stream || stream->IsClosed()) {
        logging::Get()->debug(
            "Cannot submit streaming response: stream {} not found or closed",
            stream_id);
        return -1;
    }

    int status_code = response.GetStatusCode();
    if (status_code < HttpStatus::OK) {
        logging::Get()->error(
            "HTTP/2 stream {} SubmitStreamingResponse called with {} "
            "(1xx not supported as app response)",
            stream_id, status_code);
        int rv_rst = nghttp2_submit_rst_stream(
            impl_->session, NGHTTP2_FLAG_NONE,
            stream_id, NGHTTP2_INTERNAL_ERROR);
        if (rv_rst != 0) {
            logging::Get()->warn(
                "nghttp2_submit_rst_stream failed stream={} rv={} ({})",
                stream_id, rv_rst, nghttp2_strerror(rv_rst));
        }
        return -1;
    }

    const HttpRequest& req = stream->GetRequest();
    bool suppress_body = (req.method == "HEAD" ||
                          status_code == HttpStatus::NO_CONTENT ||
                          status_code == HttpStatus::RESET_CONTENT ||
                          status_code == HttpStatus::NOT_MODIFIED);

    std::string status_str = std::to_string(status_code);
    std::vector<nghttp2_nv> nva;
    nva.push_back({
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(":status")),
        const_cast<uint8_t*>(
            reinterpret_cast<const uint8_t*>(status_str.c_str())),
        7, status_str.size(),
        NGHTTP2_NV_FLAG_NONE
    });

    const auto& headers = response.GetHeaders();
    std::vector<std::string> lowered_names;
    lowered_names.reserve(headers.size());
    for (const auto& hdr : headers) {
        std::string key = hdr.first;
        std::transform(key.begin(), key.end(), key.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (IsForbiddenSubmittedResponseHeader(key, true)) {
            logging::Get()->debug(
                "H2 streaming: forbidden header '{}' stripped stream={}",
                hdr.first, stream_id);
            continue;
        }
        lowered_names.push_back(std::move(key));
        nva.push_back({
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(
                lowered_names.back().c_str())),
            const_cast<uint8_t*>(
                reinterpret_cast<const uint8_t*>(hdr.second.c_str())),
            lowered_names.back().size(), hdr.second.size(),
            NGHTTP2_NV_FLAG_NONE
        });
    }

    // Streaming responses submit headers before body bytes exist. Auto-
    // computing Content-Length from a headers-only response body would inject
    // CL=0 on unknown-length streams that will later send DATA frames.
    // Preserve CL only when the caller explicitly marked a known length, or
    // when the status code itself defines the wire value (205 / 304).
    std::string content_length_str;
    bool emit_known_length =
        response.IsContentLengthPreserved() ||
        status_code == HttpStatus::RESET_CONTENT ||
        status_code == HttpStatus::NOT_MODIFIED;
    if (emit_known_length) {
        auto effective_cl = response.ComputeWireContentLength(status_code);
        if (effective_cl) {
            content_length_str = std::move(*effective_cl);
            nva.push_back({
                const_cast<uint8_t*>(
                    reinterpret_cast<const uint8_t*>("content-length")),
                const_cast<uint8_t*>(
                    reinterpret_cast<const uint8_t*>(content_length_str.c_str())),
                14, content_length_str.size(),
                NGHTTP2_NV_FLAG_NONE
            });
        }
    }

    int rv;
    if (suppress_body || !data_source) {
        rv = nghttp2_submit_response2(
            impl_->session, stream_id, nva.data(), nva.size(), nullptr);
    } else {
        nghttp2_data_provider2 data_prd;
        data_prd.source.ptr = data_source.get();
        data_prd.read_callback = DataSourceReadCallback;
        rv = nghttp2_submit_response2(
            impl_->session, stream_id, nva.data(), nva.size(), &data_prd);
        if (rv == 0) {
            stream->SetDataSource(std::move(data_source));
        }
    }

    if (rv != 0) {
        logging::Get()->error(
            "Failed to submit streaming response for stream {}: {}",
            stream_id, nghttp2_strerror(rv));
        return rv;
    }

    stream->MarkResponseHeadersSent();
    stream->MarkFinalResponseSubmitted();
    return 0;
}

Http2Session::SubmitTrailersResult Http2Session::SubmitTrailers(
    int32_t stream_id,
    const std::vector<std::pair<std::string, std::string>>& trailers)
{
    if (!impl_ || !impl_->session) {
        return SubmitTrailersResult::SubmitFailed;
    }
    auto* nghttp2_stream = nghttp2_session_find_stream(impl_->session, stream_id);
    if (!nghttp2_stream) {
        return SubmitTrailersResult::NoSuchStream;
    }

    auto filtered = http::SanitizeHttp2TrailerFieldsForOutboundEmit(trailers);
    if (filtered.empty()) {
        return SubmitTrailersResult::NoTrailersSubmitted;
    }

    // NGHTTP2_NV_FLAG_NONE so nghttp2 copies the bytes. `filtered` is a local
    // that dies on function return; NO_COPY would require backing memory to
    // live until the matching on_frame_send. Same decision as the upstream-side
    // SubmitTrailer in upstream_h2_connection.cc.
    std::vector<nghttp2_nv> nva;
    nva.reserve(filtered.size());
    for (const auto& [name, value] : filtered) {
        nghttp2_nv nv;
        nv.name    = reinterpret_cast<uint8_t*>(const_cast<char*>(name.data()));
        nv.value   = reinterpret_cast<uint8_t*>(const_cast<char*>(value.data()));
        nv.namelen = name.size();
        nv.valuelen = value.size();
        nv.flags   = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    }

    int rv = nghttp2_submit_trailer(impl_->session, stream_id,
                                    nva.data(), nva.size());
    if (rv < 0) {
        logging::Get()->warn(
            "H2 SubmitTrailers failed stream={} rv={}", stream_id, nghttp2_strerror(rv));
        return rv == NGHTTP2_ERR_INVALID_ARGUMENT
                ? SubmitTrailersResult::InvalidTrailer
                : SubmitTrailersResult::SubmitFailed;
    }
    // No FlushSend here — this is called from inside the data-source read
    // callback (inside nghttp2_session_mem_send2). The trailer HEADERS frame
    // serializes naturally as part of that same send pass.
    return SubmitTrailersResult::OK;
}

// ---- HTTP/2 server push (RFC 9113 §8.4) ----

bool Http2Session::PushEnabled() const {
    if (!settings_.enable_push) return false;
    // nghttp2 tracks the peer's most-recently-ACKed remote settings; the
    // getter returns the protocol default (1 for ENABLE_PUSH) until the
    // peer ACKs an explicit value, so a brand-new connection treats push
    // as allowed unless the peer explicitly refuses.
    uint32_t remote = nghttp2_session_get_remote_settings(
        impl_->session, NGHTTP2_SETTINGS_ENABLE_PUSH);
    return remote != 0;
}

Http2Stream* Http2Session::CreateServerInitiatedStream(int32_t stream_id) {
    auto [it, inserted] = streams_.emplace(
        stream_id, std::make_unique<Http2Stream>(stream_id));
    if (!inserted) {
        logging::Get()->warn(
            "CreateServerInitiatedStream: stream {} already exists; reusing",
            stream_id);
        return it->second.get();
    }
    // IMPORTANT: do NOT call OnStreamBecameIncomplete() here. Pushed streams
    // bypass the request-parsing lifecycle entirely — they are synthetic
    // server-side responses with no client request to parse. Including them
    // in the incomplete counter would (a) inflate OldestIncompleteStreamStart,
    // and (b) make the parse_timeout_sec branch of ResetExpiredStreams RST
    // a perfectly healthy push mid-response.
    //
    // MarkCounterDecremented sets dispatched_at_ to now() so the
    // async-deferred safety-cap timer is anchored from the moment the
    // push begins streaming, matching the contract of regular async
    // responses entering their handler-response budget.
    it->second->MarkCounterDecremented();
    // Fire stream_open_callback symmetrically with CreateStream so
    // per-connection (local_stream_count_) and per-server (active_h2_streams_)
    // counters stay balanced against the stream_close_callback that nghttp2
    // WILL fire when the pushed stream finalizes. Without this, pushed
    // streams would only decrement those counters — /stats would drift
    // negative by one per push and CompensateH2Streams could over-subtract
    // on abrupt close.
    if (callbacks_.stream_open_callback) {
        try { callbacks_.stream_open_callback(Owner(), stream_id); }
        catch (const std::exception& e) {
            logging::Get()->error("Stream open callback error (pushed): {}",
                                  e.what());
        }
    }
    return it->second.get();
}

void Http2Session::EraseStream(int32_t stream_id) {
    streams_.erase(stream_id);
}

int32_t Http2Session::SubmitPushPromise(
    int32_t parent_stream_id,
    const std::string& method, const std::string& scheme,
    const std::string& authority, const std::string& path,
    const HttpResponse& response) {
    // ---- Boundary validation ----
    // RFC 9113 §8.4: a server MUST only push GET or HEAD; clients MUST
    // reject anything else with PROTOCOL_ERROR. Reject locally so we
    // never produce a non-conforming PUSH_PROMISE on the wire.
    if (method != "GET" && method != "HEAD") {
        logging::Get()->warn(
            "push: invalid method '{}' (must be GET or HEAD) parent={}",
            method, parent_stream_id);
        return -1;
    }
    // URI schemes are case-insensitive per RFC 3986 §3.1. Lowercase once
    // for validation AND for the value we put on the wire — pseudo-header
    // values in HTTP/2 should be in canonical (lowercase) form so the
    // peer's HPACK decoder doesn't trip and so a misbehaving client that
    // passes :scheme=HTTPS here does not cause us to emit the same
    // non-canonical value in the PUSH_PROMISE.
    std::string scheme_lower = scheme;
    std::transform(scheme_lower.begin(), scheme_lower.end(),
                   scheme_lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (scheme_lower != "http" && scheme_lower != "https") {
        logging::Get()->warn(
            "push: invalid scheme '{}' parent={}", scheme, parent_stream_id);
        return -1;
    }
    if (authority.empty()) {
        logging::Get()->warn(
            "push: empty authority parent={}", parent_stream_id);
        return -1;
    }
    if (path.empty() || path[0] != '/') {
        logging::Get()->warn(
            "push: invalid path '{}' (must start with /) parent={}",
            path, parent_stream_id);
        return -1;
    }
    if (!PushEnabled()) {
        logging::Get()->debug(
            "push: disabled (local config or peer refused) parent={}",
            parent_stream_id);
        return -1;
    }
    if (IsGoawaySent()) {
        logging::Get()->debug(
            "push: GOAWAY already sent — refusing new promise parent={}",
            parent_stream_id);
        return -1;
    }
    auto* parent = FindStream(parent_stream_id);
    if (!parent || parent->IsClosed()) {
        logging::Get()->debug(
            "push: parent stream {} not open", parent_stream_id);
        return -1;
    }
    // Reject pushes once the parent's final response has been handed to
    // nghttp2. IsClosed() only transitions when nghttp2 actually closes
    // the stream (after the last DATA frame is sent to the peer); on a
    // large or backpressured body the parent can remain Open for a long
    // time AFTER SubmitResponse has already committed the terminal
    // response. Without this check, a stale push_resource closure
    // captured by an async handler could land a PUSH_PROMISE after
    // complete() — violating the ordering guarantee that pushes must
    // precede the final response bytes. FinalResponseSubmitted() is
    // set synchronously inside SubmitResponse on success, so it closes
    // the window regardless of how slowly the peer drains.
    if (parent->FinalResponseSubmitted()) {
        logging::Get()->debug(
            "push: parent stream {} final response already submitted; "
            "rejecting stale push", parent_stream_id);
        return -1;
    }
    // Pre-validate the pushed response BEFORE we announce a PUSH_PROMISE
    // on the wire. If we skipped this, a handler passing an invalid
    // response (e.g. status < 200) would cause the promise to go out,
    // followed by an immediate RST when SubmitResponse rejects the
    // response in the post-announce path — a benign but observable
    // failure on the wire. Gating here keeps the wire clean in the
    // expected rejection case. SubmitResponse itself rejects any 1xx
    // as a final response, so mirror that single check.
    if (response.GetStatusCode() < HttpStatus::OK) {
        logging::Get()->warn(
            "push: invalid response status {} (< 200) parent={}; rejecting "
            "before PUSH_PROMISE",
            response.GetStatusCode(), parent_stream_id);
        return -1;
    }

    // ---- Build the promise pseudo-headers ----
    // Local storage holds the pseudo-header strings until nghttp2 has
    // copied them. nghttp2 copies because we don't pass NO_COPY flags.
    std::vector<nghttp2_nv> promise_nva;
    promise_nva.reserve(4);
    auto add_ph = [&](const char* name, size_t name_len,
                      const std::string& value) {
        promise_nva.push_back({
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(name)),
            const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.c_str())),
            name_len, value.size(),
            NGHTTP2_NV_FLAG_NONE
        });
    };
    add_ph(":method",    7, method);
    // Emit the canonical (lowercase) scheme regardless of what the
    // caller passed — consistent with HTTP/2 lowercase conventions and
    // ensures a peer's HPACK decoder sees a well-formed value.
    add_ph(":scheme",    7, scheme_lower);
    add_ph(":authority", 10, authority);
    add_ph(":path",      5, path);

    int32_t promised = nghttp2_submit_push_promise(
        impl_->session, NGHTTP2_FLAG_NONE, parent_stream_id,
        promise_nva.data(), promise_nva.size(), nullptr);
    if (promised < 0) {
        logging::Get()->warn(
            "nghttp2_submit_push_promise failed parent={} rv={} ({})",
            parent_stream_id, promised, nghttp2_strerror(promised));
        return -1;
    }

    // ---- Register the synthetic stream AFTER nghttp2 accepted ----
    // Populate the request so SubmitResponse's HEAD body suppression
    // (req.method == "HEAD") and req.headers["host"] (used by header
    // rewriting / log correlation) reflect the pushed request.
    Http2Stream* pushed = CreateServerInitiatedStream(promised);
    HttpRequest& req = pushed->GetRequest();
    req.method  = method;
    req.path    = path;
    req.headers["host"] = authority;
    pushed->MarkHeadersComplete();
    pushed->MarkEndStream();

    // ---- Submit the response on the promised stream ----
    int rv = SubmitResponse(promised, response);
    if (rv != 0) {
        logging::Get()->warn(
            "push: SubmitResponse failed on promised stream {} rv={}",
            promised, rv);
        // Best-effort RST so the client releases bookkeeping for the
        // promised id. Do NOT EraseStream here — nghttp2 will fire
        // on_stream_close for the RST'd stream, and our
        // OnStreamCloseCallback must see the stream in streams_ so
        // stream_close_callback runs and decrements active_h2_streams_
        // + local_stream_count_ symmetrically with the +1 CreateServer
        // InitiatedStream applied via stream_open_callback. Erasing
        // eagerly would leave FindStream() returning nullptr when the
        // close callback fires, skipping the decrements and leaking
        // +1 on both counters per failed push. The normal cleanup path
        // (MarkStreamForRemoval + FlushDeferredRemovals) handles final
        // erase.
        int rv_rst = nghttp2_submit_rst_stream(
            impl_->session, NGHTTP2_FLAG_NONE,
            promised, NGHTTP2_INTERNAL_ERROR);
        if (rv_rst != 0) {
            // Extremely unlikely path, but if the RST itself fails
            // nghttp2 will never fire on_stream_close for this stream,
            // so the counter +1 from stream_open_callback would leak.
            // Fire a synthetic close_callback + MarkStreamForRemoval
            // to reconcile. We can safely MarkStreamForRemoval because
            // the next FlushDeferredRemovals will erase the entry and
            // nghttp2 treats its internal stream as already-reset
            // (or will at session teardown).
            logging::Get()->warn(
                "push: rollback RST submit failed stream={} rv={} ({}) — "
                "firing synthetic close_callback to reconcile counters",
                promised, rv_rst, nghttp2_strerror(rv_rst));
            if (callbacks_.stream_close_callback) {
                try {
                    callbacks_.stream_close_callback(
                        Owner(), promised, NGHTTP2_INTERNAL_ERROR);
                } catch (const std::exception& e) {
                    logging::Get()->error(
                        "Synthetic close_callback threw: {}", e.what());
                }
            }
            MarkStreamForRemoval(promised);
        }
        return -1;
    }
    logging::Get()->debug(
        "push: PUSH_PROMISE+response queued parent={} promised={} {} {}",
        parent_stream_id, promised, method, path);
    return promised;
}

bool Http2Session::ConsumeStreamingRequestBytes(
    int32_t stream_id, size_t consumed, size_t threshold) {

    auto* stream = FindStream(stream_id);
    if (!stream) return false;

    stream->AccumulateConsumedBytes(consumed);
    size_t accumulated = stream->consumed_since_last_window_update();

    // Suspend means body_stream is over high-water; let credit accumulate
    // without emitting WINDOW_UPDATE so the peer's stream window drains.
    // ResumeWindowUpdateForStream will force-flush when body_stream drops
    // back below low-water.
    if (stream->IsWindowUpdateSuspended()) {
        return false;
    }

    if (threshold == 0 || accumulated >= threshold) {
        stream->reset_consumed_since_last_window_update();
        if (accumulated == 0) return true;

        int rv_s = nghttp2_session_consume_stream(impl_->session, stream_id, accumulated);
        if (rv_s != 0) {
            logging::Get()->warn("nghttp2_session_consume_stream failed "
                                 "stream={} rv={}", stream_id, rv_s);
        }

        int rv_c = nghttp2_session_consume_connection(impl_->session, accumulated);
        if (rv_c != 0) {
            logging::Get()->warn("nghttp2_session_consume_connection failed "
                                 "stream={} rv={}", stream_id, rv_c);
        }
        // These bytes are now credited to nghttp2; reduce the residue tracked
        // for the connection-window refund at abort/RST.
        stream->SubRecvBytesUncredited(accumulated);
        // Flush the WINDOW_UPDATE frame nghttp2 just queued onto the wire.
        // Skipped when called from inside a recv callback (mem_send2 from
        // inside mem_recv2 is unsafe — HTTP_WS.md pitfall); OnRawData's
        // tail flush handles that case.
        if (!in_receive_data_) {
            SendPendingFrames();
        }
        return true;
    }
    return false;
}

void Http2Session::ForceFlushStreamConsume(int32_t stream_id) {
    auto* stream = FindStream(stream_id);
    if (!stream) return;
    FlushStreamConsumeOnStream(stream, stream_id, /*flush_send=*/true);
}

void Http2Session::FlushStreamConsumeOnStream(
    Http2Stream* stream, int32_t stream_id, bool flush_send) {
    size_t accumulated = stream->consumed_since_last_window_update();
    if (accumulated == 0) return;

    stream->reset_consumed_since_last_window_update();
    int rv_s = nghttp2_session_consume_stream(impl_->session, stream_id, accumulated);
    if (rv_s != 0) {
        logging::Get()->warn("nghttp2_session_consume_stream (force flush) "
                             "failed stream={} rv={}", stream_id, rv_s);
    }
    
    int rv_c = nghttp2_session_consume_connection(impl_->session, accumulated);
    if (rv_c != 0) {
        logging::Get()->warn("nghttp2_session_consume_connection (force flush) "
                             "failed stream={} rv={}", stream_id, rv_c);
    }
    stream->SubRecvBytesUncredited(accumulated);
    if (flush_send && !in_receive_data_) {
        SendPendingFrames();
    }
}

void Http2Session::SuspendWindowUpdateForStream(int32_t stream_id) {
    auto* stream = FindStream(stream_id);
    if (!stream) return;
    stream->SetWindowUpdateSuspended(true);
}

void Http2Session::ResumeWindowUpdateForStream(int32_t stream_id) {
    auto* stream = FindStream(stream_id);
    if (!stream) return;
    stream->SetWindowUpdateSuspended(false);
    // Catch the peer up with all accumulated credit so it can resume DATA.
    FlushStreamConsumeOnStream(stream, stream_id, /*flush_send=*/true);
}

void Http2Session::FinalizeAbortedStreamFlowControl(int32_t stream_id) {
    auto* stream = FindStream(stream_id);
    if (!stream) return;

    if (stream->consumed_since_last_window_update() == 0 &&
        stream->recv_bytes_uncredited() == 0) {
        return;
    }

    // Defer SendPendingFrames to the trailing call so one mem_send2 covers
    // both updates. Required: FlushDeferredRemovals is called from inside
    // SendPendingFrames, so an inner flush would recurse infinitely for
    // non-streaming closes.
    FlushStreamConsumeOnStream(stream, stream_id, /*flush_send=*/false);

    // Re-read AFTER the flush — FlushStreamConsumeOnStream already
    // decremented recv_bytes_uncredited_ by `accumulated`; using the stale
    // pre-flush value would double-refund the overlap.
    const size_t residue = stream->recv_bytes_uncredited();
    if (residue > 0) {
        stream->reset_recv_bytes_uncredited();
        // RST_STREAM discards the per-stream window but the peer's connection
        // window stays consumed until we WINDOW_UPDATE (RFC 9113 §6.9.1).
        int rv = nghttp2_session_consume_connection(impl_->session, residue);
        if (rv != 0) {
            logging::Get()->warn(
                "nghttp2_session_consume_connection (abort refund) failed "
                "stream={} bytes={} rv={}", stream_id, residue, rv);
        }
    }
    if (!in_receive_data_) {
        SendPendingFrames();
    }
}

void Http2Session::DispatchStreamRequestStreaming(
    Http2Stream* stream, int32_t stream_id) {

    // Count and decrement incomplete counter — same as DispatchStreamRequest.
    if (callbacks_.request_count_callback) {
        callbacks_.request_count_callback();
    }
    OnStreamNoLongerIncomplete();
    stream->MarkCounterDecremented();

    HttpRequest& req = stream->GetRequest();

    if (conn_) {
        req.dispatcher_index = conn_->dispatcher_index();
        req.client_ip = conn_->ip_addr();
        req.client_tls = conn_->HasTls();
        req.client_fd = conn_->fd();
        if (stream->HasScheme() && !stream->Scheme().empty()) {
            req.url_scheme = stream->Scheme();
        } else if (req.url_scheme.empty()) {
            req.url_scheme = conn_->HasTls() ? "https" : "http";
        }
        req.network_protocol_version = "2";
        req.owning_dispatcher = conn_->GetDispatcher();
    }

    // Streaming routes: do NOT check content-length vs accumulated body size
    // (body hasn't arrived yet). Skip the CL-mismatch gate entirely.

    HttpResponse response;
    // gRPC classifier sentinel: malformed grpc-timeout / sub-ms timeout /
    // non-POST method skip middleware + handler and synthesize
    // Trailers-Only directly. Saves a round-trip through the auth /
    // rate-limit chain when the request is structurally invalid.
    if (GRPC_NAMESPACE::HandleClassifierReject(req, response)) {
        HttpServer::FinalizeIfSnapshot(req, response, "grpc_classifier_reject");
        SubmitResponse(stream_id, response);
        return;
    }
    bool handler_threw = false;
    try {
        callbacks_.request_callback(Owner(), stream_id, req, response);
    } catch (const std::exception& e) {
        logging::Get()->error("Exception in HTTP/2 streaming request handler: {}",
                              e.what());
        response = HttpResponse::InternalError();
        handler_threw = true;
    }
    if (response.IsDeferred()) {
        // Handler dispatched async; the resume path owns finalization
        // and gRPC synthesis (HttpServer::MakeAsyncResumeCallback).
        return;
    }
    // gRPC final-emission wrap MUST precede FinalizeIfSnapshot — the
    // finalize CAS locks the snapshot's status, and a later synthesis
    // write would land on an already-finalized snapshot. No-op on
    // success / non-gRPC paths. gRPC-Web wrap converts a Trailers-Only
    // response into the gRPC-Web in-stream trailer-frame body when
    // is_grpc_web_; idempotent on non-bridge requests.
    GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, response);
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, response);
    if (handler_threw) {
        HttpServer::FinalizeIfSnapshot(req, response, "handler_threw");
    }
    SubmitResponse(stream_id, response);

    // Sync response on a streaming route while the client may still be
    // sending the request body. Mirrors H1's behavior at
    // server/http_connection_handler.cc:2438 — abort the body_stream so
    // future Push calls drop incoming DATA, then RST_STREAM so a misbehaving
    // or stalled client can't keep the stream slot + queue alive.
    //
    // RST_STREAM submission MUST be deferred past the post-receive
    // SendPendingFrames pass: nghttp2_session_add_rst_stream synchronously
    // transitions the stream to CLOSING (see third_party/nghttp2/
    // nghttp2_session.c:1164), after which session_predicate_response_
    // headers_send rejects the queued response with STREAM_CLOSING. Submitting
    // inline here would silently cancel the response we just queued. Routing
    // through EnqueuePostReceiveTask lets the response serialize first; the
    // task fires after OnRawData's tail flush and submits the RST cleanly.
    if (!stream->IsEndStreamReceived()) {
        if (auto* body_stream = req.body_stream.get()) {
            body_stream->Abort("streaming_handler_sync_response");
        }
        if (auto owner = Owner()) {
            std::weak_ptr<Http2ConnectionHandler> weak_owner = owner;
            owner->EnqueuePostReceiveTask([weak_owner, stream_id]() {
                auto self = weak_owner.lock();
                if (!self) return;
                auto* session = self->GetSession();
                if (!session) return;
                session->ResetStream(stream_id, NGHTTP2_NO_ERROR);
            });
        }
    }
}

void Http2Session::DispatchStreamRequest(Http2Stream* stream, int32_t stream_id) {
    // Count every dispatched request — including those rejected below by
    // content-length checks. Matches HTTP/1's request_count_callback which
    // fires at HandleCompleteRequest entry before any rejection.
    if (callbacks_.request_count_callback) {
        callbacks_.request_count_callback();
    }

    // Request parsing is complete — decrement the "incomplete" counter so
    // request_timeout_sec no longer applies to this stream. For async
    // (deferred) responses, the connection is kept alive via
    // Http2ConnectionHandler::UpdateDeadline's safety-deadline path (active
    // streams with zero incomplete), NOT by leaving the stream counted as
    // incomplete. That was tried but made request_timeout_sec cap the full
    // async handler lifetime, RST'ing proxy streams whose upstream was
    // still responding within the longer proxy.response_timeout_ms budget.
    OnStreamNoLongerIncomplete();
    stream->MarkCounterDecremented();

    HttpRequest& req = stream->GetRequest();

    // Propagate dispatcher index for upstream pool partition affinity
    if (conn_) {
        req.dispatcher_index = conn_->dispatcher_index();
        // Propagate peer connection metadata for proxy header rewriting
        // (X-Forwarded-For, X-Forwarded-Proto) and log correlation (client_fd).
        req.client_ip = conn_->ip_addr();
        req.client_tls = conn_->HasTls();
        req.client_fd = conn_->fd();
        // Observability fields needed by the inbound middleware.
        // The :scheme pseudo-header is captured on Http2Stream::scheme_
        // by the headers callback; copy it onto the HttpRequest first
        // so a non-default :scheme (e.g. "https" over a non-TLS
        // back-channel, or "http" over TLS for cleartext-via-HTTPS
        // testing) is preserved. Fall back to the TLS-derived scheme
        // only when :scheme was missing (defensive — nghttp2 normally
        // rejects HEADERS without :scheme). H2 is always "2" on the
        // wire.
        if (stream->HasScheme() && !stream->Scheme().empty()) {
            req.url_scheme = stream->Scheme();
        } else if (req.url_scheme.empty()) {
            req.url_scheme = conn_->HasTls() ? "https" : "http";
        }
        req.network_protocol_version = "2";
        req.owning_dispatcher = conn_->GetDispatcher();
    }

    // RFC 9110 Section 8.6: If content-length is declared, the actual body
    // size must match. A mismatch means the message is malformed.
    if (req.content_length > 0 &&
        stream->AccumulatedBodySize() != req.content_length) {
        logging::Get()->warn("HTTP/2 stream {} content-length mismatch: "
                             "declared={} actual={}",
                             stream_id, req.content_length,
                             stream->AccumulatedBodySize());
        nghttp2_submit_rst_stream(impl_->session, NGHTTP2_FLAG_NONE,
                                  stream_id, NGHTTP2_PROTOCOL_ERROR);
        stream->MarkRejected();
        return;
    }
    // Also reject: content-length: 0 but body is non-empty
    if (req.HasHeader("content-length") && req.content_length == 0 &&
        stream->AccumulatedBodySize() > 0) {
        logging::Get()->warn("HTTP/2 stream {} content-length:0 but body present",
                             stream_id);
        nghttp2_submit_rst_stream(impl_->session, NGHTTP2_FLAG_NONE,
                                  stream_id, NGHTTP2_PROTOCOL_ERROR);
        stream->MarkRejected();
        return;
    }

    HttpResponse response;
    // gRPC classifier sentinel: see DispatchStreamRequestStreaming.
    if (GRPC_NAMESPACE::HandleClassifierReject(req, response)) {
        HttpServer::FinalizeIfSnapshot(req, response, "grpc_classifier_reject");
        SubmitResponse(stream_id, response);
        return;
    }
    bool handler_threw = false;
    try {
        callbacks_.request_callback(Owner(), stream_id, req, response);
    } catch (const std::exception& e) {
        logging::Get()->error("Exception in HTTP/2 request handler: {}", e.what());
        response = HttpResponse::InternalError();
        handler_threw = true;
    }
    // Async handler path: the framework has dispatched an async route and
    // will submit the real response on this stream later via
    // Http2ConnectionHandler::SubmitStreamResponse. Skipping here leaves the
    // stream open; H2's graceful-shutdown drain already waits on open
    // streams, and Http2ConnectionHandler::UpdateDeadline arms a rolling
    // safety deadline while active streams exist to suppress idle_timeout.
    if (response.IsDeferred()) {
        return;
    }
    // gRPC final-emission wrap MUST run BEFORE FinalizeIfSnapshot — see
    // DispatchStreamRequestStreaming for the snapshot-ordering rationale.
    // The wrap writes grpc_response_status_ to the snapshot; reading
    // happens at finalize time, so any reorder loses the status. The
    // gRPC-Web rewrite converts Trailers-Only into the in-stream
    // trailer-frame body for gRPC-Web requests; idempotent otherwise.
    GRPC_NAMESPACE::MaybeSynthesizeGrpcRejectFromHttpStatus(req, response);
    GRPC_NAMESPACE::RewriteTrailersOnlyForGrpcWeb(req, response);
    // Mirror H1: a sync handler exception bypasses FinalizeIfSnapshot
    // in the normal return paths, so the snapshot stays registered.
    if (handler_threw) {
        HttpServer::FinalizeIfSnapshot(req, response, "handler_threw");
    }
    SubmitResponse(stream_id, response);
}

void Http2Session::SubmitGoawayChecked(uint32_t error_code,
                                        int32_t last_stream_id_override,
                                        bool flush) {
    if (goaway_sent_) return;

    int32_t last_id = (last_stream_id_override >= 0)
        ? last_stream_id_override
        : last_stream_id_.load(std::memory_order_acquire);

    // Audit log BEFORE submit so flood-triggered GOAWAYs are visible in
    // operator logs alongside the flood warn — previously only the
    // dedicated SendGoaway() path emitted an info line, leaving the
    // SETTINGS/PING/RST flood branches with no GOAWAY audit trail.
    logging::Get()->info(
        "H2 sending GOAWAY fd={} last_stream_id={} error_code={}",
        conn_ ? conn_->fd() : -1, last_id, error_code);

    int rv = nghttp2_submit_goaway(impl_->session, NGHTTP2_FLAG_NONE,
                                    last_id, error_code, nullptr, 0);
    if (rv != 0) {
        // A failed submit does NOT latch the flag — leaving goaway_sent_
        // false lets later logic retry or proceed. Previously the flag
        // was set before the rv check, so a failed submit would make
        // WaitForH2Drain wait for the full shutdown_drain_timeout_sec
        // even though no GOAWAY was ever queued.
        logging::Get()->warn(
            "nghttp2_submit_goaway failed fd={} rv={} ({}) — drain may wait",
            conn_ ? conn_->fd() : -1, rv, nghttp2_strerror(rv));
        if (flush) SendPendingFrames();
        return;
    }
    goaway_sent_ = true;
    if (flush) SendPendingFrames();
}

void Http2Session::SendGoaway(uint32_t error_code) {
    // Audit log is emitted inside SubmitGoawayChecked so flood-path
    // callers get the same entry.
    SubmitGoawayChecked(error_code, /*last_stream_id_override=*/-1, /*flush=*/true);
}

void Http2Session::ResetStream(int32_t stream_id, uint32_t error_code) {
    int rv = nghttp2_submit_rst_stream(
        impl_->session, NGHTTP2_FLAG_NONE, stream_id, error_code);
    if (rv != 0) {
        logging::Get()->warn(
            "nghttp2_submit_rst_stream failed stream={} rv={} ({})",
            stream_id, rv, nghttp2_strerror(rv));
    }
    // Skip the inline flush when we are inside `nghttp2_session_mem_recv2`
    // (set by ReceiveData via the in_receive_data_ guard). Calling
    // nghttp2_session_mem_send2 reentrantly from within a recv callback
    // can run the post-send hooks (session_after_frame_sent1 →
    // nghttp2_session_close_stream → nghttp2_session_destroy_stream),
    // which frees the stream object that the OUTER recv path
    // (session_after_header_block_received) is still holding a pointer
    // to — a single-threaded heap-use-after-free that TSan caught. The
    // RST frame stays queued; the post-receive flush in
    // Http2ConnectionHandler::OnRawData unwinds nghttp2 fully before
    // the next mem_send2 call, so the RST goes out on that flush.
    // Mirrors the existing SubmitInterimHeaders / push_resource pattern.
    if (in_receive_data_) {
        return;
    }
    SendPendingFrames();
}

void Http2Session::DrainRstPendingAfterResponse() {
    // Collect stream IDs to RST — don't mutate streams_ while iterating.
    // Only drain streams that have already had a final response submitted.
    // Streaming routes set RstPendingAfterResponse() early (at body-overflow
    // detection time in OnDataChunkRecvCallback) but FinalResponseSubmitted()
    // only becomes true later when the async handler calls complete() →
    // SubmitStreamResponse. Those are drained by SubmitStreamResponse directly.
    // Buffered-route streams (e.g. Expect-reject + gRPC-Web body) call
    // SubmitResponse inline before this function runs, so FinalResponseSubmitted
    // is already set — those are safe to RST here.
    std::vector<int32_t> to_rst;
    for (auto& [id, stream] : streams_) {
        if (stream->RstPendingAfterResponse() && stream->FinalResponseSubmitted()) {
            to_rst.push_back(id);
        }
    }
    for (int32_t id : to_rst) {
        auto* s = FindStream(id);
        if (s && s->RstPendingAfterResponse() && s->FinalResponseSubmitted()) {
            ResetStream(id, NGHTTP2_NO_ERROR);
        }
    }
    if (!to_rst.empty()) {
        SendPendingFrames();
    }
}

int Http2Session::ResumeStreamData(int32_t stream_id) {
    int rv = nghttp2_session_resume_data(impl_->session, stream_id);
    if (rv != 0) {
        logging::Get()->warn(
            "nghttp2_session_resume_data failed stream={} rv={} ({})",
            stream_id, rv, nghttp2_strerror(rv));
    }
    return rv;
}

// --- Stream management ---

Http2Stream* Http2Session::FindStream(int32_t stream_id) {
    auto it = streams_.find(stream_id);
    return (it != streams_.end()) ? it->second.get() : nullptr;
}

Http2Stream* Http2Session::CreateStream(int32_t stream_id) {
    auto [it, inserted] = streams_.emplace(
        stream_id, std::make_unique<Http2Stream>(stream_id));
    if (!inserted) {
        logging::Get()->warn("Stream {} already exists", stream_id);
        return it->second.get();
    }
    OnStreamBecameIncomplete();
    // Notify observer (HttpServer counters) of stream creation
    if (callbacks_.stream_open_callback) {
        try { callbacks_.stream_open_callback(Owner(), stream_id); }
        catch (const std::exception& e) {
            logging::Get()->error("Stream open callback error: {}", e.what());
        }
    }
    return it->second.get();
}

void Http2Session::MarkStreamForRemoval(int32_t stream_id) {
    streams_to_remove_.push_back(stream_id);
}

void Http2Session::FlushDeferredRemovals() {
    for (int32_t id : streams_to_remove_) {
        // Catches peer-RST and error paths where the EOS branch didn't run;
        // idempotent at abort sites that already refunded.
        FinalizeAbortedStreamFlowControl(id);
        streams_.erase(id);
    }
    streams_to_remove_.clear();
}

size_t Http2Session::ActiveStreamCount() const {
    return streams_.size();
}

size_t Http2Session::UnclosedStreamCount() const {
    size_t total = streams_.size();
    size_t closing = streams_to_remove_.size();
    return total > closing ? total - closing : 0;
}

std::chrono::steady_clock::time_point Http2Session::OldestIncompleteStreamStart() const {
    // streams_ is std::map<int32_t, ...> sorted by stream ID.
    // HTTP/2 stream IDs are monotonically increasing, so the first
    // non-counter-decremented stream is the oldest needing a deadline.
    // Includes rejected streams (e.g. 417 half-open) so they get RST'd
    // by ResetExpiredStreams on schedule. Newer streams cannot push the
    // deadline past an older rejected stream's timeout.
    // Idle timeout suppression during this window is acceptable — bounded
    // by request_timeout_sec and only affects misbehaving clients.
    for (const auto& [id, stream] : streams_) {
        if (!stream->IsCounterDecremented()) {
            return stream->CreatedAt();
        }
    }
    return std::chrono::steady_clock::time_point::max();
}

size_t Http2Session::ResetExpiredStreams(int parse_timeout_sec,
                                          int async_cap_sec,
                                          std::vector<int32_t>* async_cap_reset_ids) {
    auto now = std::chrono::steady_clock::now();
    auto parse_limit = std::chrono::seconds(parse_timeout_sec);
    size_t count = 0;

    for (auto& [id, stream] : streams_) {
        if (stream->IsCounterDecremented()) {
            // Once the handler has submitted response headers the stream
            // is no longer "awaiting async completion" — it is streaming
            // a real response (sync responses, async responses post-
            // completion, long downloads, SSE, etc.). nghttp2 owns body
            // delivery from here on out; flow control + client backpressure
            // govern the timing. Applying the async safety cap to these
            // streams would spuriously RST legitimate long downloads.
            if (stream->IsResponseHeadersSent()) continue;

            // Async streams whose handler has NOT yet submitted headers:
            // normally bounded by the handler's own timeout
            // (proxy.response_timeout_ms, custom deadlines). The
            // async_cap_sec here is an absolute safety net for stuck
            // handlers that never submit a response. The effective cap
            // is PER-STREAM: if the request set an override
            // (req.async_cap_sec_override >= 0) that wins for THIS
            // stream. Otherwise fall back to the connection-level
            // async_cap_sec parameter. An override of 0 disables the
            // cap entirely for that stream (used by proxies with
            // response_timeout_ms=0 to support SSE / long-poll /
            // intentionally unbounded backends — the operator's
            // configured "disabled" semantic).
            //
            // Anchor the check at DispatchedAt() (when the stream
            // transitioned from "being parsed" to "awaiting async
            // response"), NOT CreatedAt(). Uploads on slow links can
            // consume minutes before DispatchStreamRequest fires; using
            // CreatedAt() would cause the cap to trip immediately after
            // dispatch even though the handler has barely started its
            // work. DispatchedAt() == time_point::max() when the stream
            // has not been dispatched — and in that case IsCounterDecremented
            // is false, so we never hit this branch with the sentinel.
            const auto& req = stream->GetRequest();
            int effective_cap = (req.async_cap_sec_override >= 0)
                              ? req.async_cap_sec_override
                              : async_cap_sec;
            if (effective_cap > 0 &&
                now - stream->DispatchedAt() > std::chrono::seconds(effective_cap)) {
                logging::Get()->warn(
                    "HTTP/2 async stream {} exceeded async cap ({}s) "
                    "without completion; RST'ing to release slot",
                    id, effective_cap);
                // TODO: gRPC streams that hit the cap should emit a Trailers-Only
                // UNAVAILABLE response before RST instead of a bare RST_STREAM.
                // See pitfalls/GRPC.md "H2 async safety-cap fires raw RST_STREAM".
                stream->MarkRejected();
                nghttp2_submit_rst_stream(impl_->session, NGHTTP2_FLAG_NONE,
                                          id, NGHTTP2_CANCEL);
                if (async_cap_reset_ids) {
                    async_cap_reset_ids->push_back(id);
                }
                ++count;
            }
            continue;
        }
        // Incomplete stream parse timeout — only when configured.
        if (parse_timeout_sec <= 0) continue;
        // Check incomplete AND rejected-but-not-closed streams.
        // Rejected streams (e.g. 417 Expect) may be half-open on the client
        // side — RST them to free nghttp2 max_concurrent_streams slots.
        if (now - stream->CreatedAt() > parse_limit) {
            logging::Get()->warn("HTTP/2 stream {} timed out ({}s)", id, parse_timeout_sec);
            stream->MarkRejected();
            nghttp2_submit_rst_stream(impl_->session, NGHTTP2_FLAG_NONE,
                                      id, NGHTTP2_CANCEL);
            OnStreamNoLongerIncomplete();
            stream->MarkCounterDecremented();
            ++count;
        }
    }
    return count;
}

// --- Callbacks ---

void Http2Session::SetRequestCallback(
    HTTP2_CALLBACKS_NAMESPACE::Http2RequestCallback cb) {
    callbacks_.request_callback = std::move(cb);
}

void Http2Session::SetStreamCloseCallback(
    HTTP2_CALLBACKS_NAMESPACE::Http2StreamCloseCallback cb) {
    callbacks_.stream_close_callback = std::move(cb);
}

void Http2Session::SetStreamOpenCallback(
    HTTP2_CALLBACKS_NAMESPACE::Http2StreamOpenCallback cb) {
    callbacks_.stream_open_callback = std::move(cb);
}

void Http2Session::SetRequestCountCallback(
    HTTP2_CALLBACKS_NAMESPACE::Http2RequestCountCallback cb) {
    callbacks_.request_count_callback = std::move(cb);
}

void Http2Session::SetResolveRouteOptionsCallback(
    HTTP2_CALLBACKS_NAMESPACE::ResolveRouteOptionsCallback cb) {
    callbacks_.resolve_route_options_callback = std::move(cb);
}

// --- Flood protection ---

bool Http2Session::CheckFloodProtection(
    uint8_t frame_type, uint8_t flags, int32_t stream_id) {

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - flood_window_start_);

    // Reset counters when the window expires
    if (elapsed.count() >= HTTP2_CONSTANTS::FLOOD_CHECK_INTERVAL_SEC) {
        settings_count_ = 0;
        ping_count_ = 0;
        rst_stream_count_ = 0;
        flood_window_start_ = now;
    }

    switch (frame_type) {
    case NGHTTP2_SETTINGS:
        // Don't count ACK — only count new SETTINGS frames
        if (!(flags & NGHTTP2_FLAG_ACK)) {
            ++settings_count_;
            if (settings_count_ > HTTP2_CONSTANTS::MAX_SETTINGS_PER_INTERVAL) {
                logging::Get()->warn("HTTP/2 SETTINGS flood detected fd={}",
                                     conn_ ? conn_->fd() : -1);
                // Queue GOAWAY via the checked helper. flush=false because
                // this runs inside nghttp2_session_mem_recv2; the caller
                // flushes after recv returns. Use live stream ID — the
                // cached last_stream_id_ may be stale mid-recv.
                int32_t live_last = nghttp2_session_get_last_proc_stream_id(
                    impl_->session);
                SubmitGoawayChecked(NGHTTP2_ENHANCE_YOUR_CALM,
                                    live_last, /*flush=*/false);
                return false;
            }
        }
        break;
    case NGHTTP2_PING:
        if (!(flags & NGHTTP2_FLAG_ACK)) {
            ++ping_count_;
            if (ping_count_ > HTTP2_CONSTANTS::MAX_PING_PER_INTERVAL) {
                logging::Get()->warn("HTTP/2 PING flood detected fd={}",
                                     conn_ ? conn_->fd() : -1);
                int32_t live_last = nghttp2_session_get_last_proc_stream_id(
                    impl_->session);
                SubmitGoawayChecked(NGHTTP2_ENHANCE_YOUR_CALM,
                                    live_last, /*flush=*/false);
                return false;
            }
        }
        break;
    case NGHTTP2_RST_STREAM:
        ++rst_stream_count_;
        if (rst_stream_count_ > HTTP2_CONSTANTS::MAX_RST_STREAM_PER_INTERVAL) {
            logging::Get()->warn("HTTP/2 RST_STREAM flood detected (rapid reset) fd={}",
                                 conn_ ? conn_->fd() : -1);
            int32_t live_last = nghttp2_session_get_last_proc_stream_id(
                impl_->session);
            SubmitGoawayChecked(NGHTTP2_ENHANCE_YOUR_CALM,
                                live_last, /*flush=*/false);
            return false;
        }
        break;
    default:
        break;
    }

    return true;
}
