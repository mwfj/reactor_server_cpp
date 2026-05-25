#include "upstream/grpc_web_inbound_body_stream.h"

#include "base64.h"
#include "log/logger.h"

// <algorithm>, <cstring> provided transitively via common.h

namespace {

// The decoder rejects input whose length is not aligned to the standard
// base64 grammar (multiple of 4 after padding). One orphan byte at EOS
// is a truncated final group, not a normal short-read situation.
// These match GRPC_NAMESPACE::IsGrpcWebBridgeDecodeFailureReason.
constexpr const char* kReasonTruncated = "grpc_web_truncated_base64_body";
constexpr const char* kReasonBadDecode = "grpc_web_base64_decode_failed";

}  // namespace

GrpcWebInboundBodyStream::GrpcWebInboundBodyStream(
    std::shared_ptr<http::BodyStream> inner,
    Mode mode)
    : inner_(std::move(inner)),
      mode_(mode) {}

http::BodyStreamResult GrpcWebInboundBodyStream::FillRawBuffer(size_t want) {
    if (want == 0 || raw_buffer_.size() >= want) {
        return inner_->IsEndOfStream()
            ? http::BodyStreamResult::END_OF_STREAM
            : http::BodyStreamResult::OK;
    }
    // Pull from inner in chunks until we have enough OR inner blocks /
    // ends / aborts. Local buffer sized comfortably above the typical
    // base64 group boundary so we drain inner without pathological
    // small reads.
    constexpr size_t kChunk = 4096;
    char tmp[kChunk];
    while (raw_buffer_.size() < want) {
        size_t got = 0;
        const auto rc = inner_->Read(tmp, kChunk, &got);
        if (rc == http::BodyStreamResult::OK) {
            if (got == 0) {
                // Defensive: producer should never send OK+0 but if it
                // does, treat as WOULD_BLOCK to preserve the wrapper's
                // own invariant.
                return http::BodyStreamResult::WOULD_BLOCK;
            }
            raw_buffer_.append(tmp, got);
            continue;
        }
        return rc;
    }
    return http::BodyStreamResult::OK;
}

bool GrpcWebInboundBodyStream::DecodeAlignedFromRawBuffer() {
    if (mode_ != Mode::Text || raw_buffer_.empty()) return true;
    // Decode as many complete 4-byte base64 groups as are available.
    // When padding is present at position p, include the group containing p
    // if all 4 bytes are in raw_buffer_; otherwise keep the partial group as
    // residue until EOS flushes it.
    size_t aligned_len;
    const size_t first_pad = raw_buffer_.find('=');
    if (first_pad != std::string::npos) {
        const size_t padded_group_end = (first_pad / 4) * 4 + 4;
        if (padded_group_end <= raw_buffer_.size()) {
            // The full 4-byte group containing the padding is available —
            // include it so it decodes now (no need to wait for EOS).
            aligned_len = padded_group_end;
        } else {
            // Padded group incomplete: decode complete unpadded groups
            // before it and keep the partial group as residue.
            aligned_len = (first_pad / 4) * 4;
        }
    } else {
        aligned_len = (raw_buffer_.size() / 4) * 4;
    }
    if (aligned_len == 0) return true;
    std::string decoded;
    // Use multi-segment decoder so that independently-padded base64 segments
    // that arrived concatenated (e.g. "AAAA" || "AAAA==") are each decoded
    // correctly. DecodeStandard would reject mid-stream '=' padding which is
    // valid per PROTOCOL-WEB.md for streaming text-mode bodies.
    if (!UTIL_NAMESPACE::DecodeStandardMultiSegment(raw_buffer_.data(),
                                                     aligned_len, &decoded)) {
        aborted_decode_ = true;
        decode_abort_reason_ = kReasonBadDecode;
        return false;
    }
    decoded_buffer_.append(decoded);
    raw_buffer_.erase(0, aligned_len);
    return true;
}

http::BodyStreamResult GrpcWebInboundBodyStream::Read(char* buf,
                                                        size_t max_len,
                                                        size_t* bytes_read) {
    // WaitForData level-trigger safety: when the caller re-arms via
    // WaitForData (forwarded to inner_), the inner stream fires the
    // callback as soon as new raw bytes arrive. The caller then retries
    // Read, which drains decoded_buffer_ first — so a single raw-byte
    // arrival that decodes to multiple bytes is fully consumed without
    // a stall because each re-entry drains the full decoded_buffer_
    // before calling FillRawBuffer again.
    if (bytes_read) *bytes_read = 0;
    // aborted_decode_ is a sticky terminal: once set, ALL subsequent
    // reads return ABORTED regardless of max_len. Check it first so
    // a Read(buf, 0) on an aborted stream returns ABORTED, not WOULD_BLOCK.
    if (aborted_decode_) {
        return http::BodyStreamResult::ABORTED;
    }
    // Producer-side abort (e.g. body-size-limit exceeded, parser abort):
    // propagate immediately without draining decoded_buffer_. Without this
    // gate, previously-decoded bytes would leak to the upstream after the
    // producer signals abort — leaking data the gateway should not forward.
    if (inner_ && inner_->Aborted()) {
        return http::BodyStreamResult::ABORTED;
    }
    // Per BodyStream contract: Read(buf, 0) MUST return WOULD_BLOCK, never
    // OK+0 (which would violate the "NEVER OK + bytes_read==0" invariant).
    // Text-mode with non-empty decoded_buffer_ and max_len==0 would
    // otherwise return OK+0, confusing the consumer.
    if (max_len == 0) {
        return http::BodyStreamResult::WOULD_BLOCK;
    }
    if (mode_ == Mode::Binary) {
        // Transparent pass-through: gRPC-Web binary == gRPC bytes.
        return inner_->Read(buf, max_len, bytes_read);
    }

    // TEXT MODE: drain decoded_buffer_ first, then pull + decode more.
    if (decoded_buffer_.empty()) {
        // Need to fetch more raw bytes. Target enough input to make a
        // forward-progress decode (≥4 raw bytes for one complete group).
        const auto fill_rc = FillRawBuffer(/*want=*/4);
        if (fill_rc == http::BodyStreamResult::ABORTED) {
            return http::BodyStreamResult::ABORTED;
        }
        // Decode whatever aligned bytes we have, regardless of fill_rc.
        if (!DecodeAlignedFromRawBuffer()) {
            return http::BodyStreamResult::ABORTED;
        }
        if (decoded_buffer_.empty()) {
            // Nothing decoded yet. Two reasons:
            //   - inner not EOS, raw_buffer_ < 4 bytes → WOULD_BLOCK
            //   - inner EOS, raw_buffer_ holds the residue/final-group
            if (fill_rc == http::BodyStreamResult::END_OF_STREAM ||
                inner_->IsEndOfStream()) {
                // Final-group handling: 0 residue → clean EOS;
                // 1 byte residue → invalid final (truncated);
                // 2-3 byte residue + padding → decode the final group.
                if (raw_buffer_.empty()) {
                    return http::BodyStreamResult::END_OF_STREAM;
                }
                if (raw_buffer_.size() < 4) {
                    aborted_decode_ = true;
                    decode_abort_reason_ = kReasonTruncated;
                    return http::BodyStreamResult::ABORTED;
                }
                // Remaining residue is one or more complete 4-byte groups that
                // arrived at EOS. Use the multi-segment decoder so that
                // independently-padded segments (e.g. "AA==BB==") decode
                // correctly — DecodeStandard rejects mid-stream '=' padding.
                std::string final_decoded;
                if (!UTIL_NAMESPACE::DecodeStandardMultiSegment(
                        raw_buffer_.data(), raw_buffer_.size(), &final_decoded)) {
                    aborted_decode_ = true;
                    decode_abort_reason_ = kReasonBadDecode;
                    return http::BodyStreamResult::ABORTED;
                }
                raw_buffer_.clear();
                decoded_buffer_ = std::move(final_decoded);
                if (decoded_buffer_.empty()) {
                    return http::BodyStreamResult::END_OF_STREAM;
                }
                // Fall through to copy-into-buf.
            } else {
                return http::BodyStreamResult::WOULD_BLOCK;
            }
        }
    }

    // Drain decoded_buffer_ into the caller's buffer.
    const size_t n = std::min(decoded_buffer_.size(), max_len);
    std::memcpy(buf, decoded_buffer_.data(), n);
    decoded_buffer_.erase(0, n);
    if (bytes_read) *bytes_read = n;
    return http::BodyStreamResult::OK;
}

bool GrpcWebInboundBodyStream::IsEndOfStream() const {
    if (mode_ == Mode::Binary) return inner_->IsEndOfStream();
    // Text mode: EOS only when inner is EOS AND wrapper has flushed
    // all decoded bytes AND no residue / decoded backlog remains.
    return inner_->IsEndOfStream() &&
           raw_buffer_.empty() && decoded_buffer_.empty();
}

bool GrpcWebInboundBodyStream::Aborted() const {
    return aborted_decode_ || inner_->Aborted();
}

const std::vector<std::pair<std::string, std::string>>&
GrpcWebInboundBodyStream::Trailers() const {
    return inner_->Trailers();
}

const std::string& GrpcWebInboundBodyStream::AbortReason() const {
    if (aborted_decode_) return decode_abort_reason_;
    return inner_->AbortReason();
}

void GrpcWebInboundBodyStream::WaitForData(DataAvailableCallback callback) {
    // Forward to inner. When inner pushes more raw bytes, the consumer
    // retries Read which goes through the FillRawBuffer + decode path.
    inner_->WaitForData(std::move(callback));
}

// Returns the wrapper's queued post-decode estimate for backpressure
// decisions. The terminal / abort state (e.g. truncated base64 residue at
// inner EOS) surfaces via SnapshotForSubmit() and Read(); this getter does
// NOT flip to zero on abort. Consumers that need terminal-state detection
// MUST consult SnapshotForSubmit() or Read() before treating a non-zero
// BytesQueued() result as forward progress.
size_t GrpcWebInboundBodyStream::BytesQueued() const {
    if (mode_ == Mode::Binary) return inner_->BytesQueued();
    // Best-effort post-decode estimate for backpressure decisions.
    // decoded_buffer_ is already decoded bytes ready to return; raw_buffer_
    // holds bytes that have been pulled from inner_ but not yet decoded
    // (wrapper-local residue). Both count toward the wrapper's queued
    // total. Estimate decoded output from inner + raw_buffer_ at 3/4 ratio.
    const size_t raw_total = raw_buffer_.size() + inner_->BytesQueued();
    const size_t decoded_estimate = decoded_buffer_.size() + (raw_total * 3 / 4);
    // Clamp: 1 raw byte encodes to 0 decoded in the integer estimate (1*3/4=0).
    // Report at least 1 so that consumers using BytesQueued() > 0 as a
    // non-empty sentinel don't misclassify a wrapper with a 1-byte raw residue
    // as empty. Mirrors the identical clamp in SnapshotForSubmit.
    if (decoded_buffer_.empty() && raw_total > 0 && decoded_estimate == 0) {
        return 1;
    }
    return decoded_estimate;
}

void GrpcWebInboundBodyStream::Push(std::string chunk) {
    inner_->Push(std::move(chunk));
}

void GrpcWebInboundBodyStream::PushTrailersAndClose(
    std::vector<std::pair<std::string, std::string>> trailers) {
    inner_->PushTrailersAndClose(std::move(trailers));
}

void GrpcWebInboundBodyStream::CloseEmpty() { inner_->CloseEmpty(); }

void GrpcWebInboundBodyStream::Abort(std::string reason) {
    inner_->Abort(std::move(reason));
}

http::BodyStream::SubmitSnapshot
GrpcWebInboundBodyStream::SnapshotForSubmit() {
    SubmitSnapshot snap = inner_->SnapshotForSubmit();
    if (mode_ == Mode::Binary) return snap;
    // Text mode: residue-aware bytes_queued. When inner has ANY raw bytes
    // (even 1-3 residue-only) we MUST report nonzero so the three-shape
    // consumer doesn't misclassify the wrapper as PureBodyless. Integer
    // floor of inner.bytes_queued * 3/4 would round 1-3 raw bytes to 0
    // — clamp to 1 in that case.
    const size_t raw_total = raw_buffer_.size() + snap.bytes_queued;
    size_t decoded_estimate = decoded_buffer_.size() + (raw_total * 3 / 4);
    if (raw_total > 0 && decoded_estimate == 0) {
        decoded_estimate = 1;
    }
    snap.bytes_queued = decoded_estimate;
    // Truncated base64 residue at EOS (1-3 raw bytes that cannot form a
    // complete 4-byte group): signal aborted so dispatch sites (SendH1StreamingRequest_
    // and SubmitStreamingRequest) abort BEFORE wire commit. bytes_queued=1 is kept
    // so the three-shape consumer picks Bodied rather than PureBodyless (the
    // dispatch site's abort check must fire before the wire-shape decision executes).
    if (snap.eos && raw_total > 0 && raw_total < 4) {
        // Mirror the same terminal state that Read() sets so AbortReason()
        // returns kReasonTruncated when the dispatch site consults it
        // immediately after observing snap.aborted=true. Without this
        // sync, AbortReason() falls through to inner_->AbortReason() (empty
        // string) and IsGrpcWebBridgeDecodeFailureReason returns false,
        // misclassifying the failure as RESULT_REQUEST_BODY_LIMIT_EXCEEDED.
        aborted_decode_ = true;
        decode_abort_reason_ = kReasonTruncated;
        snap.aborted = true;
        snap.bytes_queued = 0;
        logging::Get()->debug(
            "gRPC-Web wrapper: inner EOS with non-decodable base64 residue {}b "
            "— flagging aborted for dispatch-site pre-wire check",
            raw_total);
    }
    return snap;
}

void GrpcWebInboundBodyStream::SetConsumerDispatcher(
    std::weak_ptr<Dispatcher> d) {
    inner_->SetConsumerDispatcher(std::move(d));
}
