#pragma once

#include "common.h"
#include "http/body_stream.h"

// Upstream layer keeps classes in the global namespace (matches
// UpstreamConnection / PoolPartition / ProxyTransaction conventions).
// The decorator is owned by ProxyTransaction.

// Consumer-side gRPC-Web inbound body decorator. Wraps an inner
// BodyStream that holds raw on-wire bytes (binary or base64-encoded
// text) pushed by the H1/H2 parser. The wrapper decodes on `Read` so
// the upstream codec consumes gRPC bytes without any producer-side
// change.
//
// Consumer-side placement: the parser pushes raw bytes BEFORE
// ProxyTransaction::Start runs and constructs the bridge — a
// transaction-local wrapper cannot intercept producer pushes. The
// wrapper holds the inner stream as a shared_ptr; the inner stream
// receives raw bytes through its existing Push interface.
//
// Read matrix (CRITICAL INVARIANT — never return OK + bytes_read==0):
//   inner ≥4 raw bytes + complete base64 group → OK + ≥1 decoded byte
//   inner 1-3 raw bytes + not EOS              → WOULD_BLOCK
//   inner EOS + empty residue                  → END_OF_STREAM
//   inner EOS + 1-byte residue                 → ABORTED grpc_web_truncated_base64_body
//   inner EOS + 2-3 byte valid padded residue  → OK + 1-2 decoded, then END_OF_STREAM
//   any decode failure                          → ABORTED grpc_web_base64_decode_failed
//
// Binary-mode wrapper is essentially a transparent forward — the
// transport bytes are already gRPC framing.
class GrpcWebInboundBodyStream : public http::BodyStream {
public:
    enum class Mode { Binary, Text };

    GrpcWebInboundBodyStream(std::shared_ptr<http::BodyStream> inner,
                              Mode mode);

    // Consumer side.
    http::BodyStreamResult Read(char* buf, size_t max_len,
                                  size_t* bytes_read) override;
    bool IsEndOfStream() const override;
    bool Aborted() const override;
    const std::vector<std::pair<std::string, std::string>>& Trailers() const override;
    const std::string& AbortReason() const override;
    void WaitForData(DataAvailableCallback callback) override;
    size_t BytesQueued() const override;

    // Producer side — forwards verbatim to inner. The parser holds its
    // own raw reference to the inner stream, so these methods exist for
    // interface conformance; production code does not call them through
    // the wrapper.
    void Push(std::string chunk) override;
    void PushTrailersAndClose(
        std::vector<std::pair<std::string, std::string>> trailers) override;
    void CloseEmpty() override;
    void Abort(std::string reason) override;

    SubmitSnapshot SnapshotForSubmit() override;
    void SetConsumerDispatcher(std::weak_ptr<Dispatcher> d) override;

private:
    // Pump raw bytes from inner into raw_buffer_ until we have at least
    // `want` bytes, inner becomes EOS, inner aborts, or no more bytes
    // are available (WOULD_BLOCK). Returns the inner's reported state.
    http::BodyStreamResult FillRawBuffer(size_t want);

    // Run the decoder against raw_buffer_ in text mode. Encodes the
    // largest 3-byte-aligned prefix, holds the residue. Returns false
    // on a decode failure (sets aborted_decode_).
    bool DecodeAlignedFromRawBuffer();

    std::shared_ptr<http::BodyStream> inner_;
    Mode mode_;

    // Text-mode buffers. raw_buffer_ holds bytes pulled from inner that
    // haven't been decoded yet (residue carryover between Reads).
    // decoded_buffer_ holds decoded bytes the consumer hasn't read yet
    // (an inner Read can pull more raw bytes than decoded_buffer_ size
    // and we don't want to throw away the surplus).
    std::string raw_buffer_;
    std::string decoded_buffer_;

    // Sticky abort flag set when the wrapper-side decoder rejects raw
    // bytes. Independent of inner.Aborted() — inner could be healthy
    // but the wrapper saw malformed base64. Once true, Aborted()
    // returns true and AbortReason() returns the bridge's reason
    // string.
    bool aborted_decode_ = false;
    std::string decode_abort_reason_;
};
