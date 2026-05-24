#pragma once

#include "common.h"

namespace UTIL_NAMESPACE {

// Base64-encodes the input bytes using OpenSSL with no embedded newline
// (BIO_FLAGS_BASE64_NO_NL). Returns "" on any allocation / encode failure.
// Callers must distinguish empty input from encode failure if that matters.
std::string EncodeNoNewline(const void* data, size_t size);

inline std::string EncodeNoNewline(const std::string& in) {
    return EncodeNoNewline(in.data(), in.size());
}

// Standard base64 decode (RFC 4648 alphabet, `=`-padded, no embedded
// newlines accepted). Returns true on success and writes decoded bytes
// into out. Returns false on malformed input (invalid characters,
// missing/excess padding, length not a multiple of 4) without mutating
// out beyond an intermediate clear — on failure callers MUST NOT consume
// out's contents.
//
// Used by the gRPC-Web bridge's text-mode inbound decode path. Empty
// input is treated as a successful decode of zero bytes.
bool DecodeStandard(const void* data, size_t size, std::string* out);

inline bool DecodeStandard(const std::string& in, std::string* out) {
    return DecodeStandard(in.data(), in.size(), out);
}

// Multi-segment base64 decode for gRPC-Web text-mode streaming bodies.
// PROTOCOL-WEB.md permits a text-mode body to contain multiple
// concatenated padded base64 segments (e.g. "AAAA" || "AAAA==" — each
// segment is independently padded). DecodeStandard rejects mid-stream
// padding because ValidateStandardBase64Strict treats the entire input
// as a single segment. This function splits at segment boundaries
// (aligned 4-byte groups where a group contains '=') and decodes each
// independently, appending results to out.
//
// Returns false on malformed input (invalid character, length not a
// multiple of 4, or BIO decode failure on any segment). On failure,
// out is left in a partial-filled state — callers MUST NOT consume it.
bool DecodeStandardMultiSegment(const void* data, size_t size,
                                std::string* out);

inline bool DecodeStandardMultiSegment(const std::string& in,
                                        std::string* out) {
    return DecodeStandardMultiSegment(in.data(), in.size(), out);
}

}  // namespace UTIL_NAMESPACE
