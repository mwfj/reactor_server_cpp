#include "base64.h"

#include "log/logger.h"

#include <climits>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>

namespace UTIL_NAMESPACE {

namespace {

// Reject inputs whose length is not a multiple of 4 or that contain bytes
// outside the standard alphabet + `=` padding. BIO_f_base64 silently
// truncates on invalid input which would let a malformed inbound body
// pass through with partial decoded bytes — the bridge contract requires
// hard-rejection so the caller can surface `grpc_web_base64_decode_failed`.
bool IsValidStandardBase64Char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
}

bool ValidateStandardBase64Strict(const char* p, size_t size) {
    if ((size % 4) != 0) return false;
    size_t pad_count = 0;
    bool seen_padding = false;
    for (size_t i = 0; i < size; ++i) {
        const unsigned char c = static_cast<unsigned char>(p[i]);
        if (!IsValidStandardBase64Char(c)) return false;
        if (c == '=') {
            ++pad_count;
            seen_padding = true;
            // Padding only legal in the last two positions of the final
            // 4-byte group.
            if (i < size - 2) return false;
        } else if (seen_padding) {
            // Once padding has started, every subsequent byte must also
            // be '='. A non-padding byte after '=' is malformed
            // (e.g., "AA=A").
            return false;
        }
    }
    return pad_count <= 2;
}

}  // namespace

bool DecodeStandard(const void* data, size_t size, std::string* out) {
    if (out == nullptr) return false;
    out->clear();
    if (size == 0) return true;
    if (data == nullptr) return false;
    // BIO_new_mem_buf and BIO_read both take int length arguments. A
    // size_t cast to int truncates anything larger than INT_MAX (~2 GiB)
    // to a negative value, which BIO interprets as "use strlen" — producing
    // a heap-buffer-overflow on binary data or a silent short decode. Reject
    // early so the caller surfaces the failure rather than corrupting output.
    if (size > static_cast<size_t>(INT_MAX)) {
        logging::Get()->warn(
            "base64::DecodeStandard rejecting input size={} exceeds INT_MAX "
            "(OpenSSL BIO API uses int)", size);
        return false;
    }
    const char* p = static_cast<const char*>(data);
    if (!ValidateStandardBase64Strict(p, size)) return false;
    BIO* b64 = BIO_new(BIO_f_base64());
    if (!b64) return false;
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO* mem = BIO_new_mem_buf(p, static_cast<int>(size));
    if (!mem) {
        BIO_free(b64);
        return false;
    }
    BIO* chain = BIO_push(b64, mem);
    // Decoded output is at most 3/4 of the input length; allocate the
    // upper bound and shrink after the read.
    std::string buf(size, '\0');
    int n = BIO_read(chain, buf.data(), static_cast<int>(buf.size()));
    BIO_free_all(chain);
    if (n < 0) return false;
    buf.resize(static_cast<size_t>(n));
    *out = std::move(buf);
    return true;
}

bool DecodeStandardMultiSegment(const void* data, size_t size,
                                std::string* out) {
    if (out == nullptr) return false;
    out->clear();
    if (size == 0) return true;
    if (data == nullptr) return false;
    if (size > static_cast<size_t>(INT_MAX)) {
        logging::Get()->warn(
            "base64::DecodeStandardMultiSegment rejecting input size={} "
            "exceeds INT_MAX", size);
        return false;
    }
    if ((size % 4) != 0) return false;

    const char* p = static_cast<const char*>(data);
    size_t seg_start = 0;
    while (seg_start < size) {
        // Walk forward to find the end of the current segment: a 4-byte
        // group that contains at least one '=' is the final group of that
        // segment. Advance by one group at a time.
        size_t seg_end = seg_start;
        bool found_end = false;
        while (seg_end < size) {
            // Validate this 4-byte group.
            for (size_t k = 0; k < 4; ++k) {
                if (!IsValidStandardBase64Char(
                        static_cast<unsigned char>(p[seg_end + k]))) {
                    return false;
                }
            }
            seg_end += 4;
            // If this group contains '=' it is the last group of this segment.
            if (p[seg_end - 1] == '=' || p[seg_end - 2] == '=') {
                found_end = true;
                break;
            }
        }
        if (!found_end) {
            // Reached end of input without finding padding — the last segment
            // ends here without padding (valid: no trailing bytes to round out).
            // It was already consumed in the while loop above; nothing left.
        }
        const size_t seg_len = seg_end - seg_start;
        if (seg_len == 0) break;

        // Validate padding placement within this segment (reuse strict rules).
        if (!ValidateStandardBase64Strict(p + seg_start, seg_len)) {
            return false;
        }

        std::string seg_out;
        if (!DecodeStandard(p + seg_start, seg_len, &seg_out)) return false;
        out->append(seg_out);
        seg_start = seg_end;
    }
    return true;
}

std::string EncodeNoNewline(const void* data, size_t size) {
    if (size == 0 || data == nullptr) return std::string();
    // BIO_write takes an int length; casting a size_t > INT_MAX produces a
    // negative value that BIO interprets as "use strlen" — heap-buffer-overflow
    // on binary data or silent short encode. Reject early, matching the
    // symmetric guard in DecodeStandard.
    if (size > static_cast<size_t>(INT_MAX)) {
        logging::Get()->warn(
            "base64::EncodeNoNewline rejecting input size={} exceeds INT_MAX "
            "(OpenSSL BIO API uses int)", size);
        return std::string();
    }
    BIO* b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        logging::Get()->warn("base64::EncodeNoNewline BIO_new(BIO_f_base64) failed");
        return std::string();
    }
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO* mem = BIO_new(BIO_s_mem());
    if (!mem) {
        logging::Get()->warn("base64::EncodeNoNewline BIO_new(BIO_s_mem) failed");
        BIO_free(b64);
        return std::string();
    }
    BIO* chain = BIO_push(b64, mem);
    int wrote = BIO_write(chain, data, static_cast<int>(size));
    if (wrote < 0 || static_cast<size_t>(wrote) != size) {
        logging::Get()->warn("base64::EncodeNoNewline BIO_write failed: "
                             "wrote={} expected={}", wrote, size);
        BIO_free_all(chain);
        return std::string();
    }
    if (BIO_flush(chain) <= 0) {
        logging::Get()->warn("base64::EncodeNoNewline BIO_flush failed");
        BIO_free_all(chain);
        return std::string();
    }
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(chain, &bptr);
    std::string out;
    if (bptr && bptr->length > 0) {
        out.assign(bptr->data, bptr->length);
    }
    BIO_free_all(chain);
    return out;
}

}  // namespace UTIL_NAMESPACE
