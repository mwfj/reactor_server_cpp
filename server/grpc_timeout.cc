#include "grpc/grpc_timeout.h"

namespace GRPC_NAMESPACE {

namespace {

// 24h ceiling per spec.
constexpr int64_t kMaxGrpcTimeoutMs = 24LL * 3600 * 1000;
constexpr int kMaxDigits = 8;

// Multiplier in milliseconds per unit suffix. Sub-ms units (u, n) report
// 0 here; the parser detects the truncation-to-zero case and routes to
// SubMs.
int64_t NanosPerUnit(char unit) noexcept {
    switch (unit) {
        case 'H': return 60LL * 60 * 1000 * 1000000;     // hour
        case 'M': return 60LL * 1000 * 1000000;          // minute
        case 'S': return 1000LL * 1000000;               // second
        case 'm': return 1000LL * 1000;                  // millisecond
        case 'u': return 1000LL;                         // microsecond
        case 'n': return 1LL;                            // nanosecond
        default:  return -1;                              // bad unit
    }
}

}  // namespace

ParseGrpcTimeoutResult ParseGrpcTimeoutMs(std::string_view value,
                                          int& out_ms) noexcept {
    if (value.empty()) {
        // Per the gRPC grammar `TimeoutValue = 1*8DIGIT`, the value
        // must contain at least one digit. An empty value is a grammar
        // violation, NOT "header absent" — callers establish presence
        // BEFORE invoking this parser (the classifier checks
        // `headers.find("grpc-timeout") != end()` first). Returning
        // Invalid here makes a present-but-empty header surface as
        // INVALID_ARGUMENT, matching the canonical malformed-grpc-timeout
        // handling. The Absent return is reserved for callers that
        // signal absence via a dedicated path (e.g. a default-constructed
        // string_view from a caller that hasn't bothered with presence
        // checks); the classifier never reaches that code path today.
        return ParseGrpcTimeoutResult::Invalid;
    }

    size_t i = 0;
    uint64_t digits = 0;
    int digit_count = 0;
    while (i < value.size() && value[i] >= '0' && value[i] <= '9') {
        ++digit_count;
        if (digit_count > kMaxDigits) {
            return ParseGrpcTimeoutResult::Invalid;
        }
        digits = digits * 10 + static_cast<uint64_t>(value[i] - '0');
        ++i;
    }
    if (digit_count == 0) {
        return ParseGrpcTimeoutResult::Invalid;
    }
    if (i + 1 != value.size()) {
        return ParseGrpcTimeoutResult::Invalid;  // missing unit OR trailing junk
    }

    const int64_t nanos_per_unit = NanosPerUnit(value[i]);
    if (nanos_per_unit < 0) {
        return ParseGrpcTimeoutResult::Invalid;
    }

    // Compute nanoseconds first to detect sub-ms vs overflow. Cap-before-
    // multiply guards against int64 overflow: 99,999,999 * NanosPerUnit('H')
    // exceeds INT64_MAX, so we range-check via ms-equivalent before scaling.
    const int64_t ms_per_unit = nanos_per_unit / 1000000;
    if (ms_per_unit > 0) {
        // Whole-millisecond unit (m, S, M, H).
        if (digits > static_cast<uint64_t>(kMaxGrpcTimeoutMs) ||
            static_cast<int64_t>(digits) >
                kMaxGrpcTimeoutMs / ms_per_unit) {
            return ParseGrpcTimeoutResult::Invalid;
        }
        const int64_t ms = static_cast<int64_t>(digits) * ms_per_unit;
        if (ms < 1) {
            return ParseGrpcTimeoutResult::SubMs;
        }
        out_ms = static_cast<int>(ms);
        return ParseGrpcTimeoutResult::Valid;
    }

    // Sub-ms units (u, n). Convert digits * nanos_per_unit to ms; floor.
    // Range check: digits * nanos_per_unit nanoseconds → ms = / 1_000_000.
    // 99,999,999 * 1000 ns = 9.999e10 ns = ~100 s ≪ 24h, so no overflow.
    const int64_t total_ns = static_cast<int64_t>(digits) * nanos_per_unit;
    const int64_t ms = total_ns / 1000000;
    if (ms > kMaxGrpcTimeoutMs) {
        return ParseGrpcTimeoutResult::Invalid;
    }
    if (ms < 1) {
        return ParseGrpcTimeoutResult::SubMs;
    }
    out_ms = static_cast<int>(ms);
    return ParseGrpcTimeoutResult::Valid;
}

std::string EncodeGrpcTimeout(int ms) {
    if (ms < 1) {
        return "1m";
    }

    // Try the largest unit that fits in 8 digits without losing precision.
    // Order: H (3,600,000 ms), M (60,000 ms), S (1,000 ms), m (1 ms).
    struct UnitChoice {
        int64_t ms_per_unit;
        char unit;
    };
    constexpr UnitChoice units[] = {
        {3600000, 'H'},
        {60000,   'M'},
        {1000,    'S'},
        {1,       'm'},
    };

    for (const auto& u : units) {
        if (ms % u.ms_per_unit == 0) {
            const int64_t count = ms / u.ms_per_unit;
            if (count >= 1 && count <= 99999999) {
                return std::to_string(count) + u.unit;
            }
        }
    }

    // No exact fit — fall back to milliseconds. ms <= 86_400_000 (24h cap)
    // fits in 8 digits.
    return std::to_string(ms) + "m";
}

}  // namespace GRPC_NAMESPACE
