#include "grpc/grpc_timeout.h"

#include <cstdint>
#include <limits>

namespace GRPC_NAMESPACE {

namespace {

// Maximum digit count per the gRPC HTTP/2 grammar `TimeoutValue = 1*8DIGIT`.
// This is the ONLY grammar-enforced ceiling on the parser side: > 8 digits
// is malformed. There is no spec-defined upper bound on the resulting
// duration — `99999999H` (~11,400 years) is grammatically valid. Project
// safety caps (e.g. clamping the resulting deadline) are applied AFTER
// successful parsing as policy, never conflated with grammar validation.
constexpr int kMaxDigits = 8;

// Largest duration representable in `int` milliseconds (parser's out_ms
// type). Spec-valid grammar that produces a duration beyond this clamps
// to INT_MAX and still returns Valid — the gRPC client's request is well-
// formed, the gateway just can't represent the budget without truncation.
constexpr int64_t kMaxOutMs = std::numeric_limits<int>::max();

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

    // Compute the resulting duration in ms. Any spec-grammatical input
    // (1..8 digits × valid unit) is Valid; values beyond the int
    // representation clamp to INT_MAX. The previous code returned Invalid
    // for any value > 24h, conflating grammar with project policy —
    // gRPC HTTP/2 doesn't define a wire-format ceiling, so clients
    // sending `25H` or `99999999H` are spec-compliant and must not get
    // INVALID_ARGUMENT. Local safety caps (e.g. `min(client_timeout,
    // route_timeout)`) are applied AFTER parsing by `ProxyTransaction::
    // Start()`.
    const int64_t ms_per_unit = nanos_per_unit / 1000000;
    if (ms_per_unit > 0) {
        // Whole-millisecond unit (m, S, M, H).
        // Multiplication range check: digits <= 99,999,999 and
        // ms_per_unit <= 3,600,000 → product <= 3.6e14, well within
        // INT64_MAX (~9.2e18). No int64 overflow possible.
        const int64_t product = static_cast<int64_t>(digits) * ms_per_unit;
        if (product < 1) {
            return ParseGrpcTimeoutResult::SubMs;
        }
        // Clamp at INT_MAX so out_ms is always representable. The
        // effective deadline (computed via min(client, route) in
        // Start()) typically picks the smaller value anyway; if the
        // route allows the full clamped value, ArmGrpcDeadline arms it
        // at ~24.8 days, which is far longer than any sensible RPC.
        out_ms = static_cast<int>(std::min(product, kMaxOutMs));
        return ParseGrpcTimeoutResult::Valid;
    }

    // Sub-ms units (u, n). Convert digits * nanos_per_unit to ms; floor.
    // Range check: 99,999,999 * 1000 ns = 9.999e10 ns ≈ 100s, fits in int64.
    const int64_t total_ns = static_cast<int64_t>(digits) * nanos_per_unit;
    const int64_t ms = total_ns / 1000000;
    if (ms < 1) {
        return ParseGrpcTimeoutResult::SubMs;
    }
    out_ms = static_cast<int>(std::min(ms, kMaxOutMs));
    return ParseGrpcTimeoutResult::Valid;
}

std::string EncodeGrpcTimeout(int ms) {
    if (ms < 1) {
        return "1m";
    }

    // Encoding strategy: pick the FINEST unit such that the floor-divided
    // count fits in 8 digits, preferring exact-fit when available.
    //
    // The previous strategy clamped at the 24h spec ceiling, which
    // conflated wire-format with project policy — gRPC HTTP/2 grammar
    // permits any 1..8-digit count in H/M/S/m/u/n. Clamping a 25h
    // budget down to 24H misrepresents the gateway's actual deadline
    // to the upstream. The correct outbound behavior is to encode the
    // actual budget at the finest grammar-legal precision; coarser
    // units cover larger ranges (S handles up to 99999999s ≈ 3.17 years,
    // M up to ~190 years, H up to ~11400 years).
    //
    // Floor-divide rather than round-to-nearest: never overstate the
    // budget to the upstream. The upstream's local deadline ≤ our
    // local deadline; if it's slightly shorter due to truncation that's
    // safer than overstating.
    int64_t ms64 = ms;

    // Step 1 — exact-fit (preserves precision): walk H → M → S → m and
    // pick the coarsest unit whose count is integer AND fits in 8 digits.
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
        if (ms64 % u.ms_per_unit == 0) {
            const int64_t count = ms64 / u.ms_per_unit;
            if (count >= 1 && count <= 99999999) {
                return std::to_string(count) + u.unit;
            }
        }
    }

    // Step 2 — no exact-fit unit; pick the finest unit (smallest
    // ms_per_unit) whose FLOOR-divided count fits in 8 digits. Walking
    // from finest (m) to coarsest (H) means we land at the maximum
    // precision the wire format can carry.
    constexpr UnitChoice fine_to_coarse[] = {
        {1,       'm'},
        {1000,    'S'},
        {60000,   'M'},
        {3600000, 'H'},
    };
    for (const auto& u : fine_to_coarse) {
        const int64_t count = ms64 / u.ms_per_unit;
        if (count >= 1 && count <= 99999999) {
            return std::to_string(count) + u.unit;
        }
    }

    // Step 3 — unreachable for any int input: even H covers up to
    // 99999999h ≈ 11,400 years, far beyond INT_MAX ms (~24.8 days).
    // Defensive fallback uses the maximum legal H value so a malformed
    // future caller (e.g. an int64_t value at the seam) still emits a
    // spec-compliant header.
    return "99999999H";
}

}  // namespace GRPC_NAMESPACE
