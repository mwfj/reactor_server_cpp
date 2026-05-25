#include "config/config_loader.h"
#include "auth/auth_config.h"
#include "auth/auth_url_util.h"        // AUTH_NAMESPACE::HasHttpsScheme
#include "auth/jws_algorithms.h"
#include "http2/http2_constants.h"
#include "http/route_trie.h"         // ParsePattern, ValidatePattern for proxy route_prefix
#include "log/logger.h"
#include "net/dns_resolver.h"        // IsValidHostOrIpLiteral grammar
#include "rate_limit/rate_limit_zone.h"  // RateLimitZone::SHARD_COUNT
#include "observability/observability_config.h"
#include "observability/propagator.h"
#include "nlohmann/json.hpp"

#include <fstream>
#include <sstream>
#include <arpa/inet.h>
#include <cmath>
#include <cstdlib>
#include <stdexcept>
#include <algorithm>
#include <unordered_set>
#include <limits>

using json = nlohmann::json;

// Strict integer parser for security-sensitive auth knobs.
//
// nlohmann/json's `j.value("key", default)` silently coerces non-integer
// JSON values — `true` becomes 1, `1.9` becomes 1 — which would let invalid
// configuration pass validation for fields like `leeway_sec`, `cache_sec`,
// `timeout_sec`, etc. An operator typo that stores `"leeway_sec": true`
// would result in a 1-second leeway instead of surfacing as a config error.
//
// This helper rejects non-integer JSON at parse time. `is_number_integer()`
// is the right gate: it returns true for both signed and unsigned integers
// and false for booleans, floats, null, strings, arrays, and objects.
//
// Range hardening (review round): `is_number_integer()` returns true for
// ANY integer that fits in nlohmann/json's internal int64/uint64
// representation, including ones that DON'T fit in `int`. Without an
// explicit range check, `v.get<int>()` would wrap or truncate values like
// 4294967297 — letting an operator's intended-large `leeway_sec` quietly
// validate as a small wrapped value. We read as int64/uint64 first,
// range-check against [INT_MIN, INT_MAX], and throw on overflow so
// out-of-range never reaches the caller.
static int ParseStrictInt(const nlohmann::json& j, const std::string& key,
                          int default_value, const std::string& context) {
    if (!j.contains(key)) return default_value;
    const auto& v = j[key];
    // Top-level callers pass an empty context; nested callers pass e.g.
    // "circuit_breaker" or "auth.issuers.<name>". Build the prefix so the
    // error reads naturally in both shapes (no leading "." on top level).
    const std::string prefix = context.empty() ? key : (context + "." + key);
    // JSON null is NOT treated as "field absent" (earlier behavior). A
    // templated config that renders `"key": null` — typically because a
    // variable is missing or unrendered — should surface loudly, not
    // silently fall back to the default. Strict-typing guarantee means
    // null fails the same way `true` or `1.9` would.
    if (!v.is_number_integer()) {
        throw std::invalid_argument(
            prefix + " must be an integer "
            "(got " + std::string(v.type_name()) + ")");
    }
    // Unsigned values that overflow uint64-to-int64 must be caught with
    // is_number_unsigned() FIRST — get<int64_t>() on a too-large unsigned
    // value would itself wrap before our range check could catch it.
    if (v.is_number_unsigned()) {
        uint64_t u = v.get<uint64_t>();
        if (u > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            throw std::invalid_argument(
                prefix + " value " + std::to_string(u) +
                " is out of int range (max " +
                std::to_string(std::numeric_limits<int>::max()) + ")");
        }
        return static_cast<int>(u);
    }
    int64_t s = v.get<int64_t>();
    if (s < std::numeric_limits<int>::min() ||
        s > std::numeric_limits<int>::max()) {
        throw std::invalid_argument(
            prefix + " value " + std::to_string(s) +
            " is out of int range [" +
            std::to_string(std::numeric_limits<int>::min()) + ", " +
            std::to_string(std::numeric_limits<int>::max()) + "]");
    }
    return static_cast<int>(s);
}

// Header-name allow-list helper for auth.forward.
//
// auth.forward injects HTTP request headers into the forwarded upstream
// request via HeaderRewriter. If an operator misconfigures
// the output names to reserved categories, the resulting request would be
// either malformed, ambiguous, or spoofable:
//
//   - HTTP/2 pseudo-headers (`:method`, `:path`, `:scheme`, `:authority`,
//     `:status`): nghttp2 rejects these as regular headers; injecting them
//     would either fail the request or be silently dropped depending on
//     the encoder.
//   - Hop-by-hop headers (RFC 7230 §6.1: Connection, Keep-Alive,
//     Proxy-Authenticate, Proxy-Authorization, TE, Trailer,
//     Transfer-Encoding, Upgrade): these are local to a single hop and
//     MUST NOT be forwarded; injecting them via auth would fight the
//     existing HeaderRewriter hop-by-hop strip.
//   - Framing-critical headers (Host, Content-Length, Content-Type,
//     Content-Encoding): a client-controlled claim could rewrite Host
//     (request smuggling vector against backends that trust it for
//     virtual-hosting), Content-Length (HTTP request smuggling), or
//     content typing (JSON/XML parser confusion).
//   - Authorization: would conflict with `preserve_authorization` —
//     either both write and one wins unpredictably, or the upstream
//     receives a forged identity.
//   - HeaderRewriter-owned hop-identity headers (Via, X-Forwarded-For,
//     X-Forwarded-Proto): the existing forwarding path appends to or
//     overwrites these on every outbound request. An auth.forward mapping
//     to one of these names would fight the rewriter — Via would get the
//     identity value clobbered (or appended onto) by the gateway's
//     `VIA_ENTRY`; X-Forwarded-For would be appended to the client-IP
//     chain, mangling both the identity signal and the proxy chain that
//     downstream services rely on. Reject at config load instead of
//     producing silently mangled headers at runtime. These names are
//     reserved unconditionally — even if the operator turns off
//     `set_via_header` / `set_x_forwarded_for` / `set_x_forwarded_proto`,
//     the names retain their well-known semantics and should not be
//     repurposed for identity injection.
//
// Match is case-insensitive. Caller passes already-lowercased name.
// RFC 7230 §3.2.6 field-name validator (the `token` production).
//
// HTTP header names are a strict subset of printable ASCII — the "tchar"
// rule excludes whitespace, control chars, slashes, parens, angle
// brackets, colons, at-signs, commas, quote chars, curly braces, and more.
// HttpRequestSerializer writes the configured name verbatim into the
// upstream request, so if we accept a malformed name here (e.g. "X Bad"
// with a space, or "X/Bad" with a slash) every forwarded request becomes
// malformed HTTP as soon as auth enforcement lands — a deployment-
// stopping bug masquerading as a config typo.
//
// Valid tchar: A-Z, a-z, 0-9, and the punctuation set
//   ! # $ % & ' * + - . ^ _ ` | ~
// Everything else (including `:`, which is separately caught by the
// pseudo-header reserved-name check, and space / slash / paren / etc.)
// is rejected at config load.
static bool IsValidHttpFieldName(const std::string& name) {
    if (name.empty()) return false;
    for (char c : name) {
        unsigned char uc = static_cast<unsigned char>(c);
        // DIGIT / ALPHA
        if ((uc >= '0' && uc <= '9') ||
            (uc >= 'A' && uc <= 'Z') ||
            (uc >= 'a' && uc <= 'z')) continue;
        // tchar punctuation (RFC 7230 §3.2.6 exact list)
        switch (uc) {
            case '!': case '#': case '$': case '%': case '&':
            case '\'': case '*': case '+': case '-': case '.':
            case '^': case '_': case '`': case '|': case '~':
                continue;
            default:
                return false;
        }
    }
    return true;
}

static bool IsReservedAuthForwardHeader(const std::string& lower) {
    if (!lower.empty() && lower[0] == ':') return true;  // HTTP/2 pseudo
    // Validates RFC 7230 §3.2.6 token rules — applied separately and earlier
    // in the add_header lambda (on the ORIGINAL case-preserved name). See
    // IsValidHttpFieldName for details.
    static const std::unordered_set<std::string> kReserved = {
        // Hop-by-hop per RFC 7230 §6.1
        "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te", "trailer", "transfer-encoding",
        "upgrade",
        // Non-standard hop-by-hop legacy header that
        // HeaderRewriter::IsHopByHopHeader() also strips. Forwarding
        // identity through `proxy-connection` would be silently dropped
        // at outbound time, so reject at config load with a clear error
        // instead of a confusing empty-header symptom later.
        "proxy-connection",
        // Framing-critical (corrupting these is a smuggling/parser-confusion
        // vector against the upstream)
        "host", "content-length", "content-type", "content-encoding",
        // Conflicts with preserve_authorization
        "authorization",
        // Owned by HeaderRewriter on every outbound hop — see header
        // comment. Reserved unconditionally (even with the rewriter's
        // per-name flag off) because these names carry proxy-chain /
        // hop semantics that must not be repurposed for identity.
        "via", "x-forwarded-for", "x-forwarded-proto",
        // Gateway-owned: HeaderRewriter emits the undetermined sentinel
        // here and unconditionally erases client copies on every
        // outbound rewrite (server/header_rewriter.cc lines ~97 +
        // ~172-283). An operator mapping subject_header / raw_jwt_header
        // / a claims_to_headers target to this name would validate
        // cleanly but see the configured value silently dropped at
        // runtime — reject at load instead.
        "x-auth-undetermined",
    };
    return kReserved.count(lower) > 0;
}

// Serialize a single AuthPolicy to JSON (mirror of ParseAuthPolicy for
// ToJson round-trip). Omits defaulted fields only when they would collapse
// noisily; defaulted simple fields are always emitted to keep the output
// shape stable across round-trips.
static nlohmann::json SerializeAuthPolicy(const AUTH_NAMESPACE::AuthPolicy& p) {
    nlohmann::json out;
    if (!p.name.empty()) out["name"] = p.name;
    out["enabled"] = p.enabled;
    if (!p.applies_to.empty()) out["applies_to"] = p.applies_to;
    if (!p.issuers.empty()) out["issuers"] = p.issuers;
    if (!p.required_scopes.empty()) out["required_scopes"] = p.required_scopes;
    if (!p.required_audience.empty()) out["required_audience"] = p.required_audience;
    out["on_undetermined"] = p.on_undetermined;
    out["realm"] = p.realm;
    return out;
}

// Parse a single AuthPolicy JSON object. Used both for inline
// `upstreams[i].proxy.auth` and for top-level `auth.policies[]` entries.
// `context` is embedded in error messages so operators can locate the
// offending block.
//
// `allow_applies_to` controls whether the `applies_to` field is permitted
// in this JSON. Top-level policies set it to true (applies_to is the
// REQUIRED prefix declaration). Inline proxy.auth blocks set it to false:
// the prefix for an inline policy is
// derived from `proxy.route_prefix` at AuthManager::RegisterPolicy time,
// and an inline `applies_to` would be silently ignored — the JSON would
// then describe a different protected path than what the runtime uses,
// which is a config-correctness bug. Reject loudly at parse time.
static void ParseAuthPolicy(const nlohmann::json& j, AUTH_NAMESPACE::AuthPolicy& out,
                            const std::string& context,
                            bool allow_applies_to = true) {
    if (!j.is_object()) {
        throw std::invalid_argument(context + " must be a JSON object");
    }
    // Defensive reset: callers today pass fresh AuthPolicy locals, but a
    // reload path can easily re-parse into an existing object, in which case
    // the *_vec fields would otherwise accumulate entries across reloads.
    // Clear up front — the only state preserved
    // across ParseAuthPolicy is what this function explicitly rewrites.
    out.applies_to.clear();
    out.issuers.clear();
    out.required_scopes.clear();
    out.name = j.value("name", std::string{});
    out.enabled = j.value("enabled", false);
    if (j.contains("applies_to")) {
        // Inline-policy guard: applies_to is meaningless inside an inline
        // proxy.auth block (the prefix comes from proxy.route_prefix).
        // Accepting it would let the JSON describe one protected path
        // while the runtime applies a different one — a misleading
        // round-trip and a likely operator-confusion vector. Reject and
        // tell the operator where the prefix actually comes from.
        if (!allow_applies_to) {
            throw std::invalid_argument(
                context + ".applies_to is not permitted on inline auth "
                "(the prefix is derived from the surrounding proxy's "
                "route_prefix, ). Remove "
                "applies_to here, or move this policy to top-level "
                "auth.policies[] if it needs an explicit prefix list.");
        }
        if (!j["applies_to"].is_array()) {
            throw std::invalid_argument(
                context + ".applies_to must be an array of strings");
        }
        for (const auto& p : j["applies_to"]) {
            if (!p.is_string()) {
                throw std::invalid_argument(
                    context + ".applies_to entries must be strings");
            }
            out.applies_to.push_back(p.get<std::string>());
        }
    }
    if (j.contains("issuers")) {
        if (!j["issuers"].is_array()) {
            throw std::invalid_argument(
                context + ".issuers must be an array of strings");
        }
        for (const auto& p : j["issuers"]) {
            if (!p.is_string()) {
                throw std::invalid_argument(
                    context + ".issuers entries must be strings");
            }
            out.issuers.push_back(p.get<std::string>());
        }
    }
    if (j.contains("required_scopes")) {
        if (!j["required_scopes"].is_array()) {
            throw std::invalid_argument(
                context + ".required_scopes must be an array of strings");
        }
        for (const auto& p : j["required_scopes"]) {
            if (!p.is_string()) {
                throw std::invalid_argument(
                    context + ".required_scopes entries must be strings");
            }
            out.required_scopes.push_back(p.get<std::string>());
        }
    }
    out.required_audience = j.value("required_audience", std::string{});
    out.on_undetermined = j.value("on_undetermined", std::string("deny"));
    out.realm = j.value("realm", std::string("api"));
}

// Parse a single IssuerConfig JSON object for the top-level
// `auth.issuers[name]` map.
static void ParseIssuerConfig(const std::string& name, const nlohmann::json& j,
                              AUTH_NAMESPACE::IssuerConfig& out) {
    const std::string ctx = "auth.issuers." + name;
    if (!j.is_object()) {
        throw std::invalid_argument(ctx + " must be a JSON object");
    }
    out.name = name;
    out.issuer_url = j.value("issuer_url", std::string{});
    out.discovery = j.value("discovery", true);
    out.jwks_uri = j.value("jwks_uri", std::string{});
    out.upstream = j.value("upstream", std::string{});
    out.mode = j.value("mode", std::string("jwt"));
    out.leeway_sec = ParseStrictInt(j, "leeway_sec", 30, ctx);
    out.jwks_cache_sec = ParseStrictInt(j, "jwks_cache_sec", 300, ctx);
    out.jwks_refresh_timeout_sec =
        ParseStrictInt(j, "jwks_refresh_timeout_sec", 5, ctx);
    out.discovery_retry_sec =
        ParseStrictInt(j, "discovery_retry_sec", 30, ctx);

    // Reset collection / sub-object fields BEFORE the conditional parse
    // blocks. Without this, reparsing into an existing IssuerConfig (the
    // SIGHUP reload path) would silently keep stale audiences / algorithms
    // / required_claims / introspection settings if those keys were removed
    // from the new JSON. Source defaults from a fresh struct so removed
    // keys behave identically to fresh construction (e.g. algorithms
    // returns to {"RS256"}, not empty).
    static const AUTH_NAMESPACE::IssuerConfig kDefaults{};
    out.audiences = kDefaults.audiences;
    out.algorithms = kDefaults.algorithms;
    out.required_claims = kDefaults.required_claims;
    out.introspection = kDefaults.introspection;

    if (j.contains("audiences")) {
        if (!j["audiences"].is_array()) {
            throw std::invalid_argument(ctx + ".audiences must be an array");
        }
        for (const auto& v : j["audiences"]) {
            if (!v.is_string()) {
                throw std::invalid_argument(
                    ctx + ".audiences entries must be strings");
            }
            out.audiences.push_back(v.get<std::string>());
        }
    }
    if (j.contains("algorithms")) {
        if (!j["algorithms"].is_array()) {
            throw std::invalid_argument(ctx + ".algorithms must be an array");
        }
        // Algorithms has a non-empty default ({"RS256"}). When the key is
        // explicitly present in JSON, the user's list fully replaces the
        // default — clear before pushing.
        out.algorithms.clear();
        for (const auto& v : j["algorithms"]) {
            if (!v.is_string()) {
                throw std::invalid_argument(
                    ctx + ".algorithms entries must be strings");
            }
            out.algorithms.push_back(v.get<std::string>());
        }
    }
    if (j.contains("required_claims")) {
        if (!j["required_claims"].is_array()) {
            throw std::invalid_argument(
                ctx + ".required_claims must be an array");
        }
        for (const auto& v : j["required_claims"]) {
            if (!v.is_string()) {
                throw std::invalid_argument(
                    ctx + ".required_claims entries must be strings");
            }
            out.required_claims.push_back(v.get<std::string>());
        }
    }
    if (j.contains("introspection")) {
        if (!j["introspection"].is_object()) {
            throw std::invalid_argument(
                ctx + ".introspection must be an object");
        }
        const auto& i = j["introspection"];
        // Reject inline client_secret — only env-var sourcing is allowed
        //.
        if (i.contains("client_secret")) {
            throw std::invalid_argument(
                ctx + ".introspection.client_secret must NOT be set inline; "
                "use client_secret_env instead");
        }
        out.introspection.endpoint = i.value("endpoint", std::string{});
        out.introspection.client_id = i.value("client_id", std::string{});
        out.introspection.client_secret_env =
            i.value("client_secret_env", std::string{});
        out.introspection.auth_style =
            i.value("auth_style", std::string("basic"));
        const std::string ictx = ctx + ".introspection";
        out.introspection.timeout_sec =
            ParseStrictInt(i, "timeout_sec", 3, ictx);
        out.introspection.cache_sec =
            ParseStrictInt(i, "cache_sec", 60, ictx);
        out.introspection.negative_cache_sec =
            ParseStrictInt(i, "negative_cache_sec", 10, ictx);
        out.introspection.stale_grace_sec =
            ParseStrictInt(i, "stale_grace_sec", 30, ictx);
        out.introspection.max_entries =
            ParseStrictInt(i, "max_entries", 100000, ictx);
        out.introspection.shards = ParseStrictInt(i, "shards", 16, ictx);
    }
}

// Parse the top-level `auth` block into ServerConfig::auth.
static void ParseAuthConfig(const nlohmann::json& j, AUTH_NAMESPACE::AuthConfig& out) {
    if (!j.is_object()) {
        throw std::invalid_argument("auth must be a JSON object");
    }
    out.enabled = j.value("enabled", false);
    out.debug_response_headers = j.value("debug_response_headers", false);
    out.hmac_cache_key_env = j.value("hmac_cache_key_env", std::string{});

    // Reset collection / sub-object fields BEFORE the conditional parse
    // blocks. Mirrors the defensive reset already in ParseAuthPolicy.
    // Without this, reparsing into an existing AuthConfig (SIGHUP reload)
    // would silently keep stale issuers / policies / forward settings if
    // those keys were removed from the new JSON.
    out.issuers.clear();
    out.policies.clear();
    out.forward = AUTH_NAMESPACE::AuthForwardConfig{};

    if (j.contains("issuers")) {
        if (!j["issuers"].is_object()) {
            throw std::invalid_argument(
                "auth.issuers must be an object mapping name -> IssuerConfig");
        }
        for (auto it = j["issuers"].begin(); it != j["issuers"].end(); ++it) {
            AUTH_NAMESPACE::IssuerConfig ic;
            ParseIssuerConfig(it.key(), it.value(), ic);
            out.issuers.emplace(it.key(), std::move(ic));
        }
    }

    if (j.contains("policies")) {
        if (!j["policies"].is_array()) {
            throw std::invalid_argument(
                "auth.policies must be an array of AuthPolicy objects");
        }
        for (size_t i = 0; i < j["policies"].size(); ++i) {
            AUTH_NAMESPACE::AuthPolicy p;
            ParseAuthPolicy(j["policies"][i], p,
                            "auth.policies[" + std::to_string(i) + "]");
            out.policies.push_back(std::move(p));
        }
    }

    if (j.contains("forward")) {
        if (!j["forward"].is_object()) {
            throw std::invalid_argument("auth.forward must be an object");
        }
        const auto& f = j["forward"];
        out.forward.subject_header =
            f.value("subject_header", std::string("X-Auth-Subject"));
        out.forward.issuer_header =
            f.value("issuer_header", std::string("X-Auth-Issuer"));
        out.forward.scopes_header =
            f.value("scopes_header", std::string("X-Auth-Scopes"));
        out.forward.raw_jwt_header =
            f.value("raw_jwt_header", std::string{});
        out.forward.strip_inbound_identity_headers =
            f.value("strip_inbound_identity_headers", true);
        out.forward.preserve_authorization =
            f.value("preserve_authorization", true);
        if (f.contains("claims_to_headers")) {
            if (!f["claims_to_headers"].is_object()) {
                throw std::invalid_argument(
                    "auth.forward.claims_to_headers must be an object "
                    "mapping claim-name -> header-name");
            }
            for (auto it = f["claims_to_headers"].begin();
                 it != f["claims_to_headers"].end(); ++it) {
                if (!it.value().is_string()) {
                    throw std::invalid_argument(
                        "auth.forward.claims_to_headers values must be strings");
                }
                out.forward.claims_to_headers.emplace(
                    it.key(), it.value().get<std::string>());
            }
        }
    }
}

// Streaming-response validation bounds. Anonymous namespace keeps these
// file-private without colliding with the `static`-qualified helpers above;
// both patterns coexist in this file.
namespace {

constexpr uint32_t kMinRelayBufferLimitBytes = 16 * 1024;
constexpr uint32_t kMaxRelayBufferLimitBytes = 64 * 1024 * 1024;
constexpr uint32_t kMaxStreamIdleTimeoutSec = 3600;
constexpr uint32_t kMaxStreamDurationSec = 86400;
constexpr int kMaxProxyRetryCount = 10;

// Auto-append always_off sampler routes for gateway self-noise paths
// (`/metrics`, `/health`, `/stats`) so the operator's own probes never
// pollute traces. Operator-supplied entries with the same EXACT path
// are preserved verbatim — only paths the operator hasn't already
// chosen to override get the always_off default.
//
// Order matters: the sampler does a linear first-match scan with
// path-or-subtree prefix matching (see
// `ObservabilityManager::EffectiveSamplerForPath`). An operator-
// supplied wildcard route like `path: "/", sampler: always_on` would
// outvote a trailing self-noise entry. We therefore PREPEND
// auto-defaults so they win against wildcards. Operator wins only on
// EXACT path match (skip-if-exists above) — the documented contract.
void ApplySamplerSelfNoiseDefaults(
    OBSERVABILITY_NAMESPACE::ObservabilityConfig& obs) {
    std::vector<OBSERVABILITY_NAMESPACE::SamplerRouteOverride> auto_defaults;
    auto auto_append = [&](const std::string& path) {
        if (path.empty() || path[0] != '/') return;
        // Defense-in-depth: bare "/" is hard-rejected at ConfigLoader::
        // Validate, but this lambda runs at load (before Validate) AND
        // from programmatic callers that may bypass Validate. Skip
        // silently — the Validate path is the source-of-truth error.
        if (path == "/") return;
        for (const auto& existing : obs.traces.sampler.routes) {
            if (existing.path == path) return;
        }
        for (const auto& existing : auto_defaults) {
            if (existing.path == path) return;
        }
        OBSERVABILITY_NAMESPACE::SamplerRouteOverride o;
        o.path    = path;
        o.sampler = OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOff;
        auto_defaults.push_back(std::move(o));
    };
    if (obs.metrics.exporter ==
        OBSERVABILITY_NAMESPACE::kExporterPrometheusPull) {
        auto_append(obs.metrics.prometheus.path);
    }
    auto_append("/health");
    auto_append("/stats");
    if (auto_defaults.empty()) return;
    // Info-log so an operator who configured a catch-all `path: "/",
    // sampler: always_on` sees that the gateway's self-noise paths
    // have been prepended ahead of their wildcard. Without this log
    // the override is invisible — operators would have to dump
    // `traces.sampler.routes` post-load to discover it.
    std::string names;
    for (size_t i = 0; i < auto_defaults.size(); ++i) {
        if (i) names += ", ";
        names += auto_defaults[i].path;
    }
    logging::Get()->info(
        "Sampler: auto-prepended always_off self-noise routes for [{}] "
        "(prepended ahead of operator-supplied routes so a catch-all "
        "wildcard cannot outvote them)",
        names);
    obs.traces.sampler.routes.insert(
        obs.traces.sampler.routes.begin(),
        std::make_move_iterator(auto_defaults.begin()),
        std::make_move_iterator(auto_defaults.end()));
}

}  // namespace

ServerConfig ConfigLoader::LoadFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open config file: " + path);
    }

    std::ostringstream ss;
    ss << file.rdbuf();
    return LoadFromString(ss.str());
}

ServerConfig ConfigLoader::LoadFromString(const std::string& json_str) {
    json j;
    try {
        j = json::parse(json_str);
    } catch (const json::parse_error& e) {
        throw std::runtime_error(std::string("JSON parse error: ") + e.what());
    }

    ServerConfig config;

    // Top-level fields
    if (j.contains("bind_host")) {
        if (!j["bind_host"].is_string())
            throw std::runtime_error("bind_host must be a string");
        config.bind_host = j["bind_host"].get<std::string>();
    }
    // Top-level integer fields go through ParseStrictInt for the same
    // reasons the nested CB/auth/rate_limit blocks do: nlohmann's
    // `.get<int>()` silently wraps oversized values (e.g. {"bind_port":
    // 4294967297} loaded as port 1), and `.is_number_integer()` accepts
    // any int64/uint64 that fits in JSON's representation, including
    // ones that don't fit in `int`. ParseStrictInt range-checks against
    // [INT_MIN, INT_MAX] before casting and rejects null/bool/float/string.
    config.bind_port =
        ParseStrictInt(j, "bind_port", config.bind_port, "");
    config.max_connections =
        ParseStrictInt(j, "max_connections", config.max_connections, "");
    config.idle_timeout_sec =
        ParseStrictInt(j, "idle_timeout_sec", config.idle_timeout_sec, "");
    config.worker_threads =
        ParseStrictInt(j, "worker_threads", config.worker_threads, "");
    if (j.contains("max_header_size")) {
        if (j["max_header_size"].is_number_unsigned()) {
            config.max_header_size = j["max_header_size"].get<size_t>();
        } else {
            throw std::runtime_error("max_header_size must be a non-negative integer");
        }
    }
    if (j.contains("max_body_size")) {
        if (j["max_body_size"].is_number_unsigned()) {
            config.max_body_size = j["max_body_size"].get<size_t>();
        } else {
            throw std::runtime_error("max_body_size must be a non-negative integer");
        }
    }
    if (j.contains("max_ws_message_size")) {
        if (j["max_ws_message_size"].is_number_unsigned()) {
            config.max_ws_message_size = j["max_ws_message_size"].get<size_t>();
        } else {
            throw std::runtime_error("max_ws_message_size must be a non-negative integer");
        }
    }
    config.request_timeout_sec = ParseStrictInt(
        j, "request_timeout_sec", config.request_timeout_sec, "");
    config.shutdown_drain_timeout_sec = ParseStrictInt(
        j, "shutdown_drain_timeout_sec",
        config.shutdown_drain_timeout_sec, "");

    // TLS section
    if (j.contains("tls")) {
        if (!j["tls"].is_object())
            throw std::runtime_error("tls must be an object");
    }
    if (j.contains("tls") && j["tls"].is_object()) {
        auto& tls = j["tls"];
        if (tls.contains("enabled")) {
            if (!tls["enabled"].is_boolean())
                throw std::runtime_error("tls.enabled must be a boolean");
            config.tls.enabled = tls["enabled"].get<bool>();
        }
        if (tls.contains("cert_file")) {
            if (!tls["cert_file"].is_string())
                throw std::runtime_error("tls.cert_file must be a string");
            config.tls.cert_file = tls["cert_file"].get<std::string>();
        }
        if (tls.contains("key_file")) {
            if (!tls["key_file"].is_string())
                throw std::runtime_error("tls.key_file must be a string");
            config.tls.key_file = tls["key_file"].get<std::string>();
        }
        if (tls.contains("min_version")) {
            if (!tls["min_version"].is_string())
                throw std::runtime_error("tls.min_version must be a string");
            config.tls.min_version = tls["min_version"].get<std::string>();
        }
    }

    // HTTP/2 section
    if (j.contains("http2")) {
        if (!j["http2"].is_object())
            throw std::runtime_error("http2 must be an object");
        auto& h2 = j["http2"];
        if (h2.contains("enabled")) {
            if (!h2["enabled"].is_boolean())
                throw std::runtime_error("http2.enabled must be a boolean");
            config.http2.enabled = h2["enabled"].get<bool>();
        }
        if (h2.contains("max_concurrent_streams")) {
            if (!h2["max_concurrent_streams"].is_number_unsigned())
                throw std::runtime_error("http2.max_concurrent_streams must be a non-negative integer");
            config.http2.max_concurrent_streams = h2["max_concurrent_streams"].get<uint32_t>();
        }
        if (h2.contains("initial_window_size")) {
            if (!h2["initial_window_size"].is_number_unsigned())
                throw std::runtime_error("http2.initial_window_size must be a non-negative integer");
            config.http2.initial_window_size = h2["initial_window_size"].get<uint32_t>();
        }
        if (h2.contains("max_frame_size")) {
            if (!h2["max_frame_size"].is_number_unsigned())
                throw std::runtime_error("http2.max_frame_size must be a non-negative integer");
            config.http2.max_frame_size = h2["max_frame_size"].get<uint32_t>();
        }
        if (h2.contains("max_header_list_size")) {
            if (!h2["max_header_list_size"].is_number_unsigned())
                throw std::runtime_error("http2.max_header_list_size must be a non-negative integer");
            config.http2.max_header_list_size = h2["max_header_list_size"].get<uint32_t>();
        }
        if (h2.contains("enable_push")) {
            if (!h2["enable_push"].is_boolean())
                throw std::runtime_error("http2.enable_push must be a boolean");
            config.http2.enable_push = h2["enable_push"].get<bool>();
        }
        if (h2.contains("streaming")) {
            if (!h2["streaming"].is_object())
                throw std::runtime_error("http2.streaming must be an object");
            auto& s = h2["streaming"];
            if (s.contains("high_water_bytes")) {
                if (!s["high_water_bytes"].is_number_unsigned())
                    throw std::runtime_error("http2.streaming.high_water_bytes must be a non-negative integer");
                config.http2.streaming.high_water_bytes = s["high_water_bytes"].get<size_t>();
            }
            if (s.contains("low_water_bytes")) {
                if (!s["low_water_bytes"].is_number_unsigned())
                    throw std::runtime_error("http2.streaming.low_water_bytes must be a non-negative integer");
                config.http2.streaming.low_water_bytes = s["low_water_bytes"].get<size_t>();
            }
            if (s.contains("window_update_bytes")) {
                if (!s["window_update_bytes"].is_number_unsigned())
                    throw std::runtime_error("http2.streaming.window_update_bytes must be a non-negative integer");
                config.http2.streaming.window_update_bytes = s["window_update_bytes"].get<size_t>();
            }
        }
    }

    // HTTP/1.1 section — inbound streaming-request body watermarks.
    if (j.contains("http1")) {
        if (!j["http1"].is_object())
            throw std::runtime_error("http1 must be an object");
        auto& h1 = j["http1"];
        if (h1.contains("streaming")) {
            if (!h1["streaming"].is_object())
                throw std::runtime_error("http1.streaming must be an object");
            auto& s = h1["streaming"];
            if (s.contains("high_water_bytes")) {
                if (!s["high_water_bytes"].is_number_unsigned())
                    throw std::runtime_error("http1.streaming.high_water_bytes must be a non-negative integer");
                config.http1.streaming.high_water_bytes = s["high_water_bytes"].get<size_t>();
            }
            if (s.contains("low_water_bytes")) {
                if (!s["low_water_bytes"].is_number_unsigned())
                    throw std::runtime_error("http1.streaming.low_water_bytes must be a non-negative integer");
                config.http1.streaming.low_water_bytes = s["low_water_bytes"].get<size_t>();
            }
        }
    }

    // Log section
    if (j.contains("log")) {
        if (!j["log"].is_object())
            throw std::runtime_error("log must be an object");
    }
    if (j.contains("log") && j["log"].is_object()) {
        auto& log = j["log"];
        if (log.contains("level")) {
            if (!log["level"].is_string())
                throw std::runtime_error("log.level must be a string");
            config.log.level = log["level"].get<std::string>();
        }
        if (log.contains("file")) {
            if (!log["file"].is_string())
                throw std::runtime_error("log.file must be a string");
            config.log.file = log["file"].get<std::string>();
        }
        if (log.contains("max_file_size")) {
            if (log["max_file_size"].is_number_unsigned()) {
                config.log.max_file_size = log["max_file_size"].get<size_t>();
            } else {
                throw std::runtime_error("log.max_file_size must be a non-negative integer");
            }
        }
        config.log.max_files =
            ParseStrictInt(log, "max_files", config.log.max_files, "log");
    }

    // Upstreams section
    if (j.contains("upstreams")) {
        if (!j["upstreams"].is_array())
            throw std::runtime_error("upstreams must be an array");
        for (const auto& item : j["upstreams"]) {
            if (!item.is_object())
                throw std::runtime_error("each upstream entry must be an object");
            UpstreamConfig upstream;
            upstream.name = item.value("name", "");
            upstream.host = item.value("host", "");
            // Integer fields use ParseStrictInt throughout the upstream
            // block: nlohmann/json's json::value<int>() silently coerces
            // booleans (true → 1), floats (1.9 → 1), and oversized
            // unsigned values (4294967297 → 1). For security-sensitive
            // routing knobs (ports, timeouts, retry counts), that
            // quiet coercion would mean a malformed config silently
            // retargets traffic or rewrites retry semantics instead of
            // surfacing as an error. ParseStrictInt rejects non-integer
            // JSON AND out-of-int-range values (review P2 hardening).
            const std::string up_ctx = "upstreams['" +
                (upstream.name.empty() ? std::string("?") : upstream.name) +
                "']";
            upstream.port = ParseStrictInt(item, "port", 80, up_ctx);

            if (item.contains("tls")) {
                if (!item["tls"].is_object())
                    throw std::runtime_error("upstream tls must be an object");
                auto& tls = item["tls"];
                upstream.tls.enabled = tls.value("enabled", false);
                upstream.tls.ca_file = tls.value("ca_file", "");
                upstream.tls.verify_peer = tls.value("verify_peer", true);
                upstream.tls.sni_hostname = tls.value("sni_hostname", "");
                upstream.tls.min_version = tls.value("min_version", "1.2");
            }

            if (item.contains("pool")) {
                if (!item["pool"].is_object())
                    throw std::runtime_error("upstream pool must be an object");
                auto& pool = item["pool"];
                const std::string pool_ctx = up_ctx + ".pool";
                upstream.pool.max_connections =
                    ParseStrictInt(pool, "max_connections", 64, pool_ctx);
                upstream.pool.max_idle_connections =
                    ParseStrictInt(pool, "max_idle_connections", 16, pool_ctx);
                upstream.pool.connect_timeout_ms =
                    ParseStrictInt(pool, "connect_timeout_ms", 5000, pool_ctx);
                upstream.pool.idle_timeout_sec =
                    ParseStrictInt(pool, "idle_timeout_sec", 90, pool_ctx);
                upstream.pool.max_lifetime_sec =
                    ParseStrictInt(pool, "max_lifetime_sec", 3600, pool_ctx);
                upstream.pool.max_requests_per_conn =
                    ParseStrictInt(pool, "max_requests_per_conn", 0, pool_ctx);
            }

            if (item.contains("proxy")) {
                if (!item["proxy"].is_object())
                    throw std::runtime_error("upstream proxy must be an object");
                auto& proxy = item["proxy"];
                upstream.proxy.buffering = proxy.value("buffering", "auto");
                upstream.proxy.relay_buffer_limit_bytes =
                    proxy.value("relay_buffer_limit_bytes", 1048576u);
                upstream.proxy.auto_stream_content_length_threshold_bytes =
                    proxy.value("auto_stream_content_length_threshold_bytes", 262144u);
                upstream.proxy.stream_idle_timeout_sec =
                    proxy.value("stream_idle_timeout_sec", 30u);
                upstream.proxy.stream_max_duration_sec =
                    proxy.value("stream_max_duration_sec", 0u);
                upstream.proxy.h10_streaming =
                    proxy.value("h10_streaming", "close");
                upstream.proxy.forward_trailers =
                    proxy.value("forward_trailers", false);
                upstream.proxy.route_prefix = proxy.value("route_prefix", "");
                upstream.proxy.strip_prefix = proxy.value("strip_prefix", false);
                upstream.proxy.response_timeout_ms = ParseStrictInt(
                    proxy, "response_timeout_ms", 30000, up_ctx + ".proxy");
                upstream.proxy.protocol = proxy.value("protocol", "auto");

                if (proxy.contains("methods")) {
                    if (!proxy["methods"].is_array())
                        throw std::runtime_error("upstream proxy methods must be an array");
                    for (const auto& m : proxy["methods"]) {
                        if (!m.is_string())
                            throw std::runtime_error("upstream proxy method must be a string");
                        upstream.proxy.methods.push_back(m.get<std::string>());
                    }
                }

                if (proxy.contains("header_rewrite")) {
                    if (!proxy["header_rewrite"].is_object())
                        throw std::runtime_error("upstream proxy header_rewrite must be an object");
                    auto& hr = proxy["header_rewrite"];
                    upstream.proxy.header_rewrite.set_x_forwarded_for = hr.value("set_x_forwarded_for", true);
                    upstream.proxy.header_rewrite.set_x_forwarded_proto = hr.value("set_x_forwarded_proto", true);
                    upstream.proxy.header_rewrite.set_via_header = hr.value("set_via_header", true);
                    upstream.proxy.header_rewrite.rewrite_host = hr.value("rewrite_host", true);
                }

                if (proxy.contains("retry")) {
                    if (!proxy["retry"].is_object())
                        throw std::runtime_error("upstream proxy retry must be an object");
                    auto& r = proxy["retry"];
                    upstream.proxy.retry.max_retries = ParseStrictInt(
                        r, "max_retries", 0, up_ctx + ".proxy.retry");
                    upstream.proxy.retry.retry_on_connect_failure = r.value("retry_on_connect_failure", true);
                    upstream.proxy.retry.retry_on_5xx = r.value("retry_on_5xx", false);
                    upstream.proxy.retry.retry_on_timeout = r.value("retry_on_timeout", false);
                    upstream.proxy.retry.retry_on_disconnect = r.value("retry_on_disconnect", true);
                    upstream.proxy.retry.retry_non_idempotent = r.value("retry_non_idempotent", false);
                    upstream.proxy.retry.retry_on_grpc_unavailable = r.value("retry_on_grpc_unavailable", false);
                }

                // gRPC-Web bridge sub-config. Restart-only —
                // baked at route registration. Disabled by default; flips
                // the H1 and H2 classifier gates to admit
                // application/grpc-web[-text] when true.
                if (proxy.contains("grpc_web")) {
                    if (!proxy["grpc_web"].is_object())
                        throw std::runtime_error("upstream proxy grpc_web must be an object");
                    auto& gw = proxy["grpc_web"];
                    upstream.proxy.grpc_web.enabled = gw.value("enabled", false);
                }

                // Inline per-proxy auth policy. `applies_to` is derived from
                // `route_prefix` at AuthManager::RegisterPolicy time — the
                // inline stanza never declares its own `applies_to`. Pass
                // `allow_applies_to=false` so the parser rejects misleading
                // inline applies_to declarations at parse time, before they
                // can mislead an operator into thinking that field governs
                // runtime matching.
                if (proxy.contains("auth")) {
                    ParseAuthPolicy(
                        proxy["auth"],
                        upstream.proxy.auth,
                        "upstreams[" + upstream.name + "].proxy.auth",
                        /*allow_applies_to=*/false);
                }
            }

            if (item.contains("circuit_breaker")) {
                if (!item["circuit_breaker"].is_object())
                    throw std::runtime_error("upstream circuit_breaker must be an object");
                auto& cb = item["circuit_breaker"];
                // Strict integer accessor: rejects float/bool/string inputs
                // that nlohmann's default value<int>() would silently coerce
                // (e.g., 1.9 → 1, true → 1). Without this, malformed configs
                // pass Validate() and change breaker behavior in production.
                // Delegate to ParseStrictInt so circuit_breaker integers
                // get the same wrap-on-overflow protection as auth fields.
                // Pre-existing fix: v.get<int>() silently wrapped oversized
                // unsigned values (4294967297 → 1), letting bad CB tuning
                // pass validation. ParseStrictInt range-checks against
                // [INT_MIN, INT_MAX] before casting.
                auto cb_int = [&cb](const char* name, int default_val) -> int {
                    return ParseStrictInt(cb, name, default_val,
                                          "circuit_breaker");
                };
                auto cb_bool = [&cb](const char* name, bool default_val) -> bool {
                    if (!cb.contains(name)) return default_val;
                    const auto& v = cb[name];
                    if (!v.is_boolean()) {
                        throw std::invalid_argument(
                            std::string("circuit_breaker.") + name +
                            " must be a boolean");
                    }
                    return v.get<bool>();
                };
                upstream.circuit_breaker.enabled =
                    cb_bool("enabled", false);
                upstream.circuit_breaker.dry_run =
                    cb_bool("dry_run", false);
                upstream.circuit_breaker.consecutive_failure_threshold =
                    cb_int("consecutive_failure_threshold", 5);
                upstream.circuit_breaker.failure_rate_threshold =
                    cb_int("failure_rate_threshold", 50);
                upstream.circuit_breaker.minimum_volume =
                    cb_int("minimum_volume", 20);
                upstream.circuit_breaker.window_seconds =
                    cb_int("window_seconds", 10);
                upstream.circuit_breaker.permitted_half_open_calls =
                    cb_int("permitted_half_open_calls", 5);
                upstream.circuit_breaker.base_open_duration_ms =
                    cb_int("base_open_duration_ms", 5000);
                upstream.circuit_breaker.max_open_duration_ms =
                    cb_int("max_open_duration_ms", 60000);
                upstream.circuit_breaker.max_ejection_percent_per_host_set =
                    cb_int("max_ejection_percent_per_host_set", 50);
                upstream.circuit_breaker.retry_budget_percent =
                    cb_int("retry_budget_percent", 20);
                upstream.circuit_breaker.retry_budget_min_concurrency =
                    cb_int("retry_budget_min_concurrency", 3);
            }

            if (item.contains("http2")) {
                if (!item["http2"].is_object())
                    throw std::runtime_error(
                        "upstream http2 must be an object");
                auto& h2 = item["http2"];
                if (h2.contains("enabled")) {
                    if (!h2["enabled"].is_boolean())
                        throw std::runtime_error(
                            "upstream http2.enabled must be a boolean");
                    upstream.http2.enabled = h2["enabled"].get<bool>();
                }
                if (h2.contains("prefer")) {
                    if (!h2["prefer"].is_string())
                        throw std::runtime_error(
                            "upstream http2.prefer must be a string");
                    upstream.http2.prefer = h2["prefer"].get<std::string>();
                }
                if (h2.contains("max_concurrent_streams_pref")) {
                    if (!h2["max_concurrent_streams_pref"].is_number_unsigned())
                        throw std::runtime_error(
                            "upstream http2.max_concurrent_streams_pref must be a non-negative integer");
                    upstream.http2.max_concurrent_streams_pref =
                        h2["max_concurrent_streams_pref"].get<uint32_t>();
                }
                if (h2.contains("initial_window_size")) {
                    if (!h2["initial_window_size"].is_number_unsigned())
                        throw std::runtime_error(
                            "upstream http2.initial_window_size must be a non-negative integer");
                    upstream.http2.initial_window_size =
                        h2["initial_window_size"].get<uint32_t>();
                }
                if (h2.contains("max_frame_size")) {
                    if (!h2["max_frame_size"].is_number_unsigned())
                        throw std::runtime_error(
                            "upstream http2.max_frame_size must be a non-negative integer");
                    upstream.http2.max_frame_size =
                        h2["max_frame_size"].get<uint32_t>();
                }
                if (h2.contains("header_table_size")) {
                    if (!h2["header_table_size"].is_number_unsigned())
                        throw std::runtime_error(
                            "upstream http2.header_table_size must be a non-negative integer");
                    upstream.http2.header_table_size =
                        h2["header_table_size"].get<uint32_t>();
                }
                if (h2.contains("max_header_list_size")) {
                    if (!h2["max_header_list_size"].is_number_unsigned())
                        throw std::runtime_error(
                            "upstream http2.max_header_list_size must be a non-negative integer");
                    upstream.http2.max_header_list_size =
                        h2["max_header_list_size"].get<uint32_t>();
                }
                upstream.http2.ping_idle_sec = ParseStrictInt(
                    h2, "ping_idle_sec", upstream.http2.ping_idle_sec,
                    up_ctx + ".http2");
                upstream.http2.ping_timeout_sec = ParseStrictInt(
                    h2, "ping_timeout_sec", upstream.http2.ping_timeout_sec,
                    up_ctx + ".http2");
                upstream.http2.goaway_drain_timeout_sec = ParseStrictInt(
                    h2, "goaway_drain_timeout_sec",
                    upstream.http2.goaway_drain_timeout_sec,
                    up_ctx + ".http2");
                upstream.http2.saturation_open_pct = ParseStrictInt(
                    h2, "saturation_open_pct",
                    upstream.http2.saturation_open_pct,
                    up_ctx + ".http2");
                upstream.http2.preconnect_watermark_pct = ParseStrictInt(
                    h2, "preconnect_watermark_pct",
                    upstream.http2.preconnect_watermark_pct,
                    up_ctx + ".http2");
                // upstream.http2.streaming.* is intentionally NOT parsed: the
                // proxy reuses the inbound ChunkQueueBodyStream end-to-end,
                // so per-upstream OUTBOUND watermarks have no runtime
                // consumer. Top-level http2.streaming.* (parsed above)
                // governs the producer-side backpressure that the outbound
                // consumer reads from. Future protocol-translation paths
                // (e.g. a separate outbound body buffer) would re-introduce
                // this. Until then, parsing it would be a false affordance.
            }

            // Per-upstream request-handling mode (restart-only). Defaults to
            // Streaming for proxy routes (auto-set by RegisterProxyRoutes);
            // operators may pin to "buffered" via config.
            if (item.contains("request_mode")) {
                if (!item["request_mode"].is_string())
                    throw std::runtime_error(
                        up_ctx + ".request_mode must be a string");
                const auto mode = item["request_mode"].get<std::string>();
                if (mode == "buffered") {
                    upstream.request_mode = http::RouteRequestMode::Buffered;
                } else if (mode == "streaming") {
                    upstream.request_mode = http::RouteRequestMode::Streaming;
                } else {
                    throw std::runtime_error(
                        up_ctx + ".request_mode must be one of "
                        "buffered|streaming, got '" + mode + "'");
                }
            }

            config.upstreams.push_back(std::move(upstream));
        }
    }

    // Rate limit section
    if (j.contains("rate_limit")) {
        if (!j["rate_limit"].is_object())
            throw std::runtime_error("rate_limit must be an object");
        auto& rl = j["rate_limit"];
        if (rl.contains("enabled")) {
            if (!rl["enabled"].is_boolean())
                throw std::runtime_error("rate_limit.enabled must be a boolean");
            config.rate_limit.enabled = rl["enabled"].get<bool>();
        }
        if (rl.contains("dry_run")) {
            if (!rl["dry_run"].is_boolean())
                throw std::runtime_error("rate_limit.dry_run must be a boolean");
            config.rate_limit.dry_run = rl["dry_run"].get<bool>();
        }
        config.rate_limit.status_code = ParseStrictInt(
            rl, "status_code", config.rate_limit.status_code, "rate_limit");
        if (rl.contains("include_headers")) {
            if (!rl["include_headers"].is_boolean())
                throw std::runtime_error("rate_limit.include_headers must be a boolean");
            config.rate_limit.include_headers = rl["include_headers"].get<bool>();
        }
        if (rl.contains("zones")) {
            if (!rl["zones"].is_array())
                throw std::runtime_error("rate_limit.zones must be an array");
            for (const auto& item : rl["zones"]) {
                if (!item.is_object())
                    throw std::runtime_error("each rate_limit zone entry must be an object");
                RateLimitZoneConfig zone;
                zone.name = item.value("name", "");
                if (item.contains("rate")) {
                    if (!item["rate"].is_number())
                        throw std::runtime_error("rate_limit zone rate must be a number");
                    zone.rate = item["rate"].get<double>();
                }
                if (item.contains("capacity")) {
                    if (!item["capacity"].is_number_integer())
                        throw std::runtime_error("rate_limit zone capacity must be an integer");
                    zone.capacity = item["capacity"].get<int64_t>();
                }
                zone.key_type = item.value("key_type", "client_ip");
                // Range-check max_entries (consistent with auth /
                // circuit_breaker hardening). Pre-existing wrap risk:
                // 4294967312 silently became 16, then passed the later
                // >= 16 shard check, shrinking the zone to the minimum
                // shard count instead of failing fast.
                const std::string zone_ctx =
                    "rate_limit.zones['" + zone.name + "']";
                zone.max_entries =
                    ParseStrictInt(item, "max_entries", 100000, zone_ctx);
                if (item.contains("applies_to")) {
                    if (!item["applies_to"].is_array())
                        throw std::runtime_error("rate_limit zone applies_to must be an array");
                    for (const auto& prefix : item["applies_to"]) {
                        if (!prefix.is_string())
                            throw std::runtime_error("rate_limit zone applies_to entry must be a string");
                        std::string p = prefix.get<std::string>();
                        // Reject empty prefixes: RateLimitZone::Check() calls
                        // prefix.back() which is UB on empty strings, and an
                        // empty prefix semantically means "no filter" which
                        // should be expressed as an empty applies_to array.
                        if (p.empty())
                            throw std::runtime_error("rate_limit zone applies_to entry must not be empty");
                        zone.applies_to.push_back(std::move(p));
                    }
                }
                config.rate_limit.zones.push_back(std::move(zone));
            }
        }
    }

    // Top-level auth config section (OAuth 2.0 token validation — §5.1).
    // Parsed into config.auth; actually consumed by AuthManager at startup
    // and by HttpServer::Reload() via AuthManager::Reload(). Per-proxy
    // auth stanzas are handled inline in the upstreams loop above; the
    // top-level section here owns the named issuers registry, the
    // top-level `auth.policies[]` with explicit applies_to, the forward
    // overlay config, and the HMAC cache-key env-var name.
    if (j.contains("auth")) {
        ParseAuthConfig(j["auth"], config.auth);
    }

    // DNS section — DnsConfig defaults are fine if the section is
    // absent. resolver_max_inflight is restart-only (pool is persistent);
    // the other fields are hot-reloadable via ValidateDnsHotReloadable.
    if (j.contains("dns")) {
        if (!j["dns"].is_object()) {
            throw std::runtime_error("dns must be an object");
        }
        auto& dns = j["dns"];
        if (dns.contains("lookup_family")) {
            if (!dns["lookup_family"].is_string()) {
                throw std::runtime_error("dns.lookup_family must be a string");
            }
            // ParseLookupFamily throws std::invalid_argument on unknown
            // strings — surface under the loader's runtime_error contract.
            try {
                config.dns.lookup_family = NET_DNS_NAMESPACE::ParseLookupFamily(
                    dns["lookup_family"].get<std::string>());
            } catch (const std::invalid_argument& e) {
                throw std::runtime_error(
                    std::string("Invalid dns.lookup_family: ") + e.what());
            }
        }
        config.dns.resolve_timeout_ms = ParseStrictInt(
            dns, "resolve_timeout_ms", config.dns.resolve_timeout_ms, "dns");
        config.dns.overall_timeout_ms = ParseStrictInt(
            dns, "overall_timeout_ms", config.dns.overall_timeout_ms, "dns");
        if (dns.contains("stale_on_error")) {
            if (!dns["stale_on_error"].is_boolean()) {
                throw std::runtime_error("dns.stale_on_error must be a boolean");
            }
            config.dns.stale_on_error = dns["stale_on_error"].get<bool>();
        }
        config.dns.resolver_max_inflight = ParseStrictInt(
            dns, "resolver_max_inflight", config.dns.resolver_max_inflight, "dns");
    }

    // Observability section. The master switch is
    // `observability.enabled` (RESTART). Sub-blocks override defaults
    // when present; missing blocks keep struct defaults.
    if (j.contains("observability")) {
        if (!j["observability"].is_object()) {
            throw std::runtime_error("observability must be an object");
        }
        auto& obs = j["observability"];
        auto& oc = config.observability;
        if (obs.contains("enabled")) {
            if (!obs["enabled"].is_boolean())
                throw std::runtime_error("observability.enabled must be boolean");
            oc.enabled = obs["enabled"].get<bool>();
        }
        if (obs.contains("resource")) {
            if (!obs["resource"].is_object())
                throw std::runtime_error("observability.resource must be an object");
            auto& r = obs["resource"];
            if (r.contains("service_name")) {
                if (!r["service_name"].is_string())
                    throw std::runtime_error(
                        "observability.resource.service_name must be a string");
                oc.resource.service_name = r["service_name"].get<std::string>();
            }
            if (r.contains("service_version")) {
                if (!r["service_version"].is_string())
                    throw std::runtime_error(
                        "observability.resource.service_version must be a string");
                oc.resource.service_version = r["service_version"].get<std::string>();
            }
            if (r.contains("service_instance_id")) {
                if (!r["service_instance_id"].is_string())
                    throw std::runtime_error(
                        "observability.resource.service_instance_id must be a string");
                oc.resource.service_instance_id =
                    r["service_instance_id"].get<std::string>();
            }
        }
        if (obs.contains("traces")) {
            if (!obs["traces"].is_object())
                throw std::runtime_error("observability.traces must be an object");
            auto& tj = obs["traces"];
            if (tj.contains("enabled")) {
                if (!tj["enabled"].is_boolean())
                    throw std::runtime_error(
                        "observability.traces.enabled must be boolean");
                oc.traces.enabled = tj["enabled"].get<bool>();
            }
            if (tj.contains("exporter")) {
                if (!tj["exporter"].is_string())
                    throw std::runtime_error(
                        "observability.traces.exporter must be a string");
                oc.traces.exporter = tj["exporter"].get<std::string>();
            }
            if (tj.contains("propagators")) {
                if (!tj["propagators"].is_array() || tj["propagators"].empty())
                    throw std::invalid_argument(
                        "observability.traces.propagators must be a "
                        "non-empty array");
                std::vector<std::string> names;
                names.reserve(tj["propagators"].size());
                std::set<std::string> seen;
                for (const auto& v : tj["propagators"]) {
                    if (!v.is_string())
                        throw std::invalid_argument(
                            "observability.traces.propagators[] entries "
                            "must be strings");
                    auto s = v.get<std::string>();
                    if (!OBSERVABILITY_NAMESPACE::IsKnownPropagatorName(s)) {
                        throw std::invalid_argument(
                            "observability.traces.propagators: unknown '"
                            + s + "' (recognised: 'w3c', 'jaeger')");
                    }
                    // Reject duplicates — Build({"w3c", "w3c"}) would
                    // otherwise construct two of the same child, which
                    // is wasteful and obscures operator intent (extract
                    // precedence is meaningless for duplicates and
                    // inject would write the same headers twice).
                    if (!seen.insert(s).second) {
                        throw std::invalid_argument(
                            "observability.traces.propagators: duplicate '"
                            + s + "' — each propagator may appear at most once");
                    }
                    names.push_back(std::move(s));
                }
                oc.traces.propagators = std::move(names);
            }
            if (tj.contains("auth_idp_span")) {
                if (!tj["auth_idp_span"].is_boolean())
                    throw std::invalid_argument(
                        "observability.traces.auth_idp_span must be boolean");
                oc.traces.auth_idp_span = tj["auth_idp_span"].get<bool>();
            }
            if (tj.contains("websocket_messages")) {
                if (!tj["websocket_messages"].is_boolean())
                    throw std::invalid_argument(
                        "observability.traces.websocket_messages must be boolean");
                oc.traces.websocket_messages =
                    tj["websocket_messages"].get<bool>();
            }
            if (tj.contains("sampler")) {
                if (!tj["sampler"].is_object())
                    throw std::runtime_error(
                        "observability.traces.sampler must be an object");
                auto& sj = tj["sampler"];
                if (sj.contains("type")) {
                    if (!sj["type"].is_string())
                        throw std::runtime_error(
                            "observability.traces.sampler.type must be a string");
                    auto t = sj["type"].get<std::string>();
                    if (t == "always_on")
                        oc.traces.sampler.type =
                            OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOn;
                    else if (t == "always_off")
                        oc.traces.sampler.type =
                            OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOff;
                    else if (t == "trace_id_ratio")
                        oc.traces.sampler.type =
                            OBSERVABILITY_NAMESPACE::SamplerType::TraceIdRatio;
                    else if (t == "parent_based")
                        oc.traces.sampler.type =
                            OBSERVABILITY_NAMESPACE::SamplerType::ParentBased;
                    else
                        throw std::runtime_error(
                            "observability.traces.sampler.type unknown: " + t);
                }
                if (sj.contains("ratio")) {
                    if (!sj["ratio"].is_number())
                        throw std::runtime_error(
                            "observability.traces.sampler.ratio must be a number");
                    oc.traces.sampler.ratio = sj["ratio"].get<double>();
                }
                if (sj.contains("routes")) {
                    if (!sj["routes"].is_array())
                        throw std::runtime_error(
                            "observability.traces.sampler.routes must be an array");
                    oc.traces.sampler.routes.clear();
                    for (const auto& it : sj["routes"]) {
                        if (!it.is_object()) {
                            // Silently dropping non-object entries
                            // (`routes: ["/health"]`, `routes: [null]`)
                            // would let an operator typo disable
                            // per-route sampling without any error.
                            // Treat the whole reload as malformed.
                            throw std::runtime_error(
                                "observability.traces.sampler.routes[] "
                                "entries must be objects with "
                                "{path, sampler, ratio?}");
                        }
                        OBSERVABILITY_NAMESPACE::SamplerRouteOverride o;
                        if (it.contains("path") && !it["path"].is_string())
                            throw std::runtime_error(
                                "observability.traces.sampler.routes[].path "
                                "must be a string");
                        o.path = it.value("path", std::string{});
                        if (it.contains("sampler") && !it["sampler"].is_string())
                            throw std::runtime_error(
                                "observability.traces.sampler.routes[].sampler "
                                "must be a string");
                        auto t = it.value("sampler", std::string("always_off"));
                        if (t == "always_on")
                            o.sampler = OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOn;
                        else if (t == "always_off")
                            o.sampler = OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOff;
                        else if (t == "trace_id_ratio")
                            o.sampler =
                                OBSERVABILITY_NAMESPACE::SamplerType::TraceIdRatio;
                        else if (t == "parent_based")
                            o.sampler =
                                OBSERVABILITY_NAMESPACE::SamplerType::ParentBased;
                        else
                            // Match the top-level sampler parser: a typo
                            // (e.g. "always-of") must fail config load
                            // rather than silently coerce to AlwaysOff
                            // and disable telemetry for the prefix.
                            throw std::runtime_error(
                                "observability.traces.sampler.routes[].sampler "
                                "must be one of: always_on, always_off, "
                                "trace_id_ratio, parent_based (got '" +
                                t + "')");
                        if (it.contains("ratio") && !it["ratio"].is_number())
                            throw std::runtime_error(
                                "observability.traces.sampler.routes[].ratio "
                                "must be a number");
                        o.ratio = it.value("ratio", 1.0);
                        oc.traces.sampler.routes.push_back(std::move(o));
                    }
                }
            }
            if (tj.contains("otlp")) {
                if (!tj["otlp"].is_object())
                    throw std::runtime_error(
                        "observability.traces.otlp must be an object");
                auto& oj = tj["otlp"];
                if (oj.contains("upstream")) {
                    if (!oj["upstream"].is_string())
                        throw std::runtime_error(
                            "observability.traces.otlp.upstream must be a string");
                    oc.traces.otlp.upstream = oj["upstream"].get<std::string>();
                }
                if (oj.contains("timeout_ms"))
                    oc.traces.otlp.timeout_ms = std::chrono::milliseconds{
                        ParseStrictInt(oj, "timeout_ms",
                            static_cast<int>(oc.traces.otlp.timeout_ms.count()),
                            "observability.traces.otlp")};
                if (oj.contains("headers")) {
                    if (!oj["headers"].is_object())
                        throw std::runtime_error(
                            "observability.traces.otlp.headers must be object");
                    oc.traces.otlp.headers.clear();
                    for (auto it = oj["headers"].begin();
                         it != oj["headers"].end(); ++it) {
                        if (!it.value().is_string())
                            throw std::runtime_error(
                                "observability.traces.otlp.headers[" +
                                it.key() + "] must be a string");
                        oc.traces.otlp.headers[it.key()] =
                            it.value().get<std::string>();
                    }
                }
            }
            if (tj.contains("batch")) {
                if (!tj["batch"].is_object())
                    throw std::runtime_error(
                        "observability.traces.batch must be an object");
                auto& bj = tj["batch"];
                oc.traces.batch.max_queue_size = ParseStrictInt(
                    bj, "max_queue_size", oc.traces.batch.max_queue_size,
                    "observability.traces.batch");
                oc.traces.batch.max_export_batch_size = ParseStrictInt(
                    bj, "max_export_batch_size",
                    oc.traces.batch.max_export_batch_size,
                    "observability.traces.batch");
                if (bj.contains("schedule_delay_ms"))
                    oc.traces.batch.schedule_delay = std::chrono::milliseconds{
                        ParseStrictInt(bj, "schedule_delay_ms",
                            static_cast<int>(
                                oc.traces.batch.schedule_delay.count()),
                            "observability.traces.batch")};
                if (bj.contains("retries")) {
                    if (!bj["retries"].is_object()) {
                        // `retries: []` or `retries: "off"` previously
                        // fell through this gate and silently kept
                        // defaults — the operator's intent was lost.
                        // Reject malformed values explicitly.
                        throw std::runtime_error(
                            "observability.traces.batch.retries must be "
                            "an object with {max_attempts, "
                            "initial_backoff_ms, max_backoff_ms}");
                    }
                    auto& rj = bj["retries"];
                    oc.traces.batch.retries.max_attempts = ParseStrictInt(
                        rj, "max_attempts",
                        oc.traces.batch.retries.max_attempts,
                        "observability.traces.batch.retries");
                    if (rj.contains("initial_backoff_ms"))
                        oc.traces.batch.retries.initial_backoff =
                            std::chrono::milliseconds{ParseStrictInt(
                                rj, "initial_backoff_ms",
                                static_cast<int>(
                                    oc.traces.batch.retries.initial_backoff.count()),
                                "observability.traces.batch.retries")};
                    if (rj.contains("max_backoff_ms"))
                        oc.traces.batch.retries.max_backoff =
                            std::chrono::milliseconds{ParseStrictInt(
                                rj, "max_backoff_ms",
                                static_cast<int>(
                                    oc.traces.batch.retries.max_backoff.count()),
                                "observability.traces.batch.retries")};
                }
            }
        }
        if (obs.contains("metrics")) {
            if (!obs["metrics"].is_object())
                throw std::runtime_error(
                    "observability.metrics must be an object");
            auto& mj = obs["metrics"];
            if (mj.contains("enabled")) {
                if (!mj["enabled"].is_boolean())
                    throw std::runtime_error(
                        "observability.metrics.enabled must be boolean");
                oc.metrics.enabled = mj["enabled"].get<bool>();
            }
            if (mj.contains("exporter")) {
                if (!mj["exporter"].is_string())
                    throw std::runtime_error(
                        "observability.metrics.exporter must be a string");
                oc.metrics.exporter = mj["exporter"].get<std::string>();
            }
            if (mj.contains("otlp")) {
                if (!mj["otlp"].is_object())
                    throw std::runtime_error(
                        "observability.metrics.otlp must be an object");
                auto& oj = mj["otlp"];
                if (oj.contains("upstream")) {
                    if (!oj["upstream"].is_string())
                        throw std::runtime_error(
                            "observability.metrics.otlp.upstream must be a string");
                    oc.metrics.otlp.upstream = oj["upstream"].get<std::string>();
                }
                if (oj.contains("timeout_ms"))
                    oc.metrics.otlp.timeout_ms = std::chrono::milliseconds{
                        ParseStrictInt(oj, "timeout_ms",
                            static_cast<int>(oc.metrics.otlp.timeout_ms.count()),
                            "observability.metrics.otlp")};
                if (oj.contains("headers")) {
                    if (!oj["headers"].is_object())
                        throw std::runtime_error(
                            "observability.metrics.otlp.headers must be object");
                    oc.metrics.otlp.headers.clear();
                    for (auto it = oj["headers"].begin();
                         it != oj["headers"].end(); ++it) {
                        if (!it.value().is_string())
                            throw std::runtime_error(
                                "observability.metrics.otlp.headers[" +
                                it.key() + "] must be a string");
                        oc.metrics.otlp.headers[it.key()] =
                            it.value().get<std::string>();
                    }
                }
            }
            if (mj.contains("export_interval_ms"))
                oc.metrics.reader.export_interval = std::chrono::milliseconds{
                    ParseStrictInt(mj, "export_interval_ms",
                        static_cast<int>(
                            oc.metrics.reader.export_interval.count()),
                        "observability.metrics")};
            if (mj.contains("export_timeout_ms"))
                oc.metrics.reader.export_timeout = std::chrono::milliseconds{
                    ParseStrictInt(mj, "export_timeout_ms",
                        static_cast<int>(
                            oc.metrics.reader.export_timeout.count()),
                        "observability.metrics")};
            if (mj.contains("prometheus")) {
                if (!mj["prometheus"].is_object())
                    throw std::runtime_error(
                        "observability.metrics.prometheus must be an object");
                auto& pj = mj["prometheus"];
                if (pj.contains("path")) {
                    if (!pj["path"].is_string())
                        throw std::runtime_error(
                            "observability.metrics.prometheus.path must be a string");
                    oc.metrics.prometheus.path = pj["path"].get<std::string>();
                }
                if (pj.contains("include_target_info")) {
                    if (!pj["include_target_info"].is_boolean())
                        throw std::runtime_error(
                            "observability.metrics.prometheus.include_target_info "
                            "must be boolean");
                    oc.metrics.prometheus.include_target_info =
                        pj["include_target_info"].get<bool>();
                }
            }
            if (mj.contains("histogram_buckets")) {
                if (!mj["histogram_buckets"].is_object())
                    throw std::runtime_error(
                        "observability.metrics.histogram_buckets must be object");
                oc.metrics.histogram_buckets.clear();
                for (auto it = mj["histogram_buckets"].begin();
                     it != mj["histogram_buckets"].end(); ++it) {
                    if (!it.value().is_array())
                        throw std::runtime_error(
                            "observability.metrics.histogram_buckets[" +
                            it.key() + "] must be an array of numbers");
                    std::vector<double> bs;
                    for (const auto& b : it.value()) {
                        if (!b.is_number())
                            throw std::runtime_error(
                                "observability.metrics.histogram_buckets[" +
                                it.key() + "] entries must be numbers");
                        bs.push_back(b.get<double>());
                    }
                    oc.metrics.histogram_buckets[it.key()] = std::move(bs);
                }
            }
        }
    }

    ApplySamplerSelfNoiseDefaults(config.observability);

    return config;
}

// Helper: parse env var as int, throw descriptive error on invalid input
static int EnvToInt(const char* val, const char* env_name) {
    try {
        size_t pos = 0;
        int result = std::stoi(val, &pos);
        // Reject trailing non-numeric characters (e.g., "8080junk")
        if (pos != std::strlen(val)) {
            throw std::runtime_error(
                std::string("Invalid integer for ") + env_name + ": " + val);
        }
        return result;
    } catch (const std::invalid_argument&) {
        throw std::runtime_error(
            std::string("Invalid integer for ") + env_name + ": " + val);
    } catch (const std::out_of_range&) {
        throw std::runtime_error(
            std::string("Integer out of range for ") + env_name + ": " + val);
    }
}

void ConfigLoader::ApplyEnvOverrides(ServerConfig& config) {
    const char* val = nullptr;

    val = std::getenv("REACTOR_BIND_HOST");
    if (val) config.bind_host = val;

    val = std::getenv("REACTOR_BIND_PORT");
    if (val) config.bind_port = EnvToInt(val, "REACTOR_BIND_PORT");

    val = std::getenv("REACTOR_TLS_ENABLED");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes") {
            config.tls.enabled = true;
        } else if (s == "0" || s == "false" || s == "no") {
            config.tls.enabled = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_TLS_ENABLED: '" + std::string(val) +
                "' (must be true/false/yes/no/1/0)");
        }
    }

    val = std::getenv("REACTOR_TLS_CERT");
    if (val) config.tls.cert_file = val;

    val = std::getenv("REACTOR_TLS_KEY");
    if (val) config.tls.key_file = val;

    val = std::getenv("REACTOR_LOG_LEVEL");
    if (val) config.log.level = val;

    val = std::getenv("REACTOR_LOG_FILE");
    if (val) config.log.file = val;

    val = std::getenv("REACTOR_MAX_CONNECTIONS");
    if (val) config.max_connections = EnvToInt(val, "REACTOR_MAX_CONNECTIONS");

    val = std::getenv("REACTOR_IDLE_TIMEOUT");
    if (val) config.idle_timeout_sec = EnvToInt(val, "REACTOR_IDLE_TIMEOUT");

    val = std::getenv("REACTOR_WORKER_THREADS");
    if (val) config.worker_threads = EnvToInt(val, "REACTOR_WORKER_THREADS");

    val = std::getenv("REACTOR_REQUEST_TIMEOUT");
    if (val) config.request_timeout_sec = EnvToInt(val, "REACTOR_REQUEST_TIMEOUT");

    val = std::getenv("REACTOR_SHUTDOWN_DRAIN_TIMEOUT");
    if (val) config.shutdown_drain_timeout_sec = EnvToInt(val, "REACTOR_SHUTDOWN_DRAIN_TIMEOUT");

    // HTTP/2 env overrides
    val = std::getenv("REACTOR_HTTP2_ENABLED");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes") {
            config.http2.enabled = true;
        } else if (s == "0" || s == "false" || s == "no") {
            config.http2.enabled = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_HTTP2_ENABLED: '" + std::string(val) +
                "' (must be true/false/yes/no/1/0)");
        }
    }
    val = std::getenv("REACTOR_HTTP2_MAX_CONCURRENT_STREAMS");
    if (val) {
        int v = EnvToInt(val, "REACTOR_HTTP2_MAX_CONCURRENT_STREAMS");
        if (v < 0) throw std::runtime_error(
            "REACTOR_HTTP2_MAX_CONCURRENT_STREAMS must be non-negative");
        config.http2.max_concurrent_streams = static_cast<uint32_t>(v);
    }
    val = std::getenv("REACTOR_HTTP2_INITIAL_WINDOW_SIZE");
    if (val) {
        int v = EnvToInt(val, "REACTOR_HTTP2_INITIAL_WINDOW_SIZE");
        if (v < 0) throw std::runtime_error(
            "REACTOR_HTTP2_INITIAL_WINDOW_SIZE must be non-negative");
        config.http2.initial_window_size = static_cast<uint32_t>(v);
    }
    val = std::getenv("REACTOR_HTTP2_MAX_FRAME_SIZE");
    if (val) {
        int v = EnvToInt(val, "REACTOR_HTTP2_MAX_FRAME_SIZE");
        if (v < 0) throw std::runtime_error(
            "REACTOR_HTTP2_MAX_FRAME_SIZE must be non-negative");
        config.http2.max_frame_size = static_cast<uint32_t>(v);
    }
    val = std::getenv("REACTOR_HTTP2_MAX_HEADER_LIST_SIZE");
    if (val) {
        int v = EnvToInt(val, "REACTOR_HTTP2_MAX_HEADER_LIST_SIZE");
        if (v < 0) throw std::runtime_error(
            "REACTOR_HTTP2_MAX_HEADER_LIST_SIZE must be non-negative");
        config.http2.max_header_list_size = static_cast<uint32_t>(v);
    }
    val = std::getenv("REACTOR_HTTP2_ENABLE_PUSH");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes" || s == "on") {
            config.http2.enable_push = true;
        } else if (s == "0" || s == "false" || s == "no" || s == "off") {
            config.http2.enable_push = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_HTTP2_ENABLE_PUSH: '" + std::string(val) +
                "' (must be true/false/yes/no/on/off/1/0)");
        }
    }

    // No per-upstream environment variable overrides. Upstream configuration
    // is complex (array of named objects) and best managed through the JSON
    // config file. Individual upstream settings are not overridable via env.

    // Rate limit env overrides
    val = std::getenv("REACTOR_RATE_LIMIT_ENABLED");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes") {
            config.rate_limit.enabled = true;
        } else if (s == "0" || s == "false" || s == "no") {
            config.rate_limit.enabled = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_RATE_LIMIT_ENABLED: '" + std::string(val) +
                "' (must be true/false/yes/no/1/0)");
        }
    }
    val = std::getenv("REACTOR_RATE_LIMIT_DRY_RUN");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes") {
            config.rate_limit.dry_run = true;
        } else if (s == "0" || s == "false" || s == "no") {
            config.rate_limit.dry_run = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_RATE_LIMIT_DRY_RUN: '" + std::string(val) +
                "' (must be true/false/yes/no/1/0)");
        }
    }
    val = std::getenv("REACTOR_RATE_LIMIT_STATUS_CODE");
    if (val) config.rate_limit.status_code = EnvToInt(val, "REACTOR_RATE_LIMIT_STATUS_CODE");

    // DNS env overrides. resolver_max_inflight is restart-only;
    // no env override for it by design — operators edit the JSON.
    val = std::getenv("REACTOR_DNS_LOOKUP_FAMILY");
    if (val) {
        try {
            config.dns.lookup_family =
                NET_DNS_NAMESPACE::ParseLookupFamily(std::string(val));
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(
                std::string("Invalid REACTOR_DNS_LOOKUP_FAMILY: ") + e.what());
        }
    }
    val = std::getenv("REACTOR_DNS_RESOLVE_TIMEOUT_MS");
    if (val) config.dns.resolve_timeout_ms = EnvToInt(val, "REACTOR_DNS_RESOLVE_TIMEOUT_MS");
    val = std::getenv("REACTOR_DNS_OVERALL_TIMEOUT_MS");
    if (val) config.dns.overall_timeout_ms = EnvToInt(val, "REACTOR_DNS_OVERALL_TIMEOUT_MS");
    val = std::getenv("REACTOR_DNS_STALE_ON_ERROR");
    if (val) {
        std::string s(val);
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return std::tolower(c); });
        if (s == "1" || s == "true" || s == "yes") {
            config.dns.stale_on_error = true;
        } else if (s == "0" || s == "false" || s == "no") {
            config.dns.stale_on_error = false;
        } else {
            throw std::invalid_argument(
                "Invalid REACTOR_DNS_STALE_ON_ERROR: '" + std::string(val) +
                "' (must be true/false/yes/no/1/0)");
        }
    }
}

void ConfigLoader::Normalize(ServerConfig& config) {
    // Canonicalizes host fields so downstream Validate / DNS paths see a
    // bare-form string (no surrounding IPv6 brackets). Throws
    // std::invalid_argument on structural failure — the error message is
    // picked up by main.cc / HttpServer::Reload and warn-downgraded when
    // the malformed field is restart-only, or surfaced as a hard error
    // at startup.
    auto normalize_one = [](std::string& host, const std::string& field_name) {
        if (host.empty()) {
            // Empty bind_host / upstreams[].host is a semantic error that
            // Validate owns — leave the string empty and let Validate's
            // explicit empty-check produce the field-named error message.
            return;
        }
        std::string bare;
        if (!NET_DNS_NAMESPACE::DnsResolver::NormalizeHostToBare(host, &bare)) {
            throw std::invalid_argument(
                field_name + ": malformed host '" + host +
                "' (unbalanced brackets, invalid characters, or not a "
                "valid IP literal / RFC 1123 hostname)");
        }
        host = std::move(bare);
    };

    normalize_one(config.bind_host, "bind_host");

    for (size_t i = 0; i < config.upstreams.size(); ++i) {
        auto& u = config.upstreams[i];
        const std::string host_field =
            "upstreams[" + std::to_string(i) + "] ('" + u.name + "').host";
        normalize_one(u.host, host_field);

        // tls.sni_hostname: strip ONE trailing '.' (§5.6 v0.37 round-36
        // P2 + v0.38 round-37 P2 malformed-dot guard). SNI is NEVER a
        // DNS input — only fed to SSL_set_tlsext_host_name /
        // SSL_set1_host / Host-rewrite on TLS upstreams, all of which
        // want the dotless form. An absolute-FQDN trailing dot here
        // reintroduces the cert-mismatch / vhost-miss hazard that the
        // u.host-derived SNI path already strips.
        //
        // Post-strip sanity check: reject empty or still-dotted results
        // from pathological inputs (".", "api.com..", "....").
        if (!u.tls.sni_hostname.empty()) {
            const std::string orig = u.tls.sni_hostname;
            u.tls.sni_hostname =
                NET_DNS_NAMESPACE::DnsResolver::StripTrailingDot(u.tls.sni_hostname);
            if (u.tls.sni_hostname.empty() ||
                u.tls.sni_hostname.back() == '.') {
                throw std::invalid_argument(
                    "upstreams[" + std::to_string(i) + "] ('" + u.name +
                    "').tls.sni_hostname: malformed input '" + orig +
                    "' — after stripping one trailing dot, result is "
                    "empty or still ends in '.'. Expected a valid "
                    "hostname with at most one trailing '.'.");
            }
        }
    }
}

// Rate-limit hot-reloadable subset (§6.4). All rate_limit.* fields are
// live-reloadable — `RateLimitManager::Reload` applies every edit on
// the next request — so the hot-reload gate must enforce the same
// ranges the startup `Validate` does. Without a dedicated helper, the
// warn-downgraded full `Validate` on the reload path would let bad
// values (negative rate, zero capacity, unknown key_type) slip into
// live zones until the next restart surfaces the error.
//
// Runs against:
//   - rate_limit.enabled / dry_run (bool, no ranges)
//   - rate_limit.status_code (400-599)
//   - rate_limit.include_headers (bool)
//   - each zone's name / rate / capacity / key_type / max_entries
//   - duplicate zone name detection
//
// Forward decls for the observability validators (defined further
// below). Surfaced here so ValidateHotReloadable / Validate can call
// them regardless of source ordering.
static void ValidateObservabilityLive(const ServerConfig& config,
                                        bool force_validate);
static void ValidateObservabilityRestart(const ServerConfig& config,
                                           bool reload_copy);

// Throws std::invalid_argument with a field-named message on failure.
// Called from both `Validate` (startup) and `ValidateHotReloadable`
// (reload) so both paths see identical rejection behavior.
static void ValidateRateLimitHotReloadable(const ServerConfig& config) {
    const auto& rl = config.rate_limit;
    if (rl.enabled && rl.zones.empty()) {
        throw std::invalid_argument(
            "rate_limit enabled but no zones configured");
    }
    if (rl.status_code < 400 || rl.status_code > 599) {
        throw std::invalid_argument(
            "rate_limit.status_code must be 400-599, got " +
            std::to_string(rl.status_code));
    }

    static const std::unordered_set<std::string> valid_key_types = {
        "client_ip", "path"
    };
    // key_type prefixes that require a suffix (e.g., "header:X-API-Key")
    static const std::vector<std::string> valid_key_prefixes = {
        "header:", "client_ip+path", "client_ip+header:"
    };

    // Bounds match the inline-block constants that previously lived
    // inside Validate(). MIN_RATE: sub-millitoken rates truncate to 0
    // and buckets never refill. MAX_RATE: guards `rate * 1000` in
    // TokenBucket from int64_t overflow. MAX_CAPACITY: guards
    // `capacity * 1000` in TokenBucket's ctor. RATE_LIMIT_SHARD_COUNT:
    // pulled from RateLimitZone to stay in sync.
    constexpr double  MIN_RATE     = 0.001;
    constexpr double  MAX_RATE     = 1e9;
    constexpr int64_t MAX_CAPACITY = 1'000'000'000'000LL;
    const int RATE_LIMIT_SHARD_COUNT =
        static_cast<int>(RateLimitZone::SHARD_COUNT);

    std::unordered_set<std::string> seen_zone_names;
    seen_zone_names.reserve(rl.zones.size());
    for (size_t i = 0; i < rl.zones.size(); ++i) {
        const auto& z = rl.zones[i];
        const std::string idx = "rate_limit.zones[" + std::to_string(i) + "]";

        if (z.name.empty()) {
            throw std::invalid_argument(idx + ".name must not be empty");
        }
        if (!seen_zone_names.insert(z.name).second) {
            throw std::invalid_argument(
                "Duplicate rate_limit zone name: '" + z.name + "'");
        }
        if (z.rate < MIN_RATE) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): rate must be >= " +
                std::to_string(MIN_RATE) + " (got " + std::to_string(z.rate) + ")");
        }
        if (z.rate > MAX_RATE) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): rate must be <= " +
                std::to_string(MAX_RATE) + " (got " + std::to_string(z.rate) + ")");
        }
        if (z.capacity < 1) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): capacity must be >= 1");
        }
        if (z.capacity > MAX_CAPACITY) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): capacity must be <= " +
                std::to_string(MAX_CAPACITY) +
                " (got " + std::to_string(z.capacity) + ")");
        }
        if (z.max_entries < RATE_LIMIT_SHARD_COUNT) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): max_entries must be >= " +
                std::to_string(RATE_LIMIT_SHARD_COUNT) +
                " (shard count; runtime cap is rounded down to a multiple "
                "of shard count, minimum one entry per shard)");
        }

        // Validate key_type: exact match or prefix+name match.
        bool valid_key = valid_key_types.count(z.key_type) > 0;
        if (!valid_key) {
            for (const auto& prefix : valid_key_prefixes) {
                if (prefix.back() == ':') {
                    if (z.key_type.size() > prefix.size() &&
                        z.key_type.substr(0, prefix.size()) == prefix) {
                        valid_key = true;
                        break;
                    }
                } else {
                    if (z.key_type == prefix) {
                        valid_key = true;
                        break;
                    }
                }
            }
        }
        if (!valid_key) {
            throw std::invalid_argument(
                idx + " ('" + z.name + "'): invalid key_type '" + z.key_type +
                "' (must be client_ip, path, header:<name>, "
                "client_ip+path, or client_ip+header:<name>)");
        }

        // Warn if capacity < rate (burst smaller than sustained rate)
        if (static_cast<double>(z.capacity) < z.rate) {
            logging::Get()->warn(
                "rate_limit zone '{}': capacity ({}) < rate ({:.1f}) "
                "— burst will be smaller than sustained rate",
                z.name, z.capacity, z.rate);
        }
    }
}

// DNS hot-reloadable subset (§6.4). Reloadable fields:
//   resolve_timeout_ms, overall_timeout_ms, stale_on_error.
// Restart-only fields (lookup_family, resolver_max_inflight) are NOT
// validated here — they flow through the warn-downgraded full Validate.
//
// Exposed as a file-static helper invoked from ValidateHotReloadable so
// the reload path rejects invalid DNS tuning BEFORE it reaches the DNS
// resolver's config cache. Without this, a SIGHUP with e.g.
// `dns.resolve_timeout_ms = -1` would be swallowed by the warn-downgrade
// and silently applied to the next reload's DNS batch.
static void ValidateDnsHotReloadable(const ServerConfig& config) {
    if (config.dns.resolve_timeout_ms <= 0) {
        throw std::invalid_argument(
            "dns.resolve_timeout_ms must be > 0, got " +
            std::to_string(config.dns.resolve_timeout_ms));
    }
    if (config.dns.overall_timeout_ms <= 0) {
        throw std::invalid_argument(
            "dns.overall_timeout_ms must be > 0, got " +
            std::to_string(config.dns.overall_timeout_ms));
    }
    if (config.dns.overall_timeout_ms < config.dns.resolve_timeout_ms) {
        throw std::invalid_argument(
            "dns.overall_timeout_ms (" +
            std::to_string(config.dns.overall_timeout_ms) +
            ") must be >= dns.resolve_timeout_ms (" +
            std::to_string(config.dns.resolve_timeout_ms) + ")");
    }
    // stale_on_error is a bool — no range check needed.
}

// Per-issuer introspection-block validation. Called from both `Validate`
// (startup) and `ValidateHotReloadable` (reload) so both paths reject the
// same set of malformed inputs. `discovery_enabled` is the issuer's
// `discovery` flag — when true and `endpoint` is empty, OIDC discovery
// fills the endpoint at runtime, so we accept the empty value at load.
//
// `ctx` is the per-issuer prefix (e.g. "auth.issuers.ours") used in error
// messages so the operator sees which issuer owns the bad field.
//
// Throws std::invalid_argument with a field-named message on the first
// failure. Order matches the operator's mental model of severity:
// scheme/credentials first (auth correctness), then format (auth_style /
// shards), then numeric ranges.
static void ValidateIntrospectionFields(
        const AUTH_NAMESPACE::IntrospectionConfig& is,
        const std::string& ctx,
        bool discovery_enabled) {
    // endpoint: required https unless discovery=true (OIDC fills at runtime).
    if (is.endpoint.empty()) {
        if (!discovery_enabled) {
            throw std::invalid_argument(
                ctx + ".introspection.endpoint is required for "
                "mode=\"introspection\" when discovery=false (set "
                "discovery=true to let OIDC populate it at runtime, or "
                "configure the endpoint URL explicitly)");
        }
    } else if (!AUTH_NAMESPACE::HasHttpsScheme(is.endpoint)) {
        throw std::invalid_argument(
            ctx + ".introspection.endpoint must start with https:// "
            "— plaintext introspection would leak bearer tokens and "
            "client credentials over the wire");
    }
    // Credentials: both auth_style values need client_id + secret env name.
    // Inline `client_secret` is rejected separately at parse time.
    if (is.client_id.empty()) {
        throw std::invalid_argument(
            ctx + ".introspection.client_id is required for "
            "mode=\"introspection\" (both 'basic' and 'body' "
            "auth_style values need it per RFC 7662)");
    }
    if (is.client_secret_env.empty()) {
        throw std::invalid_argument(
            ctx + ".introspection.client_secret_env is required "
            "for mode=\"introspection\" — the secret must be sourced "
            "from an environment variable (inline client_secret is "
            "rejected separately as a secret-in-config anti-pattern)");
    }
    // auth_style — RFC 7662 doesn't standardize the credential delivery
    // channel; we support "basic" (Authorization header) and "body"
    // (urlencoded form). Anything else would silently fall back at
    // request time, which is worse than a load-time reject.
    if (is.auth_style != "basic" && is.auth_style != "body") {
        throw std::invalid_argument(
            ctx + ".introspection.auth_style must be \"basic\" "
            "or \"body\" (got \"" + is.auth_style + "\")");
    }
    // shards: power-of-two in [1, 64]. The cache uses `hash & (shards - 1)`
    // for shard selection; non-powers-of-two would map keys non-uniformly.
    // Cap at 64 to bound per-issuer mutex count.
    if (is.shards < 1 || is.shards > 64 ||
        (is.shards & (is.shards - 1)) != 0) {
        throw std::invalid_argument(
            ctx + ".introspection.shards must be a power of two in [1, 64] "
            "(got " + std::to_string(is.shards) + ")");
    }
    // Numeric ranges. Strict-positive for fields where 0 makes no sense.
    // Non-negative for fields where 0 means "feature off" — negative
    // caching and stale-grace both have meaningful 0-disables-feature
    // semantics that must be preserved.
    if (is.timeout_sec <= 0) {
        throw std::invalid_argument(
            ctx + ".introspection.timeout_sec must be > 0 (got " +
            std::to_string(is.timeout_sec) + ")");
    }
    if (is.cache_sec <= 0) {
        throw std::invalid_argument(
            ctx + ".introspection.cache_sec must be > 0 (got " +
            std::to_string(is.cache_sec) + ")");
    }
    if (is.max_entries <= 0) {
        throw std::invalid_argument(
            ctx + ".introspection.max_entries must be > 0 (got " +
            std::to_string(is.max_entries) + ")");
    }
    if (is.negative_cache_sec < 0) {
        throw std::invalid_argument(
            ctx + ".introspection.negative_cache_sec must be >= 0 "
            "(0 = disable negative caching) (got " +
            std::to_string(is.negative_cache_sec) + ")");
    }
    if (is.stale_grace_sec < 0) {
        throw std::invalid_argument(
            ctx + ".introspection.stale_grace_sec must be >= 0 "
            "(0 = disable stale serving) (got " +
            std::to_string(is.stale_grace_sec) + ")");
    }
}

void ConfigLoader::ValidateHotReloadable(
        const ServerConfig& config,
        const std::unordered_set<std::string>& live_upstream_names,
        const std::unordered_set<std::string>& live_issuer_names,
        bool observability_live) {
    // Mirrors the circuit_breaker validation block in Validate().
    // Kept in lock-step with that block — any rule added there for a
    // hot-reloadable field must be added here too, or the SIGHUP
    // reload path would silently accept values the startup path
    // rejects (which is exactly the regression this helper exists
    // to prevent).

    // Top-level streaming watermarks are live-reloadable (wired into
    // HttpServer atomics + handler-walk in HttpServer::Reload, with
    // SetStreamingWatermarks pushing the new values into live
    // HttpConnectionHandler / Http2ConnectionHandler instances). Mirror
    // the startup Validate() rules so SIGHUP rejects the same shapes.
    if (config.http2.streaming.high_water_bytes == 0) {
        throw std::invalid_argument(
            "http2.streaming.high_water_bytes must be > 0");
    }
    if (config.http2.streaming.low_water_bytes >=
        config.http2.streaming.high_water_bytes) {
        throw std::invalid_argument(
            "http2.streaming.low_water_bytes must be < high_water_bytes");
    }
    if (config.http2.streaming.window_update_bytes == 0) {
        throw std::invalid_argument(
            "http2.streaming.window_update_bytes must be > 0");
    }
    if (config.http1.streaming.high_water_bytes == 0) {
        throw std::invalid_argument(
            "http1.streaming.high_water_bytes must be > 0");
    }
    if (config.http1.streaming.low_water_bytes >=
        config.http1.streaming.high_water_bytes) {
        throw std::invalid_argument(
            "http1.streaming.low_water_bytes must be < high_water_bytes");
    }

    // Reject duplicate upstream service names BEFORE the per-upstream
    // CB validation. Even for new/renamed entries, the file is
    // malformed if names collide: `CircuitBreakerManager::Reload`
    // iterates the new upstream list and applies each entry's
    // `circuit_breaker` block to GetHost(name); duplicates would
    // silently overwrite (last-write wins). Startup's full Validate()
    // rejects the file outright; the hot-reload path must match.
    // This rule runs UNCONDITIONALLY on the new config — it doesn't
    // depend on `live_upstream_names`.
    {
        std::unordered_set<std::string> seen;
        seen.reserve(config.upstreams.size());
        for (size_t i = 0; i < config.upstreams.size(); ++i) {
            const auto& name = config.upstreams[i].name;
            if (!seen.insert(name).second) {
                throw std::invalid_argument(
                    "upstreams[" + std::to_string(i) +
                    "] duplicate service name '" + name +
                    "' (upstream service names must be unique)");
            }
        }
    }

    // Per-upstream HTTP/2 structural validation runs for ALL staged
    // entries — input shape is independent of live-state scope, and
    // surfacing a typo (e.g., http2.prefer="autoo") on SIGHUP rather
    // than at the next restart matches the existing auth-issuer pattern
    // above. Range/numeric validation for live-reloadable fields runs
    // below scoped to live_upstream_names (per the AUTH_CONFIG.md
    // "Hot-reload validation scope wider than apply scope" rule).
    for (size_t i = 0; i < config.upstreams.size(); ++i) {
        const auto& u = config.upstreams[i];
        const std::string idx = "upstreams[" + std::to_string(i) + "]";
        if (u.http2.prefer != "auto" && u.http2.prefer != "always" &&
            u.http2.prefer != "never") {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): http2.prefer must be 'auto', 'always', or 'never', got '" +
                u.http2.prefer + "'");
        }
    }

    for (size_t i = 0; i < config.upstreams.size(); ++i) {
        const auto& u = config.upstreams[i];
        const std::string idx = "upstreams[" + std::to_string(i) + "]";

        // CB- and H2-field validation is scoped to upstreams that are
        // LIVE in the running server. CircuitBreakerManager::Reload only
        // applies CB changes to pre-existing hosts — new/renamed
        // entries are restart-only and skipped with a warn — so
        // validating their CB blocks here would block otherwise-safe
        // reloads (e.g. a reload that stages a new upstream alongside
        // a log-level edit would abort even though the live server
        // would never apply the new upstream's CB block). Same scope
        // rule applies to per-upstream H2 live fields.
        //
        // The empty-set case (no live upstreams yet) is handled by
        // the same check: every entry is "new", so every entry is
        // skipped — only the duplicate-name check + structural
        // prefer-allowlist run.
        if (live_upstream_names.find(u.name) == live_upstream_names.end()) {
            continue;
        }

        // HTTP/2 live-field range validation (matches the same rules
        // applied at startup in Validate() so SIGHUP and startup reject
        // the same set). prefer is restart-only, but the prefer+TLS
        // coupling is validated here for live upstreams because a reload
        // that sets prefer="always" on a non-TLS upstream would survive
        // the outer topology-equality check and reach the routing path,
        // causing every H2 dispatch to fail at the wire.
        {
            const auto& h2 = u.http2;
            // Mirror the startup rule: H2 outbound requires TLS (no h2c).
            // Without this, a SIGHUP that toggles enabled→true on a
            // non-TLS upstream passes hot-reload validation, prints
            // "restart required" warning, and the server fails to start
            // at the next restart — operator hits a delayed surprise.
            if (h2.enabled && !u.tls.enabled) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.enabled=true requires tls.enabled=true (h2c not supported)");
            }
            if (h2.prefer == "always" && !u.tls.enabled) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.prefer='always' requires tls.enabled=true");
            }
            if (h2.max_concurrent_streams_pref < 1 ||
                h2.max_concurrent_streams_pref > HTTP2_CONSTANTS::MAX_WINDOW_SIZE) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.max_concurrent_streams_pref must be 1 to 2^31-1");
            }
            if (h2.initial_window_size < 1 ||
                h2.initial_window_size > HTTP2_CONSTANTS::MAX_WINDOW_SIZE) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.initial_window_size must be 1 to 2^31-1");
            }
            if (h2.max_frame_size < HTTP2_CONSTANTS::MIN_MAX_FRAME_SIZE ||
                h2.max_frame_size > HTTP2_CONSTANTS::MAX_MAX_FRAME_SIZE) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.max_frame_size must be 16384 to 16777215");
            }
            // 0 disables HPACK dynamic table (accepted). The ceiling
            // bounds per-stream HPACK allocation against operator typo
            // (UINT32_MAX would allocate 4 GiB per stream).
            if (h2.header_table_size > HTTP2_CONSTANTS::MAX_HEADER_TABLE_SIZE) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.header_table_size must be 0 to 16777216 (16 MiB)");
            }
            // Sub-4096 max_header_list_size rejects every real H2 request
            // with COMPRESSION_ERROR (RFC 9113 §6.5.2 — typical request
            // headers + HPACK overhead exceeds this trivially).
            if (h2.max_header_list_size < HTTP2_CONSTANTS::MIN_MAX_HEADER_LIST_SIZE) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.max_header_list_size must be >= 4096");
            }
            if (h2.ping_idle_sec < 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.ping_idle_sec must be >= 0");
            }
            if (h2.ping_timeout_sec < 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.ping_timeout_sec must be >= 0");
            }
            if (h2.goaway_drain_timeout_sec < 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.goaway_drain_timeout_sec must be >= 0");
            }
            if (h2.saturation_open_pct < 0 ||
                h2.saturation_open_pct > 100) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.saturation_open_pct must be in [0, 100]");
            }
            if (h2.preconnect_watermark_pct < 0 ||
                h2.preconnect_watermark_pct > 100) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.preconnect_watermark_pct must be in [0, 100]");
            }
            // Cross-field validation: reject configurations that would
            // produce a silent no-op or a defeated prediction.
            // preconnect requires saturation enforcement (else its
            // firing condition `ratio < saturation_open_pct` is always
            // false). preconnect must fire BEFORE saturation (else
            // preconnect either never fires OR fires AT saturation
            // which defeats the prediction).
            if (h2.preconnect_watermark_pct > 0 &&
                h2.saturation_open_pct == 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.preconnect_watermark_pct > 0 requires "
                    "http2.saturation_open_pct > 0 (preconnect has no "
                    "fallback admission path without saturation)");
            }
            if (h2.preconnect_watermark_pct > 0 &&
                h2.saturation_open_pct > 0 &&
                h2.preconnect_watermark_pct >= h2.saturation_open_pct) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): http2.preconnect_watermark_pct must be < "
                    "http2.saturation_open_pct (preconnect must fire "
                    "before saturation, not at/after)");
            }
            // h2.streaming.* intentionally not validated — not parsed
            // from JSON and not wired to the runtime; defaults are
            // unconditional. See ConfigLoader::LoadFromString upstream
            // block for the rationale.
        }

        const auto& cb = u.circuit_breaker;
        if (cb.consecutive_failure_threshold < 1 ||
            cb.consecutive_failure_threshold > 10000) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.consecutive_failure_threshold must be in [1, 10000]");
        }
        if (cb.failure_rate_threshold < 0 || cb.failure_rate_threshold > 100) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.failure_rate_threshold must be in [0, 100]");
        }
        if (cb.minimum_volume < 1 || cb.minimum_volume > 10000000) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.minimum_volume must be in [1, 10000000]");
        }
        if (cb.window_seconds < 1 || cb.window_seconds > 3600) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.window_seconds must be in [1, 3600]");
        }
        if (cb.permitted_half_open_calls < 1 ||
            cb.permitted_half_open_calls > 1000) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.permitted_half_open_calls must be in [1, 1000]");
        }
        if (cb.base_open_duration_ms < 100) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.base_open_duration_ms must be >= 100");
        }
        if (cb.max_open_duration_ms < cb.base_open_duration_ms) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.max_open_duration_ms must be >= base_open_duration_ms");
        }
        if (cb.max_ejection_percent_per_host_set < 0 ||
            cb.max_ejection_percent_per_host_set > 100) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.max_ejection_percent_per_host_set must be in [0, 100]");
        }
        if (cb.retry_budget_percent < 0 || cb.retry_budget_percent > 100) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.retry_budget_percent must be in [0, 100]");
        }
        if (cb.retry_budget_min_concurrency < 0) {
            throw std::invalid_argument(
                idx + " ('" + u.name +
                "'): circuit_breaker.retry_budget_min_concurrency must be >= 0");
        }
    }

    // Auth hot-reloadable field validation. Two-pass scoping so structural
    // input validation (range / format / allowlist) fires for EVERY staged
    // issuer regardless of live state, while live-state-dependent checks
    // (none in this block today, but reserved for future cross-state checks)
    // can stay live-scoped.
    //
    // Why structural-checks-for-all: a staged-only issuer with
    // `auth_style: "garbage"` or `shards: 5` (non-power-of-two) that passes
    // SIGHUP only to fail at the next restart's Validate() is the exact
    // "valid on SIGHUP, fails on restart" asymmetry the original gate was
    // added to prevent. The operator should see the typo immediately. Live-
    // safe edits in the same SIGHUP are still blocked (acceptable trade-off
    // — operator fixes the typo and re-SIGHUPs).
    for (const auto& [name, ic] : config.auth.issuers) {
        const std::string ctx = "auth.issuers." + name;
        if (ic.leeway_sec < 0) {
            throw std::invalid_argument(ctx + ".leeway_sec must be >= 0");
        }
        if (ic.jwks_cache_sec <= 0) {
            throw std::invalid_argument(ctx + ".jwks_cache_sec must be > 0");
        }
        if (ic.jwks_refresh_timeout_sec <= 0) {
            throw std::invalid_argument(
                ctx + ".jwks_refresh_timeout_sec must be > 0");
        }
        if (ic.discovery_retry_sec <= 0) {
            throw std::invalid_argument(
                ctx + ".discovery_retry_sec must be > 0");
        }
        // algorithms must be non-empty for jwt mode AND must match the
        // v1 asymmetric allowlist. Mirrors Validate() so hot-reload and
        // startup reject the same set — without this a SIGHUP flipping
        // algorithms to HS256/none/PS256 would install an empty runtime
        // allowlist that returns UNDETERMINED for every subsequent token.
        if (ic.mode == "jwt" && ic.algorithms.empty()) {
            throw std::invalid_argument(
                ctx + ".algorithms must contain at least one entry for "
                "mode=\"jwt\" (supported: RS256/RS384/RS512/ES256/ES384)");
        }
        for (const auto& a : ic.algorithms) {
            if (!AUTH_NAMESPACE::IsSupportedJwsAlg(a)) {
                throw std::invalid_argument(
                    ctx + ".algorithms contains unsupported value '" + a +
                    "' (v1 supports only RS256/RS384/RS512/ES256/ES384; "
                    "HS*/none/PS*/auto are deferred)");
            }
        }
        // Introspection-block input validation runs for ALL staged issuers
        // — structural correctness is independent of whether the issuer is
        // live or staged-only. Restart-required fields (endpoint,
        // client_id, client_secret_env, shards) are rejected at apply time
        // by Issuer::ValidateReload; we still reject malformed values here
        // so the operator sees the typo on SIGHUP rather than at restart.
        if (ic.mode == AUTH_NAMESPACE::kModeIntrospection) {
            ValidateIntrospectionFields(ic.introspection, ctx, ic.discovery);
        }
    }

    // Auth.forward and top-level policy structural validation. These
    // hard-reject here — matching startup — but ONLY when the staged
    // auth config is actually going to be published live this cycle.
    // If the staged auth won't land (no live AuthManager runtime, or
    // the staged issuer topology diverges from live so AuthManager::
    // Reload will skip), the staged forward/policies never reach
    // Commit — running the validators anyway would block unrelated
    // live-safe edits (log level, rate_limit, etc.) on a reload whose
    // auth portion is already being deferred.
    //
    // auth_will_publish mirrors the preconditions AuthManager::Reload
    // uses to decide whether to publish:
    //   * `live_issuer_names.empty()` → no live auth runtime (manager
    //     absent or never had issuers) → Reload can't commit. Skip.
    //   * Staged issuer name set != live set → topology change; Reload
    //     rejects with "restart required" and preserves live state.
    //     Skip so staged forward/policies that will never apply don't
    //     abort the reload.
    //
    // Note on issuer-reference scope: staged policies referencing
    // staged-only issuers are NOT rejected here — handled by whole-
    // policy defer in the merge (design §11.2 step 4 / §18.5). The
    // helpers below only check that referenced issuer names exist in
    // the STAGED config (typo-rejection). Empty-issuer / empty-
    // applies_to / duplicate-name / reserved-header are live-safe
    // shape checks that apply equally to startup and reload — but
    // only matter on the reload path when auth actually publishes.
    bool auth_will_publish = !live_issuer_names.empty();
    if (auth_will_publish &&
        config.auth.issuers.size() != live_issuer_names.size()) {
        auth_will_publish = false;
    }
    if (auth_will_publish) {
        for (const auto& [name, _] : config.auth.issuers) {
            if (live_issuer_names.count(name) == 0) {
                auth_will_publish = false;
                break;
            }
        }
    }
    if (auth_will_publish) {
        ValidateAuthForward(config);
        ValidateTopLevelPolicies(config);
    }

    // DNS hot-reloadable subset. Invariant: every reloadable
    // field must be covered by a hard-reject helper here so nothing
    // slips through the warn-downgrade in Validate.
    ValidateDnsHotReloadable(config);

    // Rate-limit hot-reloadable subset.
    // RateLimitManager::Reload applies every edit live, so bad values
    // must be rejected before the reload path commits them.
    ValidateRateLimitHotReloadable(config);

    // Observability hot-reloadable subset. Restart-required fields
    // (exporter selection, otlp.upstream cross-refs, prometheus path,
    // histogram bucket layout) are deliberately NOT validated here —
    // SIGHUP edits to those fields are surfaced as the outer "restart
    // required" warn by HttpServer::Reload.
    //
    // force_validate is set ONLY when a live ObservabilityManager
    // actually consumes the staged live knobs. When the server started
    // with observability.enabled=false, no manager exists and stale
    // invalid live values in the file (e.g. schedule_delay_ms=0
    // carried over from a prior config) would never be applied —
    // rejecting them here would block unrelated live-safe edits in
    // the same SIGHUP. When the manager IS live, force_validate=true
    // because disabling observability is itself restart-only and the
    // live pipeline keeps consuming the live subset (rejecting the
    // stale value protects the running exporter / batch processor).
    // Same scoping rationale as `live_upstream_names` /
    // `live_issuer_names`: validate only what the apply path will
    // actually touch.
    ValidateObservabilityLive(config, /*force_validate=*/observability_live);
}

// Validate the observability schema. Splits into a "live-reloadable"
// subset (called from ValidateHotReloadable) and a "restart-required"
// subset (called only from Validate at startup). The split mirrors
// the field classification in `ObservabilityConfig`.
static void ValidateObservabilityLive(const ServerConfig& config,
                                        bool force_validate) {
    const auto& oc = config.observability;
    // Skip the live-field range checks when the master switch is OFF
    // and the caller hasn't asked us to force validation. Startup with
    // `enabled=false` is the canonical "no observability" deployment
    // and we don't want to reject configs that happen to carry stale
    // (possibly invalid) reader / batch values they never apply.
    //
    // ValidateHotReloadable passes force_validate=true because in a
    // SIGHUP reload the LIVE manager may be enabled even when the
    // staged config sets enabled=false (which is restart-only —
    // disabling never takes effect mid-process). HttpServer::Reload
    // hands the staged config straight to ObservabilityManager::Reload
    // and applies the live subfields, so invalid live knobs in the
    // staged file would otherwise reach a running manager unchecked.
    if (!oc.enabled && !force_validate) return;

    if (oc.metrics.reader.export_interval.count() < 1)
        throw std::invalid_argument(
            "observability.metrics.export_interval_ms must be >= 1");
    if (oc.metrics.reader.export_timeout.count() < 1)
        throw std::invalid_argument(
            "observability.metrics.export_timeout_ms must be >= 1");
    if (oc.metrics.reader.export_timeout > oc.metrics.reader.export_interval)
        throw std::invalid_argument(
            "observability.metrics.export_timeout_ms must not exceed "
            "export_interval_ms");

    if (oc.traces.batch.max_queue_size < 1)
        throw std::invalid_argument(
            "observability.traces.batch.max_queue_size must be >= 1");
    if (oc.traces.batch.max_export_batch_size < 1)
        throw std::invalid_argument(
            "observability.traces.batch.max_export_batch_size must be >= 1");
    // batch_size must not exceed queue_size. max_queue_size is
    // restart-only — for the SIGHUP reload path, HttpServer::Reload
    // overwrites the staged max_queue_size with the live value
    // BEFORE calling ValidateHotReloadable, so this comparison sees
    // the live queue capacity that staged batch_size will actually
    // run against. At startup both values are the operator's
    // construction-time choices.
    if (oc.traces.batch.max_export_batch_size > oc.traces.batch.max_queue_size) {
        throw std::invalid_argument(
            "observability.traces.batch.max_export_batch_size must not "
            "exceed max_queue_size");
    }
    if (oc.traces.batch.schedule_delay.count() < 1)
        throw std::invalid_argument(
            "observability.traces.batch.schedule_delay_ms must be >= 1");
    if (oc.traces.batch.retries.max_attempts < 0)
        throw std::invalid_argument(
            "observability.traces.batch.retries.max_attempts must be >= 0");
    // Non-positive backoffs would collapse exponential retry into
    // immediate retries (cv::wait_for with a non-positive duration
    // returns instantly per the spec), hammering a struggling
    // exporter. Both knobs are live-reloadable, so reject before
    // they reach the running BatchSpanProcessor.
    if (oc.traces.batch.retries.initial_backoff.count() < 1)
        throw std::invalid_argument(
            "observability.traces.batch.retries.initial_backoff_ms "
            "must be >= 1");
    if (oc.traces.batch.retries.max_backoff.count() < 1)
        throw std::invalid_argument(
            "observability.traces.batch.retries.max_backoff_ms "
            "must be >= 1");
    if (oc.traces.batch.retries.max_backoff
            < oc.traces.batch.retries.initial_backoff)
        throw std::invalid_argument(
            "observability.traces.batch.retries.max_backoff_ms must "
            "not be less than initial_backoff_ms");

    if (oc.traces.sampler.ratio < 0.0 || oc.traces.sampler.ratio > 1.0)
        throw std::invalid_argument(
            "observability.traces.sampler.ratio must be in [0.0, 1.0]");
    for (const auto& r : oc.traces.sampler.routes) {
        if (r.path.empty())
            throw std::invalid_argument(
                "observability.traces.sampler.routes[].path must be non-empty");
        if (r.ratio < 0.0 || r.ratio > 1.0)
            throw std::invalid_argument(
                "observability.traces.sampler.routes[].ratio must be in "
                "[0.0, 1.0]");
    }

    if (oc.metrics.otlp.timeout_ms.count() < 1)
        throw std::invalid_argument(
            "observability.metrics.otlp.timeout_ms must be >= 1");
    if (oc.traces.otlp.timeout_ms.count() < 1)
        throw std::invalid_argument(
            "observability.traces.otlp.timeout_ms must be >= 1");

    // traces.propagators is live-reloadable. LoadFromString validates
    // names + non-empty + duplicates at JSON parse time, but a
    // programmatic ServerConfig hand-built without going through the
    // loader can still reach ObservabilityManager::Reload, where
    // CompositePropagator::Build throws on unknown / empty names AFTER
    // earlier subsystems (rate limit, circuit breaker, auth) have
    // already committed — violating the atomic-reload contract.
    // Mirror the LoadFromString checks here so the validator catches
    // the same shapes at the staged-config gate.
    if (oc.traces.propagators.empty())
        throw std::invalid_argument(
            "observability.traces.propagators must be a non-empty list");
    {
        std::set<std::string> seen;
        for (const auto& name : oc.traces.propagators) {
            if (!OBSERVABILITY_NAMESPACE::IsKnownPropagatorName(name))
                throw std::invalid_argument(
                    "observability.traces.propagators: unknown '"
                    + name + "' (recognised: 'w3c', 'jaeger')");
            if (!seen.insert(name).second)
                throw std::invalid_argument(
                    "observability.traces.propagators: duplicate '"
                    + name + "' — each propagator may appear at most once");
        }
    }
}

// Restart-required subset — exporter selection, prometheus path,
// OTLP upstream cross-references. Skipped on `reload_copy=true` (the
// reload path's stripped-upstreams view).
static void ValidateObservabilityRestart(const ServerConfig& config,
                                           bool reload_copy) {
    const auto& oc = config.observability;
    if (!oc.enabled) return;

    if (!oc.traces.exporter.empty()
        && oc.traces.exporter != OBSERVABILITY_NAMESPACE::kExporterOtlpHttp)
        throw std::invalid_argument(
            "observability.traces.exporter must be empty or 'otlp_http'");
    if (!oc.metrics.exporter.empty()
        && oc.metrics.exporter != OBSERVABILITY_NAMESPACE::kExporterOtlpHttp
        && oc.metrics.exporter != OBSERVABILITY_NAMESPACE::kExporterPrometheusPull)
        throw std::invalid_argument(
            "observability.metrics.exporter must be empty, 'otlp_http' or "
            "'prometheus_pull'");

    if (oc.metrics.exporter == OBSERVABILITY_NAMESPACE::kExporterPrometheusPull
        && oc.metrics.prometheus.path.empty()) {
        throw std::invalid_argument(
            "observability.metrics.prometheus.path must be non-empty when "
            "metrics.exporter='prometheus_pull'");
    }
    if (oc.metrics.exporter == OBSERVABILITY_NAMESPACE::kExporterPrometheusPull
        && (oc.metrics.prometheus.path.empty()
            || oc.metrics.prometheus.path[0] != '/')) {
        throw std::invalid_argument(
            "observability.metrics.prometheus.path must start with '/'");
    }
    // Reject bare "/" — the sampler self-noise auto-prepend depends on
    // a path-or-subtree prefix match, and a "/" entry would catch every
    // request via subtree match. The auto-append already warns and
    // skips, but that leaves /metrics traffic feeding its own traces
    // (the self-noise filter is silently no-op'd). Hard-reject here so
    // operators see the misconfig at boot rather than only in the warn
    // log + a runtime trace anomaly.
    if (oc.metrics.exporter == OBSERVABILITY_NAMESPACE::kExporterPrometheusPull
        && oc.metrics.prometheus.path == "/") {
        throw std::invalid_argument(
            "observability.metrics.prometheus.path must not be \"/\" — "
            "the catch-all path would route every request through the "
            "metrics endpoint and disable trace sampling for the whole "
            "site. Use a distinct path (default '/metrics').");
    }

    // Cross-references into upstreams[] — only at startup (reload_copy
    // strips upstreams to skip topology checks; the reload path warns
    // separately on staged otlp.upstream renames).
    if (!reload_copy) {
        auto cross_ref = [&](const std::string& name, const char* field) {
            if (name.empty()) {
                throw std::invalid_argument(
                    std::string(field) +
                    " must reference an upstreams[].name when the "
                    "matching exporter is set to 'otlp_http'");
            }
            for (const auto& u : config.upstreams) {
                if (u.name == name) return;
            }
            throw std::invalid_argument(
                std::string(field) + " references unknown upstream '" +
                name + "' — must match one of the upstreams[].name");
        };
        if (oc.traces.exporter == OBSERVABILITY_NAMESPACE::kExporterOtlpHttp)
            cross_ref(oc.traces.otlp.upstream,
                      "observability.traces.otlp.upstream");
        if (oc.metrics.exporter == OBSERVABILITY_NAMESPACE::kExporterOtlpHttp)
            cross_ref(oc.metrics.otlp.upstream,
                      "observability.metrics.otlp.upstream");
    }

    // Histogram bucket layout — every boundary must be finite (NaN
    // and ±Inf are rejected so the Prometheus formatter and OTLP
    // serialiser never see them) AND strictly increasing. The cap
    // lives on MetricsConfig so non-config histogram constructors
    // can share it.
    for (const auto& kv : oc.metrics.histogram_buckets) {
        if (kv.second.empty())
            throw std::invalid_argument(
                "observability.metrics.histogram_buckets[" + kv.first +
                "] must be non-empty");
        if (kv.second.size() >
            OBSERVABILITY_NAMESPACE::MetricsConfig::kMaxBucketsPerInstrument)
            throw std::invalid_argument(
                "observability.metrics.histogram_buckets[" + kv.first +
                "] exceeds the per-instrument boundary cap (" +
                std::to_string(OBSERVABILITY_NAMESPACE::MetricsConfig::
                                 kMaxBucketsPerInstrument) +
                ")");
        for (size_t i = 0; i < kv.second.size(); ++i) {
            if (!std::isfinite(kv.second[i])) {
                throw std::invalid_argument(
                    "observability.metrics.histogram_buckets[" + kv.first +
                    "] contains a non-finite boundary (NaN/Inf forbidden)");
            }
        }
        for (size_t i = 1; i < kv.second.size(); ++i) {
            if (!(kv.second[i] > kv.second[i-1]))
                throw std::invalid_argument(
                    "observability.metrics.histogram_buckets[" + kv.first +
                    "] must be strictly increasing");
        }
    }
}

void ConfigLoader::Validate(const ServerConfig& config, bool reload_copy) {
    // HttpServer's ctor-time `ResolveBindHost` handles the
    // actual resolution of hostnames to literals before NetServer /
    // Acceptor bind. Legacy numeric-dotted forms ("0127.0.0.1", "1.2.3")
    // are still rejected by the `IsValidHostOrIpLiteral` grammar — the
    // same fail-closed guard DnsResolver uses at its runtime boundary
    // (§5.2 review round).
    if (config.bind_host.empty()) {
        throw std::invalid_argument("bind_host must not be empty");
    }
    if (!NET_DNS_NAMESPACE::DnsResolver::IsValidHostOrIpLiteral(
            config.bind_host)) {
        throw std::invalid_argument(
            "Invalid bind_host: '" + config.bind_host +
            "' (must be an IP literal like '0.0.0.0' / '::1', OR a valid "
            "RFC 1123 hostname like 'localhost'; legacy numeric-dotted "
            "forms and bracketed IPv6 literals are not accepted)");
    }

    if (config.bind_port < 0 || config.bind_port > 65535) {
        throw std::invalid_argument(
            "Invalid bind_port: " + std::to_string(config.bind_port) +
            " (must be 0-65535)");
    }

    // 0 = unlimited (sentinel), negative = invalid
    if (config.max_connections < 0) {
        throw std::invalid_argument(
            "Invalid max_connections: " + std::to_string(config.max_connections) +
            " (must be >= 0, 0 = unlimited)");
    }

    // 0 = auto-detect (hardware_concurrency), negative = invalid
    if (config.worker_threads < 0) {
        throw std::invalid_argument(
            "Invalid worker_threads: " + std::to_string(config.worker_threads) +
            " (must be >= 0, 0 = auto)");
    }

    // 0 = disabled (sentinel), negative = invalid
    if (config.idle_timeout_sec < 0) {
        throw std::invalid_argument(
            "Invalid idle_timeout_sec: " + std::to_string(config.idle_timeout_sec) +
            " (must be >= 0, 0 = disabled)");
    }

    if (config.shutdown_drain_timeout_sec < 0 || config.shutdown_drain_timeout_sec > 300) {
        throw std::invalid_argument(
            "Invalid shutdown_drain_timeout_sec: " +
            std::to_string(config.shutdown_drain_timeout_sec) +
            " (must be 0-300)");
    }

    if (config.request_timeout_sec < 0) {
        throw std::invalid_argument(
            "Invalid request_timeout_sec: " + std::to_string(config.request_timeout_sec) +
            " (must be >= 0, 0 = disabled)");
    }

    // DNS validation. resolver_max_inflight is restart-
    // only — validated here so every load path (JSON, env, CLI, in-
    // process tests) trips the same guard. `EnsurePoolStarted` feeds
    // the value directly into `workers_.reserve(...)` and the spawn
    // loop; a zero value would silently yield a zero-worker pool that
    // deadlocks the first hostname lookup, and a negative value would
    // cast to SIZE_MAX and attempt to spawn 2^63 threads.
    if (config.dns.resolver_max_inflight <= 0) {
        throw std::invalid_argument(
            "dns.resolver_max_inflight must be > 0, got " +
            std::to_string(config.dns.resolver_max_inflight));
    }
    // Reloadable DNS fields — same rules enforced in the hot-reload
    // path via ValidateDnsHotReloadable. Running them here too keeps
    // startup and reload in lock-step and ensures JSON loaders and
    // direct-construction callers see identical rejection behavior.
    if (config.dns.resolve_timeout_ms <= 0) {
        throw std::invalid_argument(
            "dns.resolve_timeout_ms must be > 0, got " +
            std::to_string(config.dns.resolve_timeout_ms));
    }
    if (config.dns.overall_timeout_ms <= 0) {
        throw std::invalid_argument(
            "dns.overall_timeout_ms must be > 0, got " +
            std::to_string(config.dns.overall_timeout_ms));
    }
    if (config.dns.overall_timeout_ms < config.dns.resolve_timeout_ms) {
        throw std::invalid_argument(
            "dns.overall_timeout_ms (" +
            std::to_string(config.dns.overall_timeout_ms) +
            ") must be >= dns.resolve_timeout_ms (" +
            std::to_string(config.dns.resolve_timeout_ms) + ")");
    }

    // Bound size limits to prevent overflow in ComputeInputCap() where
    // max_header_size + max_body_size must not wrap size_t. Individual cap
    // at SIZE_MAX/2 ensures any pair sums safely on both 32-bit and 64-bit.
    static constexpr size_t MAX_SIZE_LIMIT = SIZE_MAX / 2;
    if (config.max_body_size > MAX_SIZE_LIMIT) {
        throw std::invalid_argument(
            "Invalid max_body_size: " + std::to_string(config.max_body_size) +
            " (exceeds maximum)");
    }
    if (config.max_header_size > MAX_SIZE_LIMIT) {
        throw std::invalid_argument(
            "Invalid max_header_size: " + std::to_string(config.max_header_size) +
            " (exceeds maximum)");
    }
    if (config.max_ws_message_size > MAX_SIZE_LIMIT) {
        throw std::invalid_argument(
            "Invalid max_ws_message_size: " + std::to_string(config.max_ws_message_size) +
            " (exceeds maximum)");
    }

    // Validate log level against the set recognized by logging::ParseLevel().
    // ParseLevel returns info for unrecognized strings — if the input isn't
    // literally "info" but maps to info, it's unrecognized (including empty).
    {
        spdlog::level::level_enum parsed = logging::ParseLevel(config.log.level);
        if (parsed == spdlog::level::info && config.log.level != "info") {
            throw std::invalid_argument(
                "Invalid log.level: '" + config.log.level +
                "' (must be trace, debug, info, warn, error, or critical)");
        }
    }

    // Validate log rotation settings when file logging is configured.
    // spdlog::rotating_file_sink_mt throws on max_size == 0, and negative
    // max_files converts to a huge size_t causing resource exhaustion.
    if (!config.log.file.empty()) {
        // Reject paths with empty basename (e.g., "/tmp/logs/" or just "/")
        // which would produce malformed date-based filenames.
        {
            auto last_slash = config.log.file.rfind('/');
            std::string basename = (last_slash != std::string::npos)
                ? config.log.file.substr(last_slash + 1)
                : config.log.file;
            if (basename.empty() || basename == "." || basename == "..") {
                throw std::invalid_argument(
                    "Invalid log.file: '" + config.log.file +
                    "' (must include a valid filename, not a directory path)");
            }
        }
        if (config.log.max_file_size == 0) {
            throw std::invalid_argument(
                "Invalid log.max_file_size: 0 (must be > 0 when log.file is set)");
        }
        if (config.log.max_files < 1) {
            throw std::invalid_argument(
                "Invalid log.max_files: " + std::to_string(config.log.max_files) +
                " (must be >= 1 when log.file is set)");
        }
    }

    // HTTP/2 validation (RFC 9113 constraints)
    if (config.http2.enabled) {
        if (config.http2.max_concurrent_streams < 1) {
            throw std::invalid_argument(
                "http2.max_concurrent_streams must be >= 1");
        }
        if (config.http2.initial_window_size < 1 ||
            config.http2.initial_window_size > HTTP2_CONSTANTS::MAX_WINDOW_SIZE) {
            throw std::invalid_argument(
                "http2.initial_window_size must be 1 to 2^31-1");
        }
        if (config.http2.max_frame_size < HTTP2_CONSTANTS::MIN_MAX_FRAME_SIZE ||
            config.http2.max_frame_size > HTTP2_CONSTANTS::MAX_MAX_FRAME_SIZE) {
            throw std::invalid_argument(
                "http2.max_frame_size must be 16384 to 16777215");
        }
        // Sub-4096 rejects every real H2 request with COMPRESSION_ERROR
        // (RFC 9113 §6.5.2 — typical request headers + HPACK overhead
        // exceeds this trivially).
        if (config.http2.max_header_list_size <
            HTTP2_CONSTANTS::MIN_MAX_HEADER_LIST_SIZE) {
            throw std::invalid_argument(
                "http2.max_header_list_size must be >= 4096");
        }
        // Inbound streaming watermarks: high > low, both > 0.
        if (config.http2.streaming.high_water_bytes == 0) {
            throw std::invalid_argument(
                "http2.streaming.high_water_bytes must be > 0");
        }
        if (config.http2.streaming.low_water_bytes >=
            config.http2.streaming.high_water_bytes) {
            throw std::invalid_argument(
                "http2.streaming.low_water_bytes must be < high_water_bytes");
        }
        if (config.http2.streaming.window_update_bytes == 0) {
            throw std::invalid_argument(
                "http2.streaming.window_update_bytes must be > 0");
        }
    }

    // HTTP/1 inbound streaming watermarks (validated unconditionally —
    // operators may stream H1 even without an explicit `http1` block).
    if (config.http1.streaming.high_water_bytes == 0) {
        throw std::invalid_argument(
            "http1.streaming.high_water_bytes must be > 0");
    }
    if (config.http1.streaming.low_water_bytes >=
        config.http1.streaming.high_water_bytes) {
        throw std::invalid_argument(
            "http1.streaming.low_water_bytes must be < high_water_bytes");
    }

    if (config.tls.enabled) {
        if (config.tls.cert_file.empty()) {
            throw std::invalid_argument(
                "TLS is enabled but cert_file is empty");
        }
        if (config.tls.key_file.empty()) {
            throw std::invalid_argument(
                "TLS is enabled but key_file is empty");
        }
        // Check cert/key files exist and are regular files. Uses stat()
        // which only needs directory traversal permission, not read access —
        // so CI/operator validation works even when the certs are owned by
        // the daemon user. TlsContext does the full OpenSSL load at runtime.
        {
            struct stat st{};
            if (stat(config.tls.cert_file.c_str(), &st) != 0) {
                if (errno == EACCES) {
                    // Can't traverse path — skip check, TlsContext handles it
                } else {
                    throw std::invalid_argument(
                        "TLS cert_file not found: '" + config.tls.cert_file +
                        "' (" + std::strerror(errno) + ")");
                }
            } else if (!S_ISREG(st.st_mode)) {
                throw std::invalid_argument(
                    "TLS cert_file is not a regular file: '" + config.tls.cert_file + "'");
            }
        }
        {
            struct stat st{};
            if (stat(config.tls.key_file.c_str(), &st) != 0) {
                if (errno == EACCES) {
                    // Can't traverse path — skip check, TlsContext handles it
                } else {
                    throw std::invalid_argument(
                        "TLS key_file not found: '" + config.tls.key_file +
                        "' (" + std::strerror(errno) + ")");
                }
            } else if (!S_ISREG(st.st_mode)) {
                throw std::invalid_argument(
                    "TLS key_file is not a regular file: '" + config.tls.key_file + "'");
            }
        }
        if (config.tls.min_version != "1.2" && config.tls.min_version != "1.3") {
            throw std::invalid_argument(
                "Invalid tls.min_version: '" + config.tls.min_version +
                "' (must be '1.2' or '1.3')");
        }
    }

    // Upstream validation
    {
        std::unordered_set<std::string> seen_names;
        for (size_t i = 0; i < config.upstreams.size(); ++i) {
            const auto& u = config.upstreams[i];
            const std::string idx = "upstreams[" + std::to_string(i) + "]";

            if (u.name.empty()) {
                throw std::invalid_argument(idx + ".name must not be empty");
            }
            if (!seen_names.insert(u.name).second) {
                throw std::invalid_argument(
                    "Duplicate upstream name: '" + u.name + "'");
            }
            if (u.host.empty()) {
                throw std::invalid_argument(
                    idx + " ('" + u.name + "'): host must not be empty");
            }
            // Upstream host accepts an IPv4 literal, a bare IPv6 literal
            // (brackets stripped by Normalize), or an RFC 1123 hostname.
            // Hostnames are resolved by HttpServer::Start via DnsResolver
            // before any connection attempt — `IsValidHostOrIpLiteral`
            // enforces the same fail-closed grammar as the resolver's
            // runtime boundary (rejects legacy numeric-dotted forms like
            // "0127.0.0.1" that glibc's inet_aton would reinterpret).
            if (!NET_DNS_NAMESPACE::DnsResolver::IsValidHostOrIpLiteral(u.host)) {
                throw std::invalid_argument(
                    idx + " ('" + u.name + "'): host must be a valid IP "
                    "literal (e.g. '10.0.0.1' / '::1') or RFC 1123 "
                    "hostname, got '" + u.host + "'");
            }
            if (u.port < 1 || u.port > 65535) {
                throw std::invalid_argument(
                    idx + " ('" + u.name + "'): port must be 1-65535, got " +
                    std::to_string(u.port));
            }

            // Pool constraints
            if (u.pool.max_connections < 1) {
                throw std::invalid_argument(
                    idx + " ('" + u.name + "'): pool.max_connections must be >= 1");
            }
            // When max_connections < worker_threads, some dispatcher
            // partitions will have zero capacity (requests queue and time
            // out). This is intentional for deployments that cap upstream
            // concurrency tightly (e.g., 4 backend connections across 8
            // workers). UpstreamHostPool logs a warning at construction;
            // validation does not reject the config.
            if (u.pool.max_idle_connections < 0 ||
                u.pool.max_idle_connections > u.pool.max_connections) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): pool.max_idle_connections must be 0 to pool.max_connections (" +
                    std::to_string(u.pool.max_connections) + ")");
            }
            if (u.pool.connect_timeout_ms < 1000) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): pool.connect_timeout_ms must be >= 1000 (timer resolution is 1s)");
            }
            if (u.pool.idle_timeout_sec < 1) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): pool.idle_timeout_sec must be >= 1");
            }
            if (u.pool.max_lifetime_sec < 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): pool.max_lifetime_sec must be >= 0 (0 = unlimited)");
            }
            if (u.pool.max_requests_per_conn < 0) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): pool.max_requests_per_conn must be >= 0 (0 = unlimited)");
            }

            // Proxy config validation.
            //
            // route_prefix is the only field that's skipped when empty —
            // the manual HttpServer::Proxy() API intentionally leaves it
            // empty and passes the pattern as a code argument, so there's
            // nothing to parse here. All the other proxy settings
            // (methods, response_timeout_ms, retry) are read by the manual
            // API at registration time and need to be validated up-front
            // so bad values fail fast at config load instead of surfacing
            // later as a logged "Proxy: registration error" that silently
            // drops the route.
            if (!u.proxy.route_prefix.empty()) {
                // Validate route_prefix is a well-formed route pattern.
                // Catches double slashes, duplicate param names, catch-all
                // not last, etc. — these would otherwise crash at startup
                // when RegisterProxyRoutes calls RouteAsync.
                try {
                    auto segments = ROUTE_TRIE::ParsePattern(u.proxy.route_prefix);
                    ROUTE_TRIE::ValidatePattern(u.proxy.route_prefix, segments);
                } catch (const std::invalid_argument& e) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): proxy.route_prefix is invalid: " + e.what());
                }
            }

            // 0 = disabled (no response deadline). Otherwise minimum
            // 1000ms: deadline checks run on the dispatcher's timer scan
            // which has 1-second resolution. Sub-second positive values
            // can't be honored accurately — reject them.
            if (u.proxy.response_timeout_ms != 0 &&
                u.proxy.response_timeout_ms < 1000) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.response_timeout_ms must be 0 (disabled) "
                    "or >= 1000 (timer scan resolution is 1s)");
            }
            if (u.proxy.buffering != "always" &&
                u.proxy.buffering != "never" &&
                u.proxy.buffering != "auto") {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.buffering must be one of always|never|auto");
            }
            if (u.proxy.protocol != "auto" &&
                u.proxy.protocol != "grpc" &&
                u.proxy.protocol != "rest") {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.protocol must be one of auto|grpc|rest");
            }
            // gRPC-Web bridge applies on protocol = "grpc" AND
            // protocol = "auto" (runtime classification picks up the
            // content-type per request). Hard-reject on protocol =
            // "rest" because gRPC-Web on a REST-only route is
            // unambiguously a config bug — failing loudly at boot
            // avoids quiet misconfigurations reaching production.
            if (u.proxy.grpc_web.enabled && u.proxy.protocol == "rest") {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.grpc_web.enabled requires proxy.protocol "
                    "in {auto, grpc}; \"rest\" suppresses gRPC classification "
                    "and is incompatible with the bridge");
            }
            // `retry_on_grpc_unavailable` applies to runtime-gRPC
            // routes — protocol "grpc" (forced) OR "auto" (classified
            // per-request from content-type). Only protocol "rest"
            // (explicit opt-out) silently ignores the flag.
            if (u.proxy.retry.retry_on_grpc_unavailable &&
                u.proxy.protocol == "rest") {
                logging::Get()->warn(
                    "{} ('{}'): proxy.retry.retry_on_grpc_unavailable "
                    "ignored — proxy.protocol = \"rest\" suppresses "
                    "gRPC classification regardless of content-type",
                    idx, u.name);
            }
            // `retry_on_grpc_unavailable` + default (auto) buffering
            // can miss the OnTrailers defensive retry path: streaming
            // relay commits response headers eagerly on HEADERS, which
            // sets response_committed_=true; by the time TRAILERS
            // arrive carrying grpc-status=14, IsTrailersOnlyResponseShape
            // returns false and the helper short-circuits. The primary
            // OnHeaders path (HEADERS+END_STREAM Trailers-Only) is
            // unaffected because framing=NO_BODY responses bypass the
            // streaming commit. Operators wanting full coverage of
            // both shapes should explicitly set proxy.buffering=always.
            // Same gate as ProxyHandler's runtime gate
            // (protocol != "rest"): "grpc" forces classification,
            // "auto" classifies per-request from content-type. Only
            // "rest" suppresses the flag entirely. Warnings below
            // apply to both eligible protocol modes.
            const bool grpc_eligible =
                u.proxy.retry.retry_on_grpc_unavailable &&
                u.proxy.protocol != "rest";
            if (grpc_eligible && u.proxy.buffering != "always") {
                logging::Get()->warn(
                    "{} ('{}'): proxy.retry.retry_on_grpc_unavailable=true "
                    "with proxy.buffering=\"{}\" (not \"always\") — "
                    "trailer-status retry will catch HEADERS+END_STREAM "
                    "Trailers-Only responses but may miss "
                    "HEADERS-then-TRAILERS shapes once the streaming "
                    "relay commits headers downstream. Set buffering "
                    "to \"always\" for full coverage.",
                    idx, u.name, u.proxy.buffering);
            }
            if (grpc_eligible &&
                u.request_mode == http::RouteRequestMode::Streaming) {
                logging::Get()->warn(
                    "{} ('{}'): proxy.retry.retry_on_grpc_unavailable=true "
                    "with request_mode=\"streaming\" — the streaming "
                    "request mode forwards body bytes to the upstream "
                    "without buffering, so a unary gRPC retry cannot "
                    "replay the request body once it's been consumed. "
                    "Retries will be denied at the streaming-source-"
                    "consumed / body-on-wire / non-idempotent-HEADERS-"
                    "queued guards in MaybeRetry. Set request_mode to "
                    "\"buffered\" so the body is replayable across "
                    "retry attempts.",
                    idx, u.name);
            }
            if (u.proxy.h10_streaming != "close" &&
                u.proxy.h10_streaming != "buffer") {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.h10_streaming must be one of close|buffer");
            }
            if (u.proxy.relay_buffer_limit_bytes < kMinRelayBufferLimitBytes ||
                u.proxy.relay_buffer_limit_bytes > kMaxRelayBufferLimitBytes) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.relay_buffer_limit_bytes must be in [" +
                    std::to_string(kMinRelayBufferLimitBytes) + ", " +
                    std::to_string(kMaxRelayBufferLimitBytes) + "]");
            }
            if (u.proxy.auto_stream_content_length_threshold_bytes >
                u.proxy.relay_buffer_limit_bytes) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.auto_stream_content_length_threshold_bytes must be <= "
                    "proxy.relay_buffer_limit_bytes");
            }
            if (u.proxy.stream_idle_timeout_sec > kMaxStreamIdleTimeoutSec) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.stream_idle_timeout_sec must be <= " +
                    std::to_string(kMaxStreamIdleTimeoutSec));
            }
            if (u.proxy.stream_max_duration_sec > kMaxStreamDurationSec) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.stream_max_duration_sec must be <= " +
                    std::to_string(kMaxStreamDurationSec));
            }
            if (u.proxy.stream_max_duration_sec > 0 &&
                u.proxy.stream_idle_timeout_sec >
                    u.proxy.stream_max_duration_sec) {
                logging::Get()->warn(
                    "{} ('{}'): proxy.stream_idle_timeout_sec ({}) exceeds "
                    "proxy.stream_max_duration_sec ({})",
                    idx, u.name, u.proxy.stream_idle_timeout_sec,
                    u.proxy.stream_max_duration_sec);
            }
            if (u.proxy.retry.max_retries < 0 ||
                u.proxy.retry.max_retries > kMaxProxyRetryCount) {
                throw std::invalid_argument(
                    idx + " ('" + u.name +
                    "'): proxy.retry.max_retries must be >= 0 and <= " +
                    std::to_string(kMaxProxyRetryCount));
            }

            // Circuit breaker validation.
            //
            // Upper bounds on counting fields are generous — they exist to
            // catch pathological configs (typo like "10_000_000_000" or a
            // missing unit conversion), not to constrain legitimate tuning.
            // Defaults are 5 / 20 / 5; limits are 1000× to 50000× the defaults.
            {
                const auto& cb = u.circuit_breaker;
                if (cb.consecutive_failure_threshold < 1 ||
                    cb.consecutive_failure_threshold > 10000) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.consecutive_failure_threshold must be in [1, 10000]");
                }
                if (cb.failure_rate_threshold < 0 || cb.failure_rate_threshold > 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.failure_rate_threshold must be in [0, 100]");
                }
                if (cb.minimum_volume < 1 || cb.minimum_volume > 10000000) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.minimum_volume must be in [1, 10000000]");
                }
                if (cb.window_seconds < 1 || cb.window_seconds > 3600) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.window_seconds must be in [1, 3600]");
                }
                if (cb.permitted_half_open_calls < 1 ||
                    cb.permitted_half_open_calls > 1000) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.permitted_half_open_calls must be in [1, 1000]");
                }
                if (cb.base_open_duration_ms < 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.base_open_duration_ms must be >= 100");
                }
                if (cb.max_open_duration_ms < cb.base_open_duration_ms) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.max_open_duration_ms must be >= base_open_duration_ms");
                }
                if (cb.max_ejection_percent_per_host_set < 0 ||
                    cb.max_ejection_percent_per_host_set > 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.max_ejection_percent_per_host_set must be in [0, 100]");
                }
                if (cb.retry_budget_percent < 0 || cb.retry_budget_percent > 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.retry_budget_percent must be in [0, 100]");
                }
                if (cb.retry_budget_min_concurrency < 0) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): circuit_breaker.retry_budget_min_concurrency must be >= 0");
                }
            }

            // Per-upstream HTTP/2 validation. Outbound H2 requires
            // TLS+ALPN; non-TLS h2c is not supported. Range checks
            // follow RFC 9113 max_frame_size bounds plus
            // initial_window_size >= 1 (we use manual flow control via
            // nghttp2_option_set_no_auto_window_update).
            {
                const auto& h2 = u.http2;
                if (h2.enabled && !u.tls.enabled) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.enabled=true requires tls.enabled=true "
                        "(outbound H2 requires TLS+ALPN; h2c is not supported)");
                }
                if (h2.prefer != "auto" && h2.prefer != "always" &&
                    h2.prefer != "never") {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.prefer must be 'auto', 'always', or 'never', got '" +
                        h2.prefer + "'");
                }
                if (h2.prefer == "always" && !u.tls.enabled) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.prefer='always' requires tls.enabled=true");
                }
                if (h2.max_concurrent_streams_pref < 1 ||
                    h2.max_concurrent_streams_pref > HTTP2_CONSTANTS::MAX_WINDOW_SIZE) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.max_concurrent_streams_pref must be 1 to 2^31-1");
                }
                if (h2.initial_window_size < 1 ||
                    h2.initial_window_size > HTTP2_CONSTANTS::MAX_WINDOW_SIZE) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.initial_window_size must be 1 to 2^31-1");
                }
                if (h2.max_frame_size < HTTP2_CONSTANTS::MIN_MAX_FRAME_SIZE ||
                    h2.max_frame_size > HTTP2_CONSTANTS::MAX_MAX_FRAME_SIZE) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.max_frame_size must be 16384 to 16777215");
                }
                // 0 disables HPACK dynamic table (accepted). The ceiling
                // bounds per-stream HPACK allocation against an operator
                // typo (UINT32_MAX would allocate 4 GiB per stream).
                if (h2.header_table_size > HTTP2_CONSTANTS::MAX_HEADER_TABLE_SIZE) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.header_table_size must be 0 to 16777216 (16 MiB)");
                }
                // Sub-4096 max_header_list_size rejects every real H2 request
                // with COMPRESSION_ERROR (RFC 9113 §6.5.2 — typical request
                // headers + HPACK overhead exceeds this trivially).
                if (h2.max_header_list_size < HTTP2_CONSTANTS::MIN_MAX_HEADER_LIST_SIZE) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.max_header_list_size must be >= 4096");
                }
                if (h2.ping_idle_sec < 0) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.ping_idle_sec must be >= 0");
                }
                if (h2.ping_timeout_sec < 0) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.ping_timeout_sec must be >= 0");
                }
                if (h2.goaway_drain_timeout_sec < 0) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.goaway_drain_timeout_sec must be >= 0");
                }
                if (h2.saturation_open_pct < 0 ||
                    h2.saturation_open_pct > 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.saturation_open_pct must be in [0, 100]");
                }
                if (h2.preconnect_watermark_pct < 0 ||
                    h2.preconnect_watermark_pct > 100) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.preconnect_watermark_pct must be in "
                        "[0, 100]");
                }
                // Mirror Validate's cross-field rules at SIGHUP time so
                // an operator cannot reach a silent-no-op shape via
                // reload (per AUTH_CONFIG.md pitfall "Hot-reload
                // validator doesn't cover a live-reloadable subsystem").
                if (h2.preconnect_watermark_pct > 0 &&
                    h2.saturation_open_pct == 0) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.preconnect_watermark_pct > 0 requires "
                        "http2.saturation_open_pct > 0");
                }
                if (h2.preconnect_watermark_pct > 0 &&
                    h2.saturation_open_pct > 0 &&
                    h2.preconnect_watermark_pct >= h2.saturation_open_pct) {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): http2.preconnect_watermark_pct must be < "
                        "http2.saturation_open_pct");
                }
                // h2.streaming.* intentionally not validated — see
                // matching note in the upstream-h2 parse block.
            }

            // Validate method names — reject unknowns and duplicates.
            // Duplicates would cause RouteAsync to throw at startup.
            {
                static const std::unordered_set<std::string> valid_methods = {
                    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"
                };
                std::unordered_set<std::string> seen_methods;
                for (const auto& m : u.proxy.methods) {
                    if (valid_methods.find(m) == valid_methods.end()) {
                        throw std::invalid_argument(
                            idx + " ('" + u.name +
                            "'): proxy.methods contains invalid method: " + m);
                    }
                    if (!seen_methods.insert(m).second) {
                        throw std::invalid_argument(
                            idx + " ('" + u.name +
                            "'): proxy.methods contains duplicate method: " + m);
                    }
                }
            }

            // Upstream TLS validation
            if (u.tls.enabled) {
                if (u.tls.min_version != "1.2" && u.tls.min_version != "1.3") {
                    throw std::invalid_argument(
                        idx + " ('" + u.name +
                        "'): tls.min_version must be '1.2' or '1.3', got '" +
                        u.tls.min_version + "'");
                }
                //  effective-SNI matrix: when verify_peer is true and
                // sni_hostname is empty, we need SOMETHING verifiable
                // against the cert's CN/SAN. An IP-literal upstream host
                // cannot be verified against a hostname SAN, so an
                // explicit `sni_hostname` is still mandatory there. For
                // hostname upstreams the host itself IS the verifiable
                // identity — UpstreamManager falls back to
                // `upstream.host` as the effective SNI, so leaving
                // sni_hostname empty is safe and ergonomic for the
                // common "hostname upstream + TLS + verify_peer" shape.
                if (u.tls.verify_peer && u.tls.sni_hostname.empty()) {
                    if (NET_DNS_NAMESPACE::DnsResolver::IsIpLiteral(u.host)) {
                        throw std::invalid_argument(
                            idx + " ('" + u.name +
                            "'): tls.sni_hostname is required when "
                            "verify_peer is true and host is an IP "
                            "literal — certificate CN/SAN cannot be "
                            "verified against an IP address. Set "
                            "sni_hostname to the expected hostname for "
                            "cert validation.");
                    }
                    // Hostname host + verify_peer=true + empty sni: accept.
                    // Effective SNI falls back to upstream.host (§5.10).
                }
                // CA file validation — only when TLS + verify_peer is enabled.
                // When verify_peer=false, the runtime skips CA loading, so a
                // stale ca_file path should not block startup/reload.
                if (u.tls.verify_peer && !u.tls.ca_file.empty()) {
                    struct stat st{};
                    if (stat(u.tls.ca_file.c_str(), &st) != 0) {
                        if (errno == EACCES) {
                            // Can't traverse path — skip check, runtime handles it
                        } else {
                            throw std::invalid_argument(
                                idx + " ('" + u.name +
                                "'): tls.ca_file not found: '" + u.tls.ca_file +
                                "' (" + std::strerror(errno) + ")");
                        }
                    } else if (!S_ISREG(st.st_mode)) {
                        throw std::invalid_argument(
                            idx + " ('" + u.name +
                            "'): tls.ca_file is not a regular file: '" +
                            u.tls.ca_file + "'");
                    }
                }
            }  // if (u.tls.enabled)
        }
    }

    // Rate limit validation — fully extracted into a shared helper so
    // the hot-reload path enforces the same ranges (§6.4 invariant).
    ValidateRateLimitHotReloadable(config);

    // -------------------------------------------------------------------
    // Auth validation.
    //
    // Scope: defensive input validation on the parsed auth config. Hard-
    // reject conditions that cannot safely be live-applied later by
    // AuthManager — e.g. HS256 which has no symmetric-secret provisioning
    // surface in v1, or alg `none` which would constitute an
    // authentication bypass if silently accepted. Validator runs once at
    // startup (via ConfigLoader::Validate) and whenever reload wiring
    // gets added — the runtime code downstream can then trust the parsed
    // shape.
    // -------------------------------------------------------------------
    {
        // Collect upstream names to validate `issuer.upstream` references.
        std::unordered_set<std::string> upstream_names;
        for (const auto& u : config.upstreams) upstream_names.insert(u.name);

        // Issuer validation.
        for (const auto& [name, ic] : config.auth.issuers) {
            const std::string ctx = "auth.issuers." + name;
            if (name.empty()) {
                throw std::invalid_argument(
                    "auth.issuers key must be a non-empty string");
            }
            if (ic.issuer_url.empty()) {
                throw std::invalid_argument(ctx + ".issuer_url is required");
            }
            // TLS-mandatory to IdP. Plaintext rejected.
            // Case-insensitive scheme per RFC 3986 §3.1.
            if (!AUTH_NAMESPACE::HasHttpsScheme(ic.issuer_url)) {
                throw std::invalid_argument(
                    ctx + ".issuer_url must start with https:// (plaintext "
                    "IdP traffic is rejected for security)");
            }
            // Mode whitelist. `auto` mode is not supported.
            if (ic.mode != AUTH_NAMESPACE::kModeJwt &&
                ic.mode != AUTH_NAMESPACE::kModeIntrospection) {
                throw std::invalid_argument(
                    ctx + ".mode must be one of: \"jwt\", \"introspection\"");
            }
            // Algorithm allowlist — reject HS*/none/PS*/unknown.
            // HS* requires symmetric-secret provisioning (deferred, spec §15).
            for (const auto& a : ic.algorithms) {
                if (!AUTH_NAMESPACE::IsSupportedJwsAlg(a)) {
                    throw std::invalid_argument(
                        ctx + ".algorithms contains unsupported value '" + a +
                        "' (v1 supports only RS256/RS384/RS512/ES256/ES384; "
                        "HS*/none/PS*/auto are deferred)");
                }
            }
            // Referenced upstream is mandatory — JWKS refresh, OIDC
            // discovery, and RFC 7662 introspection all route through
            // UpstreamManager. Reject at config load so the misconfig
            // surfaces here instead of at first request.
            //
            // This is a STRUCTURAL check (is the field set at all?) and so
            // fires unconditionally — independent of the cross-reference
            // check below.
            if (ic.upstream.empty()) {
                throw std::invalid_argument(
                    ctx + ".upstream is required — each issuer must bind "
                    "to an existing UpstreamHostPool so JWKS / discovery / "
                    "introspection traffic has a configured outbound path "
                    "(declare the IdP as an entry in `upstreams[]`, then "
                    "set `auth.issuers." + name + ".upstream` to its name)");
            }

            // Cross-reference check: does the named upstream actually
            // exist in this config?
            //
            // Reload-safe: HttpServer::Reload calls ConfigLoader::Validate
            // on a copy whose upstreams[] has been deliberately stripped
            // (see server/http_server.cc:3601 —
            // `validation_copy.upstreams.clear()`) because upstream topology
            // is restart-only and the reload path intentionally re-validates
            // only the live-reloadable bits. The caller signals that
            // context explicitly via `reload_copy=true`; we skip the
            // topology cross-ref in that context.
            //
            // Startup path (`reload_copy=false`, the default) runs the
            // check ALWAYS — including when upstreams[] is genuinely
            // empty. An empty upstreams[] is a legitimate startup shape
            // (programmatic-only deployment), and in that case an
            // issuer.upstream reference still needs to fail loudly
            // because no pool exists to host the IdP traffic. Earlier
            // iterations of this check used `upstream_names.empty()` as
            // an implicit reload sentinel, but that overload let genuine
            // startup typos slip through for programmatic-only configs;
            // the explicit flag fixes that without re-breaking reload.
            //
            // (The structural "upstream must be non-empty" check above
            // still fires regardless of `reload_copy` — it catches
            // configs that were outright missing the field, which is a
            // schema error independent of topology context.)
            if (!reload_copy &&
                upstream_names.count(ic.upstream) == 0) {
                throw std::invalid_argument(
                    ctx + ".upstream references unknown upstream '" +
                    ic.upstream + "' — define it under `upstreams[]` first");
            }
            // Basic range checks.
            if (ic.leeway_sec < 0) {
                throw std::invalid_argument(ctx + ".leeway_sec must be >= 0");
            }
            if (ic.jwks_cache_sec <= 0) {
                throw std::invalid_argument(ctx + ".jwks_cache_sec must be > 0");
            }

            // Mode-specific required fields.
            // jwt mode requires at least one algorithm and a key source —
            // either OIDC discovery OR a static jwks_uri.
            // introspection mode requires the endpoint (the POST target).
            if (ic.mode == "jwt") {
                if (ic.algorithms.empty()) {
                    throw std::invalid_argument(
                        ctx + ".algorithms must contain at least one entry "
                        "for mode=\"jwt\" (supported: RS256/RS384/RS512/"
                        "ES256/ES384)");
                }
                if (!ic.discovery && ic.jwks_uri.empty()) {
                    throw std::invalid_argument(
                        ctx + ": mode=\"jwt\" with discovery=false requires "
                        "a non-empty jwks_uri (static JWKS location)");
                }
            } else if (ic.mode == AUTH_NAMESPACE::kModeIntrospection) {
                ValidateIntrospectionFields(ic.introspection, ctx,
                                             ic.discovery);
            }

            // TLS-mandatory on actual outbound IdP endpoints, not just on
            // issuer_url. The issuer_url
            // check above protects discovery; these checks protect the two
            // other URLs that carry security-sensitive data:
            //
            //   - jwks_uri (static, used when discovery=false): a plaintext
            //     JWKS lets a network attacker substitute their own public
            //     keys, which would cause our verifier to accept tokens
            //     they signed → token forgery.
            //   - introspection.endpoint: a plaintext POST exposes both the
            //     bearer token (authentication credential) and our
            //     client_id / client_secret (the gateway's IdP credential)
            //     to anyone on the wire.
            //
            // Both checks are conditional — if the field is empty, mode
            // validation above has already either required it (and would
            // have thrown) or made it discovery-supplied (discovered URLs
            // are validated at fetch time). We only need to validate the
            // static value here.
            // Case-insensitive scheme per RFC 3986 §3.1.
            if (!ic.jwks_uri.empty() &&
                !AUTH_NAMESPACE::HasHttpsScheme(ic.jwks_uri)) {
                throw std::invalid_argument(
                    ctx + ".jwks_uri must start with https:// — plaintext "
                    "JWKS allows MITM key substitution and would compromise "
                    "token verification");
            }
            if (!ic.introspection.endpoint.empty() &&
                !AUTH_NAMESPACE::HasHttpsScheme(ic.introspection.endpoint)) {
                throw std::invalid_argument(
                    ctx + ".introspection.endpoint must start with https:// "
                    "— plaintext introspection would leak bearer tokens and "
                    "client credentials over the wire");
            }

            // TLS-on-upstream check for introspection-mode issuers.
            // UpstreamHttpClient routes the POST through the named
            // upstream pool — which is what actually decides whether the
            // socket is plaintext or TLS — NOT the URL scheme of
            // `introspection.endpoint`. An https://-prefixed endpoint
            // bound to a tls.enabled=false pool would silently send
            // bearer tokens AND the gateway's client_secret in cleartext.
            //
            // Loopback exception: 127.0.0.0/8, ::1, and the literal
            // string "localhost" are exempt because an attacker on the
            // wire cannot reach a loopback-only socket; the threat model
            // requires network access. This mirrors the broadly-accepted
            // browser HTTPS-only-with-localhost-exemption pattern (W3C
            // Secure Contexts §3.1) and lets in-process test fixtures
            // (mock IdP on 127.0.0.1) keep running plaintext while
            // production (non-loopback) deployments still get the hard
            // reject. A WARN log surfaces the exempted misconfig so an
            // operator who unintentionally lands here sees it.
            if (ic.mode == AUTH_NAMESPACE::kModeIntrospection &&
                !reload_copy && !ic.upstream.empty()) {
                for (const auto& u : config.upstreams) {
                    if (u.name != ic.upstream) continue;
                    if (u.tls.enabled) break;
                    // 127.0.0.0/8 must be tested against an actual IPv4
                    // literal — a hostname like "127.example.com" passes
                    // a naive prefix check but DNS resolves it off-host,
                    // which would route the bearer-token + client_secret
                    // POST through plaintext to a public IP. IsIpLiteral
                    // rejects anything that isn't a valid IPv4/IPv6
                    // literal, and only IPv4 literals can carry the
                    // "127." first octet. The canonical "::1" string
                    // and the literal "localhost" are accepted by exact
                    // match (see docs/oauth2.md for the recognized-form
                    // list). Other loopback aliases ("0:0:0:0:0:0:0:1"
                    // uncompressed, "[::1]" bracketed, hostnames that
                    // happen to resolve to 127.0.0.1, etc.) are NOT
                    // exempted — operators must use canonical literals
                    // or supply a TLS upstream.
                    const bool is_ipv4_loopback =
                        NET_DNS_NAMESPACE::DnsResolver::IsIpLiteral(u.host) &&
                        u.host.size() > 4 &&
                        u.host.compare(0, 4, "127.") == 0;
                    const bool is_loopback =
                        is_ipv4_loopback ||
                        u.host == "::1" ||
                        u.host == "localhost";
                    if (is_loopback) {
                        logging::Get()->warn(
                            "{}.upstream='{}' has tls.enabled=false but host "
                            "is loopback ({}) — accepted under the loopback "
                            "exemption (test/local-dev only); production "
                            "introspection MUST use a TLS upstream",
                            ctx, ic.upstream, u.host);
                        break;
                    }
                    throw std::invalid_argument(
                        ctx + ".upstream='" + ic.upstream +
                        "' has tls.enabled=false — mode=\"introspection\" "
                        "MUST route through a TLS upstream because the "
                        "RFC 7662 POST carries the bearer token AND the "
                        "gateway's client_secret. Set `upstreams[].tls."
                        "enabled=true` on this pool, or move the IdP "
                        "to a different TLS upstream and update "
                        "auth.issuers." + name + ".upstream "
                        "(loopback hosts are exempt for test/local-dev only)");
                }
            }

            // Mode/endpoint mismatch — warn, not a hard-reject because
            // operators sometimes template both blocks and select mode
            // dynamically; emitting a warn ensures the unused field is
            // noticed without blocking deployment.
            if (ic.mode == "jwt" &&
                !ic.introspection.endpoint.empty()) {
                logging::Get()->warn(
                    "{}: mode=\"jwt\" but introspection.endpoint is set — "
                    "introspection config will be ignored", ctx);
            }
            if (ic.mode == AUTH_NAMESPACE::kModeIntrospection && !ic.jwks_uri.empty()) {
                logging::Get()->warn(
                    "{}: mode=\"introspection\" but jwks_uri is set — "
                    "JWKS config will be ignored", ctx);
            }
        }

        // Top-level policy structural validation (name uniqueness, on_
        // undetermined, issuer xref, enabled-shape). Delegated so the
        // SIGHUP path can run the same checks and hard-reject before
        // Commit publishes the snapshot.
        ValidateTopLevelPolicies(config);

        // Soft-warn on policies that mix multiple introspection-mode
        // issuers. The runtime probes only ONE issuer per request
        // (peeked-issuer match if the token is a JWT, else first ready
        // introspection issuer in the policy.issuers list). Tokens
        // owned by a NON-selected issuer are denied on that issuer's
        // active:false response — no live fan-out across the remaining
        // allowed issuers. The recommended shape is one introspection
        // issuer per policy; multi-tenant federation should split the
        // route into per-tenant policies. See docs/oauth2.md
        // "Multi-introspection-issuer policies" for the workaround.
        for (const auto& p : config.auth.policies) {
            int introspection_count = 0;
            for (const auto& iss_name : p.issuers) {
                auto it = config.auth.issuers.find(iss_name);
                if (it != config.auth.issuers.end() &&
                    it->second.mode == AUTH_NAMESPACE::kModeIntrospection) {
                    ++introspection_count;
                }
            }
            if (introspection_count > 1) {
                logging::Get()->warn(
                    "auth_policy_multi_introspection policy={} "
                    "issuer_count={} — only the FIRST ready introspection "
                    "issuer is probed on a cache miss; tokens issued by "
                    "any other issuer in the list will be denied (no live "
                    "fan-out). Split into per-tenant policies with a "
                    "single introspection issuer each.",
                    p.name, introspection_count);
            }
        }

        // applies_to on top-level `auth.policies[]` entries is consumed
        // ONLY by the literal-byte-prefix matcher (design §3.2). Values
        // like `/assets/*latest` or `/docs/:faq` are valid LITERAL URLs
        // — unlike inline `proxy.auth.route_prefix`, there's no second
        // matcher (route_trie) reinterpreting them, so no mismatch risk.
        // No ROUTE_TRIE::ParsePattern check here.

        // Inline proxy.auth structural validation. Exact-prefix
        // collision detection (across inline + top-level applies_to) is
        // delegated to ValidateAuthPrefixCollisions below — keeping it
        // separate lets the SIGHUP reload path call only the collision
        // check against the full new_config when its `Validate` runs on
        // a stripped-upstreams copy.
        for (const auto& u : config.upstreams) {
            const auto& p = u.proxy.auth;
            const std::string ctx = "upstreams['" + u.name + "'].proxy.auth";

            // ---- Structural validation: runs regardless of `enabled` ----
            //
            // Per the rollout plan, operators are EXPECTED
            // to pre-stage inline auth blocks with `enabled=false` while
            // request-time enforcement is being wired in follow-up PRs.
            // If we only validated when enabled=true, typos in the staged
            // configs (unknown issuer names, invalid on_undetermined
            // values) would silently slip through and only surface when
            // the operator flips enabled to true at deployment. That's a
            // bad operator experience and a hidden-correctness vector.
            //
            // The structural checks below have well-defined semantics for
            // ANY populated AuthPolicy and so are safe to run on disabled
            // blocks — they catch typos BEFORE deploy.
            if (p.on_undetermined != "deny" && p.on_undetermined != "allow") {
                throw std::invalid_argument(
                    ctx + ".on_undetermined must be \"deny\" or \"allow\" "
                    "(checked regardless of `enabled` so staged disabled "
                    "policies still get typo-rejection)");
            }
            for (const auto& issuer_name : p.issuers) {
                if (config.auth.issuers.count(issuer_name) == 0) {
                    throw std::invalid_argument(
                        ctx + ".issuers references unknown issuer '" +
                        issuer_name + "' (checked regardless of `enabled` "
                        "so staged disabled policies still get typo-rejection)");
                }
            }

            // route_prefix non-empty is required ONLY when the operator
            // has actually populated the inline auth block. A proxy with
            // a fully-default auth block (the operator never wrote
            // `proxy.auth: {...}`) shouldn't be required to have a
            // route_prefix — it might be a programmatic-only proxy. So
            // gate this specific check on whether ANY field of the block
            // was touched by the operator. Detection: any field differs
            // from the AuthPolicy default constructor.
            //
            // Includes p.enabled in the populated check because an
            // operator who writes `"auth": {"enabled": true}` literally
            // (even with no other fields) is signaling intent and should
            // still be told their proxy lacks a route_prefix. Same for
            // any other non-default field.
            const bool inline_auth_populated = (p != AUTH_NAMESPACE::AuthPolicy{});
            if (inline_auth_populated && u.proxy.route_prefix.empty()) {
                throw std::invalid_argument(
                    ctx + " has no route_prefix — inline auth requires a "
                    "non-empty proxy.route_prefix to derive applies_to");
            }

            // route_prefix must be a LITERAL byte prefix when inline auth
            // is populated. AUTH_NAMESPACE::FindPolicyForPath does literal-prefix
            // matching — it has no understanding of the
            // route_trie's :param / *splat syntax. A proxy with
            // `/api/:version/users/*path` routes real requests like
            // `/api/v1/users/123` via the trie just fine, but the AUTH
            // overlay would try to match the literal string
            // `/api/:version/users/*path` as a prefix of `/api/v1/...` and
            // never succeed. That would silently leave the proxy
            // unprotected as soon as enforcement lands.
            //
            // Reject patterned route_prefixes here and point operators at
            // the alternative: top-level auth.policies[] with applies_to
            // listing the literal prefix(es) the pattern expands through.
            // Reuse ParsePattern so the pattern-detection rules stay
            // consistent with how the route_trie itself interprets them.
            if (inline_auth_populated && !u.proxy.route_prefix.empty()) {
                std::vector<ROUTE_TRIE::Segment> segs;
                try {
                    segs = ROUTE_TRIE::ParsePattern(u.proxy.route_prefix);
                } catch (const std::exception& e) {
                    // ParsePattern may throw on malformed input. The
                    // proxy-routes pass already validates pattern syntax,
                    // so by the time we get here the string should parse.
                    // If it doesn't, surface it with auth context so the
                    // operator knows the auth check was the one that tripped.
                    throw std::invalid_argument(
                        ctx + ": route_prefix '" + u.proxy.route_prefix +
                        "' failed to parse as a route pattern: " + e.what());
                }
                for (const auto& s : segs) {
                    if (s.type != ROUTE_TRIE::NodeType::STATIC) {
                        throw std::invalid_argument(
                            ctx + ": inline auth requires a LITERAL prefix "
                            "in proxy.route_prefix (got '" +
                            u.proxy.route_prefix + "' which contains a " +
                            (s.type == ROUTE_TRIE::NodeType::PARAM
                                ? "':" + s.param_name + "' param"
                                : "'*" + s.param_name + "' catch-all") +
                            " segment). The auth matcher does byte-prefix "
                            "matching only. If you need "
                            "to protect a patterned route, use top-level "
                            "auth.policies[] with applies_to listing the "
                            "literal prefix(es) the pattern expands through "
                            "(e.g. ['/api/']).");
                    }
                }
            }

        }
        // Exact-prefix collision detection (inline ↔ top-level + within
        // each set). Single call covers all four collision shapes per
        // spec §3.2 / §5.2; same helper is invoked by HttpServer::Reload
        // on the SIGHUP path so the strict reload gate is symmetric.
        ValidateAuthPrefixCollisions(config);

        // Forward-header structural validation (reserved / tchar /
        // collision). Delegated so the SIGHUP path can call the same
        // helper and reject before Commit publishes the snapshot.
        ValidateAuthForward(config);

        // Auth enforcement gate. Checks catch two mis-configuration shapes:
        //
        //   1. `auth.enabled=true` with no `issuers` — impossible to
        //      verify ANY token. Reject with a clear message.
        //   2. `proxy.auth.enabled=true` whose `issuers` list contains a
        //      name absent from top-level `auth.issuers` — the policy is
        //      unattachable. The issuer cross-ref already fires earlier
        //      in this function; this is a belt-and-suspenders check
        //      for the per-proxy flag specifically.
        //
        // Schema with enabled=false + issuers populated remains a valid
        // "preparing for reload" shape — operators can deploy config
        // without enforcement active, then flip on with SIGHUP.
        if (config.auth.enabled && config.auth.issuers.empty()) {
            throw std::invalid_argument(
                "auth.enabled=true rejected: auth.issuers is empty — a "
                "gateway-wide auth gate with no issuers is unverifiable. "
                "Populate auth.issuers[...] before enabling, or leave "
                "auth.enabled=false.");
        }
        for (const auto& u : config.upstreams) {
            if (!u.proxy.auth.enabled) continue;
            if (u.proxy.auth.issuers.empty()) {
                throw std::invalid_argument(
                    "upstreams['" + u.name +
                    "'].proxy.auth.enabled=true rejected: issuers list "
                    "is empty — an inline proxy auth gate needs at least "
                    "one configured issuer from auth.issuers.");
            }
        }
    }

    // Observability schema. Both live + restart subsets run at startup;
    // the reload path runs only the live subset (ValidateObservabilityLive).
    // Startup honours `enabled=false` and skips the live-field range
    // checks (force_validate=false); the reload caller above forces
    // them on so a SIGHUP can't smuggle invalid live values through
    // staged enabled=false.
    ValidateObservabilityLive(config, /*force_validate=*/false);
    ValidateObservabilityRestart(config, reload_copy);
}

void ConfigLoader::ValidateAuthForward(const ServerConfig& config) {
    std::unordered_set<std::string> output_headers;
    auto add_header = [&output_headers](const std::string& name,
                                         const std::string& which) {
        if (name.empty()) return;
        // Validate the ORIGINAL case-preserved name against RFC 7230
        // §3.2.6 tchar. An invalid name would pass through
        // HttpRequestSerializer verbatim and produce malformed HTTP on
        // every forwarded request. Check first — a malformed name CAN'T
        // meaningfully be reserved or non-reserved, so field-name
        // validity is more fundamental than the reserved/duplicate
        // checks below.
        if (!IsValidHttpFieldName(name)) {
            throw std::invalid_argument(
                "auth.forward." + which + " '" + name +
                "' contains characters not valid in an HTTP field "
                "name (RFC 7230 §3.2.6 `token`: A-Z a-z 0-9 and "
                "!#$%&'*+-.^_`|~). Spaces, slashes, colons, and "
                "other punctuation are forbidden.");
        }
        std::string lower;
        lower.reserve(name.size());
        for (char c : name) {
            lower.push_back(static_cast<char>(
                std::tolower(static_cast<unsigned char>(c))));
        }
        // Reserved-name check FIRST (security): hop-by-hop / pseudo /
        // framing-critical / Authorization / gateway-owned names would
        // corrupt or spoof the forwarded request. See
        // IsReservedAuthForwardHeader for the full categorization.
        // Reject before the duplicate check so the operator sees the
        // more-actionable error.
        if (IsReservedAuthForwardHeader(lower)) {
            throw std::invalid_argument(
                "auth.forward." + which + " '" + name +
                "' is a reserved/hop-by-hop/pseudo/framing header "
                "name and must not be used as an auth-forward output "
                "(would corrupt or spoof the upstream request); pick "
                "an X-prefixed name like 'X-Auth-Subject' instead");
        }
        if (!output_headers.insert(lower).second) {
            throw std::invalid_argument(
                "auth.forward." + which + " '" + name +
                "' collides with another output header name "
                "(case-insensitive)");
        }
    };
    add_header(config.auth.forward.subject_header, "subject_header");
    add_header(config.auth.forward.issuer_header, "issuer_header");
    add_header(config.auth.forward.scopes_header, "scopes_header");
    add_header(config.auth.forward.raw_jwt_header, "raw_jwt_header");
    for (const auto& [claim, header] :
         config.auth.forward.claims_to_headers) {
        add_header(header, "claims_to_headers[" + claim + "]");
    }
}

void ConfigLoader::ValidateTopLevelPolicies(const ServerConfig& config) {
    std::unordered_set<std::string> top_level_policy_names;
    top_level_policy_names.reserve(config.auth.policies.size());
    for (size_t i = 0; i < config.auth.policies.size(); ++i) {
        const auto& p = config.auth.policies[i];
        const std::string ctx =
            "auth.policies[" + std::to_string(i) + "]";
        bool name_blank = p.name.empty();
        if (!name_blank) {
            name_blank = true;
            for (char c : p.name) {
                if (!std::isspace(static_cast<unsigned char>(c))) {
                    name_blank = false;
                    break;
                }
            }
        }
        if (name_blank) {
            throw std::invalid_argument(
                ctx + ".name is required for top-level policies "
                "(inline proxy.auth policies inherit identity from "
                "their parent upstream; top-level entries have none "
                "and operator-visible logs/metrics need a stable "
                "identifier — array index is unstable across edits)");
        }
        if (!top_level_policy_names.insert(p.name).second) {
            throw std::invalid_argument(
                ctx + ".name '" + p.name + "' is duplicated by another "
                "top-level policy. Top-level policy names MUST be "
                "unique — the reload merge uses `name` as identity, "
                "so a collision would silently bind two live policies "
                "to the same staged entry on the next SIGHUP.");
        }
        if (p.on_undetermined != "deny" && p.on_undetermined != "allow") {
            throw std::invalid_argument(
                ctx + ".on_undetermined must be \"deny\" or \"allow\"");
        }
        for (const auto& issuer_name : p.issuers) {
            if (config.auth.issuers.count(issuer_name) == 0) {
                throw std::invalid_argument(
                    ctx + ".issuers references unknown issuer '" +
                    issuer_name + "'");
            }
        }
        if (p.enabled && p.issuers.empty()) {
            const std::string policy_owner =
                p.name.empty()
                    ? ctx
                    : ("auth.policies['" + p.name + "']");
            throw std::invalid_argument(
                policy_owner + ".enabled=true rejected: issuers list is "
                "empty — a top-level auth policy gate needs at least one "
                "configured issuer from auth.issuers. Populate "
                "issuers[...] before enabling, or set enabled=false "
                "until the issuer list is ready.");
        }
        if (p.enabled && p.applies_to.empty()) {
            throw std::invalid_argument(
                ctx + " is enabled but has no applies_to prefixes — "
                "the policy would never match any path. Add at least "
                "one prefix to applies_to, or set enabled=false until "
                "the prefix list is ready.");
        }
    }
}

void ConfigLoader::ValidateAuthPrefixCollisions(
    const ServerConfig& config,
    const std::unordered_set<std::string>& live_upstream_names) {
    // Unified prefix → owner map. Catches every collision shape per
    // spec §3.2 / §5.2: inline-vs-inline, inline-vs-top-level, top-level-
    // vs-top-level, and a top-level policy listing the same prefix twice
    // in its own applies_to. Disabled policies don't participate (they
    // don't drive the runtime matcher).
    std::unordered_map<std::string, std::string> all_prefixes;

    const bool scope_to_live = !live_upstream_names.empty();
    for (const auto& u : config.upstreams) {
        const auto& p = u.proxy.auth;
        if (!p.enabled) continue;
        // Reload path: staged inline prefixes on not-yet-live upstreams
        // are deferred to restart by ValidateProxyAuth + applied-policy
        // rebuild, so they must NOT drive collision rejection here.
        if (scope_to_live &&
            live_upstream_names.count(u.name) == 0) continue;
        const std::string owner =
            "inline proxy.auth on upstream '" + u.name + "'";
        auto ins = all_prefixes.emplace(u.proxy.route_prefix, owner);
        if (!ins.second) {
            throw std::invalid_argument(
                "auth policy prefix '" + u.proxy.route_prefix +
                "' declared by both " + ins.first->second + " and " +
                owner + " — exact-prefix collisions must be resolved at "
                "config time");
        }
    }
    for (size_t i = 0; i < config.auth.policies.size(); ++i) {
        const auto& p = config.auth.policies[i];
        if (!p.enabled) continue;
        const std::string policy_owner =
            p.name.empty()
                ? ("auth.policies[" + std::to_string(i) + "]")
                : ("auth.policies['" + p.name + "']");
        for (const auto& pref : p.applies_to) {
            auto ins = all_prefixes.emplace(pref, policy_owner);
            if (!ins.second) {
                throw std::invalid_argument(
                    "auth policy prefix '" + pref + "' declared by both " +
                    ins.first->second + " and " + policy_owner +
                    " — exact-prefix collisions must be resolved at "
                    "config time");
            }
        }
    }
}

void ConfigLoader::ValidateProxyAuth(
    const ServerConfig& config,
    const std::unordered_set<std::string>& live_upstream_names,
    std::optional<std::unordered_set<std::string>> live_issuer_names) {
    // Same per-upstream checks that Validate() runs inline, extracted so
    // the reload path can invoke them against the REAL upstreams[] list
    // even when Validate() is called on a stripped validation_copy.
    // See config_loader.h docstring for the full motivation, including
    // why per-upstream checks are scoped to `live_upstream_names`.

    // Issuer upstream cross-reference — Validate() normally handles this
    // in its main issuer loop, but its reload-path call (reload_copy=true
    // on a stripped validation_copy) SKIPS the cross-ref because
    // `upstream_names` is empty. That leaves staged issuer typos
    // slipping through reload and only surfacing at the next restart's
    // full Validate(). Run the check here on the REAL upstreams so the
    // reload path is enforcement-symmetric with startup. Startup still
    // runs this check via the in-Validate path (no double-check — the
    // full Validate doesn't call ValidateProxyAuth internally).
    {
        std::unordered_set<std::string> upstream_names;
        upstream_names.reserve(config.upstreams.size());
        for (const auto& u : config.upstreams) {
            upstream_names.insert(u.name);
        }
        // Scope semantics:
        //   * nullopt  → startup: check every staged issuer.
        //   * present  → reload: scope to the set. An empty set means
        //                "reload with no live auth runtime" — no staged
        //                auth can land live this cycle, so skip every
        //                issuer.upstream xref. Rejecting here would
        //                abort an otherwise-safe reload on a server
        //                that booted with empty auth and is now staging
        //                a new issuer (restart-required, but the reload
        //                itself might carry unrelated live-safe edits
        //                like rate-limit or log-level tuning).
        const bool skip_all_issuer_xrefs =
            live_issuer_names.has_value() && live_issuer_names->empty();
        for (const auto& [name, ic] : config.auth.issuers) {
            if (skip_all_issuer_xrefs) continue;
            if (live_issuer_names.has_value() &&
                live_issuer_names->count(name) == 0) {
                // On the reload path with some live issuers present,
                // skip staged-only issuers: they're restart-only
                // topology and AuthManager::Reload will reject the
                // delta anyway — validating their `upstream` field
                // would abort live-safe edits shipped alongside the
                // staged issuer add.
                continue;
            }
            if (ic.upstream.empty()) {
                // Structural "must be non-empty" check — identical to the
                // one in Validate(). Duplicated because structural checks
                // must fire in BOTH entry points.
                throw std::invalid_argument(
                    "auth.issuers." + name + ".upstream is required — each "
                    "issuer must bind to an existing UpstreamHostPool so "
                    "JWKS / discovery / introspection traffic has a "
                    "configured outbound path");
            }
            if (upstream_names.count(ic.upstream) == 0) {
                throw std::invalid_argument(
                    "auth.issuers." + name + ".upstream references "
                    "unknown upstream '" + ic.upstream + "' — define it "
                    "under `upstreams[]` first");
            }
        }
    }
    for (const auto& u : config.upstreams) {
        // Skip non-live (new / restart-only) upstreams. The reload path
        // passes the post-Start snapshot of running upstream names; new
        // entries in the reloaded file aren't applied until restart, so
        // failing the strict reload gate on their inline auth would
        // block live-safe edits in the same file (e.g. a rate_limit
        // tweak alongside a staged new proxy with auth.enabled=true).
        // The startup path's in-Validate inline-auth loop catches new
        // entries normally because startup HAS no live-vs-staged
        // distinction.
        if (live_upstream_names.count(u.name) == 0) continue;

        const auto& p = u.proxy.auth;
        const std::string ctx = "upstreams['" + u.name + "'].proxy.auth";

        if (p.on_undetermined != "deny" && p.on_undetermined != "allow") {
            throw std::invalid_argument(
                ctx + ".on_undetermined must be \"deny\" or \"allow\" "
                "(checked regardless of `enabled` so staged disabled "
                "policies still get typo-rejection)");
        }
        for (const auto& issuer_name : p.issuers) {
            if (config.auth.issuers.count(issuer_name) == 0) {
                throw std::invalid_argument(
                    ctx + ".issuers references unknown issuer '" +
                    issuer_name + "' (checked regardless of `enabled` "
                    "so staged disabled policies still get typo-rejection)");
            }
        }

        // route_prefix non-empty is required ONLY when the operator has
        // actually populated the inline auth block. See the parallel
        // in-Validate comment for the rationale (programmatic-only
        // proxies with no auth block skip this check).
        const bool inline_auth_populated = (p != AUTH_NAMESPACE::AuthPolicy{});
        if (inline_auth_populated && u.proxy.route_prefix.empty()) {
            throw std::invalid_argument(
                ctx + " has no route_prefix — inline auth requires a "
                "non-empty proxy.route_prefix to derive applies_to");
        }

        // route_prefix must be a LITERAL byte prefix — patterns never
        // match because route_trie patterns + auth matcher (literal)
        // disagree. See the parallel in-Validate comment for full
        // rationale and the alternative operator guidance.
        if (inline_auth_populated && !u.proxy.route_prefix.empty()) {
            std::vector<ROUTE_TRIE::Segment> segs;
            try {
                segs = ROUTE_TRIE::ParsePattern(u.proxy.route_prefix);
            } catch (const std::exception& e) {
                throw std::invalid_argument(
                    ctx + ": route_prefix '" + u.proxy.route_prefix +
                    "' failed to parse as a route pattern: " + e.what());
            }
            for (const auto& s : segs) {
                if (s.type != ROUTE_TRIE::NodeType::STATIC) {
                    throw std::invalid_argument(
                        ctx + ": inline auth requires a LITERAL prefix "
                        "in proxy.route_prefix (got '" +
                        u.proxy.route_prefix + "' which contains a " +
                        (s.type == ROUTE_TRIE::NodeType::PARAM
                            ? "':" + s.param_name + "' param"
                            : "'*" + s.param_name + "' catch-all") +
                        " segment). The auth matcher does byte-prefix "
                        "matching only. If you need "
                        "to protect a patterned route, use top-level "
                        "auth.policies[] with applies_to listing the "
                        "literal prefix(es) the pattern expands through "
                        "(e.g. ['/api/']).");
                }
            }
        }

        // Per-proxy gate: reject "enabled with nothing to do" configs.
        // Parallel check to the top-level Validate gate (enabled + empty
        // issuers). Message wording is distinct so operators can tell which
        // entry point fired.
        if (p.enabled && p.issuers.empty()) {
            throw std::invalid_argument(
                "upstreams['" + u.name +
                "'].proxy.auth.enabled=true rejected: issuers list is "
                "empty — an inline proxy auth gate needs at least one "
                "configured issuer from auth.issuers.");
        }
    }
}

ServerConfig ConfigLoader::Default() {
    return ServerConfig{};
}

std::string ConfigLoader::ToJson(const ServerConfig& config) {
    nlohmann::json j;
    j["bind_host"]          = config.bind_host;
    j["bind_port"]          = config.bind_port;
    j["max_connections"]    = config.max_connections;
    j["idle_timeout_sec"]   = config.idle_timeout_sec;
    j["worker_threads"]     = config.worker_threads;
    j["max_header_size"]    = config.max_header_size;
    j["max_body_size"]      = config.max_body_size;
    j["max_ws_message_size"]= config.max_ws_message_size;
    j["request_timeout_sec"]= config.request_timeout_sec;
    j["shutdown_drain_timeout_sec"] = config.shutdown_drain_timeout_sec;
    j["tls"]["enabled"]     = config.tls.enabled;
    j["tls"]["cert_file"]   = config.tls.cert_file;
    j["tls"]["key_file"]    = config.tls.key_file;
    j["tls"]["min_version"] = config.tls.min_version;
    j["log"]["level"]       = config.log.level;
    j["log"]["file"]        = config.log.file;
    j["log"]["max_file_size"] = config.log.max_file_size;
    j["log"]["max_files"]   = config.log.max_files;
    j["http2"]["enabled"]                = config.http2.enabled;
    j["http2"]["max_concurrent_streams"] = config.http2.max_concurrent_streams;
    j["http2"]["initial_window_size"]    = config.http2.initial_window_size;
    j["http2"]["max_frame_size"]         = config.http2.max_frame_size;
    j["http2"]["max_header_list_size"]   = config.http2.max_header_list_size;
    j["http2"]["enable_push"]            = config.http2.enable_push;
    {
        nlohmann::json sj;
        sj["high_water_bytes"] = config.http2.streaming.high_water_bytes;
        sj["low_water_bytes"]  = config.http2.streaming.low_water_bytes;
        sj["window_update_bytes"] = config.http2.streaming.window_update_bytes;
        j["http2"]["streaming"] = sj;
    }
    {
        nlohmann::json sj;
        sj["high_water_bytes"] = config.http1.streaming.high_water_bytes;
        sj["low_water_bytes"]  = config.http1.streaming.low_water_bytes;
        j["http1"]["streaming"] = sj;
    }

    j["upstreams"] = nlohmann::json::array();
    for (const auto& u : config.upstreams) {
        nlohmann::json uj;
        uj["name"] = u.name;
        uj["host"] = u.host;
        uj["port"] = u.port;
        uj["tls"]["enabled"]      = u.tls.enabled;
        uj["tls"]["ca_file"]      = u.tls.ca_file;
        uj["tls"]["verify_peer"]  = u.tls.verify_peer;
        uj["tls"]["sni_hostname"] = u.tls.sni_hostname;
        uj["tls"]["min_version"]  = u.tls.min_version;
        uj["pool"]["max_connections"]      = u.pool.max_connections;
        uj["pool"]["max_idle_connections"] = u.pool.max_idle_connections;
        uj["pool"]["connect_timeout_ms"]   = u.pool.connect_timeout_ms;
        uj["pool"]["idle_timeout_sec"]     = u.pool.idle_timeout_sec;
        uj["pool"]["max_lifetime_sec"]     = u.pool.max_lifetime_sec;
        uj["pool"]["max_requests_per_conn"]= u.pool.max_requests_per_conn;
        // Always serialize proxy settings — an upstream may have non-default
        // proxy config (methods, retry, header_rewrite, timeout) even when
        // route_prefix is empty (exposed via programmatic Proxy() API).
        // Skipping this block on empty route_prefix would silently reset
        // those settings on a ToJson() / LoadFromString() round-trip.
        //
        // The gate also explicitly checks for an auth-only difference:
        // ProxyConfig::operator== INTENTIONALLY ignores the `auth` field
        // (live-reloadable per same-PR `AuthManager::Reload` discipline,
        // see DEVELOPMENT_RULES.md). Without the second clause, a proxy
        // that only customizes inline auth — exactly the staged config
        // shape operators are expected to write before request-time
        // enforcement is wired — would compare equal to the default and
        // get its entire proxy block (including `auth`) silently dropped
        // by ToJson(). Round-trip would lose the staged policy. Treat
        // any non-default auth as sufficient reason to serialize.
        if (u.proxy != ProxyConfig{} || u.proxy.auth != AUTH_NAMESPACE::AuthPolicy{}) {
            nlohmann::json pj;
            pj["buffering"] = u.proxy.buffering;
            pj["relay_buffer_limit_bytes"] = u.proxy.relay_buffer_limit_bytes;
            pj["auto_stream_content_length_threshold_bytes"] =
                u.proxy.auto_stream_content_length_threshold_bytes;
            pj["stream_idle_timeout_sec"] = u.proxy.stream_idle_timeout_sec;
            pj["stream_max_duration_sec"] = u.proxy.stream_max_duration_sec;
            pj["h10_streaming"] = u.proxy.h10_streaming;
            pj["forward_trailers"] = u.proxy.forward_trailers;
            pj["route_prefix"] = u.proxy.route_prefix;
            pj["strip_prefix"] = u.proxy.strip_prefix;
            pj["response_timeout_ms"] = u.proxy.response_timeout_ms;
            pj["protocol"] = u.proxy.protocol;
            pj["methods"] = u.proxy.methods;

            nlohmann::json hrj;
            hrj["set_x_forwarded_for"] = u.proxy.header_rewrite.set_x_forwarded_for;
            hrj["set_x_forwarded_proto"] = u.proxy.header_rewrite.set_x_forwarded_proto;
            hrj["set_via_header"] = u.proxy.header_rewrite.set_via_header;
            hrj["rewrite_host"] = u.proxy.header_rewrite.rewrite_host;
            pj["header_rewrite"] = hrj;

            nlohmann::json rj;
            rj["max_retries"] = u.proxy.retry.max_retries;
            rj["retry_on_connect_failure"] = u.proxy.retry.retry_on_connect_failure;
            rj["retry_on_5xx"] = u.proxy.retry.retry_on_5xx;
            rj["retry_on_timeout"] = u.proxy.retry.retry_on_timeout;
            rj["retry_on_disconnect"] = u.proxy.retry.retry_on_disconnect;
            rj["retry_non_idempotent"] = u.proxy.retry.retry_non_idempotent;
            rj["retry_on_grpc_unavailable"] = u.proxy.retry.retry_on_grpc_unavailable;
            pj["retry"] = rj;

            // gRPC-Web sub-config. Always serialized so a
            // disable→enable→disable round-trip preserves the field
            // and operators can read the live state from the dump.
            nlohmann::json gwj;
            gwj["enabled"] = u.proxy.grpc_web.enabled;
            pj["grpc_web"] = gwj;

            // Inline per-proxy auth policy. Only emitted when differs from
            // default — same shape as the circuit_breaker block below —
            // because an empty/disabled stanza is the common case and
            // serializing it adds noise to every config dump.
            if (u.proxy.auth != AUTH_NAMESPACE::AuthPolicy{}) {
                pj["auth"] = SerializeAuthPolicy(u.proxy.auth);
            }

            uj["proxy"] = pj;
        }
        // Always serialize circuit_breaker — same rationale as proxy block.
        if (u.circuit_breaker != CircuitBreakerConfig{}) {
            nlohmann::json cbj;
            cbj["enabled"] = u.circuit_breaker.enabled;
            cbj["dry_run"] = u.circuit_breaker.dry_run;
            cbj["consecutive_failure_threshold"] =
                u.circuit_breaker.consecutive_failure_threshold;
            cbj["failure_rate_threshold"] =
                u.circuit_breaker.failure_rate_threshold;
            cbj["minimum_volume"] = u.circuit_breaker.minimum_volume;
            cbj["window_seconds"] = u.circuit_breaker.window_seconds;
            cbj["permitted_half_open_calls"] =
                u.circuit_breaker.permitted_half_open_calls;
            cbj["base_open_duration_ms"] =
                u.circuit_breaker.base_open_duration_ms;
            cbj["max_open_duration_ms"] =
                u.circuit_breaker.max_open_duration_ms;
            cbj["max_ejection_percent_per_host_set"] =
                u.circuit_breaker.max_ejection_percent_per_host_set;
            cbj["retry_budget_percent"] =
                u.circuit_breaker.retry_budget_percent;
            cbj["retry_budget_min_concurrency"] =
                u.circuit_breaker.retry_budget_min_concurrency;
            uj["circuit_breaker"] = cbj;
        }
        if (u.http2 != Http2UpstreamConfig{}) {
            nlohmann::json hj;
            hj["enabled"] = u.http2.enabled;
            hj["prefer"] = u.http2.prefer;
            hj["max_concurrent_streams_pref"] =
                u.http2.max_concurrent_streams_pref;
            hj["initial_window_size"] = u.http2.initial_window_size;
            hj["max_frame_size"] = u.http2.max_frame_size;
            hj["header_table_size"] = u.http2.header_table_size;
            hj["max_header_list_size"] = u.http2.max_header_list_size;
            hj["ping_idle_sec"] = u.http2.ping_idle_sec;
            hj["ping_timeout_sec"] = u.http2.ping_timeout_sec;
            hj["goaway_drain_timeout_sec"] = u.http2.goaway_drain_timeout_sec;
            hj["saturation_open_pct"] = u.http2.saturation_open_pct;
            hj["preconnect_watermark_pct"] = u.http2.preconnect_watermark_pct;
            // upstream.http2.streaming.* intentionally not serialized — see
            // matching note in the upstream-h2 parse block.
            uj["http2"] = hj;
        }
        uj["request_mode"] =
            (u.request_mode == http::RouteRequestMode::Streaming)
                ? "streaming" : "buffered";
        j["upstreams"].push_back(uj);
    }

    // Rate limit serialization
    {
        nlohmann::json rlj;
        rlj["enabled"] = config.rate_limit.enabled;
        rlj["dry_run"] = config.rate_limit.dry_run;
        rlj["status_code"] = config.rate_limit.status_code;
        rlj["include_headers"] = config.rate_limit.include_headers;
        rlj["zones"] = nlohmann::json::array();
        for (const auto& z : config.rate_limit.zones) {
            nlohmann::json zj;
            zj["name"] = z.name;
            zj["rate"] = z.rate;
            zj["capacity"] = z.capacity;
            zj["key_type"] = z.key_type;
            zj["max_entries"] = z.max_entries;
            zj["applies_to"] = z.applies_to;
            rlj["zones"].push_back(zj);
        }
        j["rate_limit"] = rlj;
    }

    // DNS section — always emitted so operators can see the effective
    // defaults in `--dump-config`-style tooling without parsing
    // dns_resolver.h. The one-line forms keep the JSON compact.
    {
        nlohmann::json dj;
        dj["lookup_family"] =
            NET_DNS_NAMESPACE::LookupFamilyName(config.dns.lookup_family);
        dj["resolve_timeout_ms"]   = config.dns.resolve_timeout_ms;
        dj["overall_timeout_ms"]   = config.dns.overall_timeout_ms;
        dj["stale_on_error"]       = config.dns.stale_on_error;
        dj["resolver_max_inflight"] = config.dns.resolver_max_inflight;
        j["dns"] = dj;
    }

    // Auth top-level block serialization. Emitted whenever it differs
    // from defaults so a round-trip preserves operator intent.
    if (config.auth != AUTH_NAMESPACE::AuthConfig{}) {
        nlohmann::json aj;
        aj["enabled"] = config.auth.enabled;
        if (config.auth.debug_response_headers) {
            aj["debug_response_headers"] = true;
        }
        if (!config.auth.hmac_cache_key_env.empty()) {
            aj["hmac_cache_key_env"] = config.auth.hmac_cache_key_env;
        }
        if (!config.auth.issuers.empty()) {
            nlohmann::json ij = nlohmann::json::object();
            for (const auto& [name, ic] : config.auth.issuers) {
                nlohmann::json ijv;
                ijv["issuer_url"] = ic.issuer_url;
                ijv["discovery"] = ic.discovery;
                if (!ic.jwks_uri.empty()) ijv["jwks_uri"] = ic.jwks_uri;
                ijv["upstream"] = ic.upstream;
                ijv["mode"] = ic.mode;
                if (!ic.audiences.empty()) ijv["audiences"] = ic.audiences;
                ijv["algorithms"] = ic.algorithms;
                ijv["leeway_sec"] = ic.leeway_sec;
                ijv["jwks_cache_sec"] = ic.jwks_cache_sec;
                ijv["jwks_refresh_timeout_sec"] = ic.jwks_refresh_timeout_sec;
                ijv["discovery_retry_sec"] = ic.discovery_retry_sec;
                if (!ic.required_claims.empty()) {
                    ijv["required_claims"] = ic.required_claims;
                }
                if (ic.introspection != AUTH_NAMESPACE::IntrospectionConfig{}) {
                    nlohmann::json inj;
                    inj["endpoint"] = ic.introspection.endpoint;
                    inj["client_id"] = ic.introspection.client_id;
                    inj["client_secret_env"] =
                        ic.introspection.client_secret_env;
                    inj["auth_style"] = ic.introspection.auth_style;
                    inj["timeout_sec"] = ic.introspection.timeout_sec;
                    inj["cache_sec"] = ic.introspection.cache_sec;
                    inj["negative_cache_sec"] =
                        ic.introspection.negative_cache_sec;
                    inj["stale_grace_sec"] =
                        ic.introspection.stale_grace_sec;
                    inj["max_entries"] = ic.introspection.max_entries;
                    inj["shards"] = ic.introspection.shards;
                    ijv["introspection"] = inj;
                }
                ij[name] = ijv;
            }
            aj["issuers"] = ij;
        }
        if (!config.auth.policies.empty()) {
            nlohmann::json pj = nlohmann::json::array();
            for (const auto& p : config.auth.policies) {
                pj.push_back(SerializeAuthPolicy(p));
            }
            aj["policies"] = pj;
        }
        if (config.auth.forward != AUTH_NAMESPACE::AuthForwardConfig{}) {
            nlohmann::json fj;
            fj["subject_header"] = config.auth.forward.subject_header;
            fj["issuer_header"] = config.auth.forward.issuer_header;
            fj["scopes_header"] = config.auth.forward.scopes_header;
            fj["raw_jwt_header"] = config.auth.forward.raw_jwt_header;
            fj["strip_inbound_identity_headers"] =
                config.auth.forward.strip_inbound_identity_headers;
            fj["preserve_authorization"] =
                config.auth.forward.preserve_authorization;
            if (!config.auth.forward.claims_to_headers.empty()) {
                fj["claims_to_headers"] =
                    config.auth.forward.claims_to_headers;
            }
            aj["forward"] = fj;
        }
        j["auth"] = aj;
    }

    // Observability — round-trip support. Without this block,
    // ConfigLoader::ToJson(LoadFromString(...)) would silently strip
    // every operator-set observability field (exporters, sampler
    // routes, /metrics path, OTLP upstream, batch sizing, etc.).
    {
        auto sampler_name = [](OBSERVABILITY_NAMESPACE::SamplerType t) {
            switch (t) {
                case OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOn:
                    return "always_on";
                case OBSERVABILITY_NAMESPACE::SamplerType::AlwaysOff:
                    return "always_off";
                case OBSERVABILITY_NAMESPACE::SamplerType::TraceIdRatio:
                    return "trace_id_ratio";
                case OBSERVABILITY_NAMESPACE::SamplerType::ParentBased:
                default:
                    return "parent_based";
            }
        };
        const auto& oc = config.observability;
        nlohmann::json oj;
        oj["enabled"] = oc.enabled;

        nlohmann::json rj;
        rj["service_name"] = oc.resource.service_name;
        if (!oc.resource.service_version.empty())
            rj["service_version"] = oc.resource.service_version;
        if (!oc.resource.service_instance_id.empty())
            rj["service_instance_id"] = oc.resource.service_instance_id;
        oj["resource"] = rj;

        nlohmann::json tj;
        tj["enabled"]  = oc.traces.enabled;
        if (!oc.traces.exporter.empty())
            tj["exporter"] = oc.traces.exporter;

        nlohmann::json sj;
        sj["type"]  = sampler_name(oc.traces.sampler.type);
        sj["ratio"] = oc.traces.sampler.ratio;
        if (!oc.traces.sampler.routes.empty()) {
            nlohmann::json routes = nlohmann::json::array();
            for (const auto& r : oc.traces.sampler.routes) {
                nlohmann::json rj2;
                rj2["path"]    = r.path;
                rj2["sampler"] = sampler_name(r.sampler);
                rj2["ratio"]   = r.ratio;
                routes.push_back(std::move(rj2));
            }
            sj["routes"] = std::move(routes);
        }
        tj["sampler"] = sj;

        nlohmann::json otj;
        if (!oc.traces.otlp.upstream.empty())
            otj["upstream"] = oc.traces.otlp.upstream;
        if (!oc.traces.otlp.headers.empty())
            otj["headers"] = oc.traces.otlp.headers;
        otj["timeout_ms"] =
            static_cast<int64_t>(oc.traces.otlp.timeout_ms.count());
        tj["otlp"] = otj;

        nlohmann::json bj;
        bj["max_queue_size"]        = oc.traces.batch.max_queue_size;
        bj["max_export_batch_size"] = oc.traces.batch.max_export_batch_size;
        bj["schedule_delay_ms"]     =
            static_cast<int64_t>(oc.traces.batch.schedule_delay.count());
        nlohmann::json brj;
        brj["max_attempts"]    = oc.traces.batch.retries.max_attempts;
        brj["initial_backoff_ms"] =
            static_cast<int64_t>(oc.traces.batch.retries.initial_backoff.count());
        brj["max_backoff_ms"]  =
            static_cast<int64_t>(oc.traces.batch.retries.max_backoff.count());
        bj["retries"] = brj;
        tj["batch"] = bj;
        oj["traces"] = tj;

        nlohmann::json mj;
        mj["enabled"] = oc.metrics.enabled;
        if (!oc.metrics.exporter.empty())
            mj["exporter"] = oc.metrics.exporter;
        nlohmann::json mojo;
        if (!oc.metrics.otlp.upstream.empty())
            mojo["upstream"] = oc.metrics.otlp.upstream;
        if (!oc.metrics.otlp.headers.empty())
            mojo["headers"] = oc.metrics.otlp.headers;
        mojo["timeout_ms"] =
            static_cast<int64_t>(oc.metrics.otlp.timeout_ms.count());
        mj["otlp"] = mojo;

        // Reader knobs sit at metrics-level in the parser (not under
        // a "reader" sub-object). Serialize at the same path so a
        // Load → ToJson → Load round-trip preserves the operator's
        // export cadence.
        mj["export_interval_ms"] =
            static_cast<int64_t>(oc.metrics.reader.export_interval.count());
        mj["export_timeout_ms"]  =
            static_cast<int64_t>(oc.metrics.reader.export_timeout.count());

        nlohmann::json pj;
        pj["path"]                = oc.metrics.prometheus.path;
        pj["include_target_info"] = oc.metrics.prometheus.include_target_info;
        mj["prometheus"] = pj;

        if (!oc.metrics.histogram_buckets.empty()) {
            nlohmann::json hj = nlohmann::json::object();
            for (const auto& [name, buckets] : oc.metrics.histogram_buckets) {
                hj[name] = buckets;
            }
            mj["histogram_buckets"] = hj;
        }
        oj["metrics"] = mj;

        j["observability"] = oj;
    }

    return j.dump(4);
}
