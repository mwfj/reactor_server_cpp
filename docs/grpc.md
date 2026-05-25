# gRPC Proxying

Operator guide for forwarding gRPC traffic through the gateway. The gateway ships HTTP/2-native gRPC proxying with full Trailers-Only synthesis, `grpc-timeout` deadline enforcement, HTTP→gRPC status translation at every error surface, trailer-status retry with gRFC A6 pushback support, OpenTelemetry `rpc.*` attribute + metric emission, AND a per-route gRPC-Web bridge that translates HTTP/1.1 and HTTP/2 clients carrying `application/grpc-web[-text]` to the gRPC wire format (and back) so they reach existing gRPC upstreams without a separate sidecar proxy.

For the internal as-built reference see [`.claude/documents/features/GRPC_PROXYING.md`](../.claude/documents/features/GRPC_PROXYING.md); for the signed-off design see [`.claude/documents/design/GRPC_PROXYING_DESIGN.md`](../.claude/documents/design/GRPC_PROXYING_DESIGN.md).

## When does the gateway treat a request as gRPC?

Classification runs at HTTP/2 HEADERS-complete, after the route is matched. A request is treated as gRPC when ALL of the following are true:

1. **Transport is HTTP/2** — gRPC requires HTTP/2 per spec. HTTP/1.x is never classified as gRPC.
2. **Route protocol intent** matches one of:
   - `protocol: "grpc"` — force gRPC for this route, skip the content-type sniff.
   - `protocol: "auto"` (default) AND request `content-type` starts with `application/grpc` AND is NOT `application/grpc-web`.
   - `protocol: "rest"` — explicit opt-out. The request is never classified as gRPC even if it carries `application/grpc`.

Non-gRPC traffic on a `protocol: "auto"` route is unaffected — the same route can serve both REST and gRPC clients.

## Minimum viable config

```json
{
  "upstreams": [
    {
      "name": "grpc-backend",
      "host": "backend.internal",
      "port": 9090,
      "tls": { "enabled": true },
      "http2": {
        "enabled": true,
        "prefer": "always"
      },
      "proxy": {
        "route_prefix": "/users.UserService/",
        "strip_prefix": false,
        "protocol": "grpc",
        "response_timeout_ms": 30000
      }
    }
  ]
}
```

Key points:

- **`http2.prefer: "always"`** — gRPC upstreams must speak HTTP/2 on the wire. `auto` works if the backend reliably negotiates `h2` via ALPN; `always` is the safer default for known-gRPC backends.
- **`proxy.protocol: "grpc"`** — explicit intent. For multiplexed routes that serve both REST and gRPC, use `auto`.
- **`strip_prefix: false`** — gRPC paths are `/Service/Method` and the backend expects them verbatim. Stripping breaks routing.

To enable trailer-status retry (optional):

```json
"proxy": {
  "route_prefix": "/users.UserService/",
  "protocol": "grpc",
  "response_timeout_ms": 30000,
  "retry": {
    "max_retries": 2,
    "retry_on_grpc_unavailable": true
  }
}
```

## Per-route `proxy.protocol` field

| Value | Behaviour |
|-------|-----------|
| `"auto"` (default) | Auto-detect via HTTP/2 + `application/grpc` content-type sniff. Non-gRPC traffic passes through unchanged. |
| `"grpc"` | Force gRPC classification — every request on the route is treated as gRPC. Useful when you know the route only ever serves gRPC. |
| `"rest"` | Force REST classification — even `application/grpc` requests on this route bypass the gRPC pipeline. Useful for serving the gRPC content type in a non-gRPC context. |

The field is **restart-required**. A SIGHUP that changes `proxy.protocol` on an already-registered route surfaces a "restart required" warning; the live route keeps the original mode.

## What the gateway adds, strips, and synthesizes

### On the inbound request

- **`grpc-timeout` header**: parsed at classification. Valid → cached for deadline arming. Invalid (e.g. `"abc"`) → reject with Trailers-Only `INVALID_ARGUMENT`. Sub-millisecond (`"500u"`, `"100n"`) → reject pre-dispatch with Trailers-Only `DEADLINE_EXCEEDED` (the gateway cannot honor sub-ms deadlines, so it returns the client-requested status immediately without contacting the upstream).
- **Client-supplied `grpc-status`, `grpc-message`, `grpc-status-details-bin`**: unconditionally stripped. The request side never carries these — only response trailers do.

### On the outbound request

- **`te: trailers`**: always present on gRPC routes (forced via `client_te_trailers_ || is_grpc_`). Some gRPC backends use this as a proxy-compatibility marker.
- **`grpc-timeout`**: re-encoded on every dispatch attempt to reflect the remaining budget. The encoded value uses the finest unit whose count fits in the gRPC grammar's 8-digit cap (e.g. 30 s emits as `"30000m"` for ms; 100 000 000 ms emits as `"100000S"` for seconds). When the remaining budget reaches zero, the gateway short-circuits with `DEADLINE_EXCEEDED` instead of dispatching.

### On error responses (Trailers-Only synthesis)

A Trailers-Only response is a single HTTP/2 HEADERS frame with `END_STREAM` containing `:status 200`, `grpc-status: N`, and an optional `grpc-message`. The gateway emits one for every error visible to a gRPC client, on every path:

| Error source | Synthesizes to |
|--------------|----------------|
| Middleware deny (auth, rate-limit) | Mapped per HTTP→gRPC table (401 → `UNAUTHENTICATED`, 403 → `PERMISSION_DENIED`, 429 → `UNAVAILABLE`) |
| Route not found (404) | `UNIMPLEMENTED` |
| Method not allowed (405) | `UNIMPLEMENTED` |
| Body size limit exceeded (413) | `RESOURCE_EXHAUSTED` |
| Upstream connect failure | `UNAVAILABLE` |
| Upstream disconnect | `UNAVAILABLE` |
| Upstream 5xx (502/503/504) | `UNAVAILABLE` |
| Response deadline expiry | `DEADLINE_EXCEEDED` (enforced locally via `ArmGrpcDeadline` — distinct from generic `RESPONSE_TIMEOUT`) |
| Circuit breaker open | `UNAVAILABLE` |
| Retry budget exhausted | `UNAVAILABLE` |
| Internal gateway error (500, malformed `grpc-timeout`, etc.) | `INTERNAL` |

The mapping follows the canonical [http-grpc-status-mapping](https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md) table.

### On happy-path responses

- **Upstream's `grpc-status` / `grpc-message` / `*-bin` Custom-Metadata in trailers**: forwarded to the client unconditionally, overriding the operator's `forward_trailers` setting. gRPC clients depend on these trailers to know whether the call succeeded.
- **Upstream's `grpc-status` is captured for observability**: written to the per-request snapshot and emitted on both the inbound SERVER span and per-attempt CLIENT span (see [OTel emission](#opentelemetry-rpc-emission) below).

## Deadline behavior

gRPC routes use a dedicated deadline path (`ArmGrpcDeadline`) instead of the generic `ArmResponseTimeout`. The effective deadline at dispatch time is `min(client_grpc_timeout, route.response_timeout_ms)`:

| Client `grpc-timeout` | Route `response_timeout_ms` | Effective deadline | Expiry maps to |
|-----------------------|------------------------------|--------------------|----------------|
| absent | `30000` | 30 s | `DEADLINE_EXCEEDED` |
| `"5S"` | `30000` | 5 s | `DEADLINE_EXCEEDED` |
| `"60S"` | `30000` | 30 s | `DEADLINE_EXCEEDED` |
| `"500u"` (sub-ms) | any | rejected pre-dispatch | `DEADLINE_EXCEEDED` |
| absent | `0` (disabled) | no per-request deadline | (no expiry — the async safety cap applies) |
| `"5S"` | `0` (disabled) | 5 s | `DEADLINE_EXCEEDED` |

The send-phase stall protection (`h1_stall_budget_ms_` / `h2_stall_budget_ms_`) is separate and always enforced regardless of `is_grpc_` — that's the pre-submit "wedged upstream" guard, distinct from the response-wait deadline.

## Trailer-status retry

When `proxy.retry.retry_on_grpc_unavailable: true`, the gateway retries a request when the upstream responds with `grpc-status: UNAVAILABLE` in its trailers — even though the HTTP status is 200. This covers the common case where a gRPC backend sheds load by returning UNAVAILABLE instead of refusing the TCP connection.

### Requirements

- `proxy.protocol` must be `"grpc"` (forced classification) OR `"auto"` (per-request classification from `content-type: application/grpc`). The flag is a no-op on `"rest"` routes; the gateway warns at startup when set with `"rest"`.
- `proxy.retry.max_retries` must be ≥ 1.
- The upstream response must be a **Trailers-Only shape** — zero body bytes forwarded, headers seen but not committed. DATA-then-trailers responses with body bytes are not retried (the body was already forwarded to the client; retry would double-deliver).

### gRFC A6 pushback

The gateway reads `grpc-retry-pushback-ms` from the upstream's trailers:

| Trailer value | Effect |
|---------------|--------|
| Absent | Use the policy's jitter schedule (exponential with full jitter) |
| Non-negative integer (e.g. `"100"`) | Wait exactly N ms before the retry attempt |
| Negative integer or non-numeric | "Do not retry" — forward the upstream's UNAVAILABLE response verbatim |

### Retry budget

`retry_on_grpc_unavailable` shares the same `RetryBudget` as other retry conditions. A budget-exhausted denial forwards the upstream's UNAVAILABLE response verbatim (does NOT synthesize a new UNAVAILABLE) and counts as a circuit-breaker failure.

### Streaming requests

Streaming request bodies are not retried if any body bytes were written to the upstream. A streaming request where zero body bytes were sent (e.g. HEADERS-only at admission time) can still be retried.

## OpenTelemetry rpc.* emission

The gateway emits OTel attributes and metrics following the [RPC semantic conventions](https://opentelemetry.io/docs/specs/semconv/rpc/).

### Span attributes

Both the inbound SERVER span and per-attempt CLIENT span carry:

| Attribute | Type | Value |
|-----------|------|-------|
| `rpc.system.name` | string | `"grpc"` |
| `rpc.system` | string | `"grpc"` (legacy alias, dual-emitted) |
| `rpc.method` | string | Fully-qualified service/method: `"package.ServiceName/MethodName"` |
| `rpc.service` | string | Service component: `"package.ServiceName"` |
| `rpc.grpc.method` | string | Method component: `"MethodName"` |
| `rpc.response.status_code` | string | gRPC status name: `"OK"`, `"UNAVAILABLE"`, `"DEADLINE_EXCEEDED"`, … |
| `rpc.grpc.status_code` | int | Numeric gRPC status: 0, 14, 4, … |
| `error.type` | string | Canonical status name (uppercase per OTel RPC semconv): `"UNAVAILABLE"`, `"DEADLINE_EXCEEDED"`, …. **CLIENT spans**: emitted on every non-OK gRPC status. **SERVER spans**: emitted ONLY for the OTel SERVER-error restricted set (`UNKNOWN`, `DEADLINE_EXCEEDED`, `UNIMPLEMENTED`, `INTERNAL`, `UNAVAILABLE`, `DATA_LOSS`); application outcomes like `UNAUTHENTICATED` / `PERMISSION_DENIED` / `INVALID_ARGUMENT` are NOT server errors and carry no `error.type`. Pre-status failures (connect failure, deadline expiry pre-headers) on SERVER spans fall back to the canonical mapping of the HTTP-level error tag. |

`rpc.method` is absent when the `:path` was not a valid `/Service/Method` form (classifier did not populate it).
`rpc.response.status_code` and related fields are absent when the gateway terminates the request before receiving any upstream response (connect failure, deadline expiry pre-headers).

### Metrics

| Metric | Instrument | Labels | Emitted by |
|--------|-----------|--------|-----------|
| `rpc.server.call.duration` | Histogram (seconds) | `rpc.system.name`, `rpc.method`, `rpc.response.status_code`, `error.type` (conditional — see below) | `ObservabilityManager` at finalize (once per logical request) |
| `rpc.client.call.duration` | Histogram (seconds) | `rpc.system.name`, `rpc.method`, `rpc.response.status_code`, `error.type` (conditional — see below), `server.address` (required per OTel RPC semconv), `server.port` (conditional, omitted if not 1-65535) | `FinalizeAttemptSpan` (once per retry attempt) |

`error.type` follows OTel RPC semconv as a conditional label:

- **On non-OK gRPC status**: emitted with the canonical uppercase status name (matches `rpc.response.status_code`).
- **On pre-status failures** (call ended before a gRPC status was observed — connect failure, deadline expiry pre-headers, TLS handshake failure): `rpc.response.status_code` substitutes the `__missing__` sentinel; `error.type` is derived from the internal failure tag mapped through the canonical HTTP→gRPC table (e.g. `connect_failure` → `UNAVAILABLE`, `grpc_deadline_exceeded` → `DEADLINE_EXCEEDED`). This keeps dashboards joining on `error.type` consistent across observed-status and pre-status failure buckets.
- **On OK / success**: label is absent.

`rpc.method` label cardinality is capped at 100 values; overflow rewrites to `__overflow__`. `server.address` cardinality is bounded by upstream-host fan-out (typically a few dozen). The HTTP instrument `http.client.request.duration` continues to emit alongside `rpc.client.call.duration` so existing HTTP dashboards keep working.

## Circuit breaker classification

`RESULT_GRPC_DEADLINE_EXCEEDED` is distinct from `RESULT_RESPONSE_TIMEOUT` in the breaker's internal classification, but both fold into `FailureKind::RESPONSE_TIMEOUT` for breaker-state accounting. The dedicated code preserves the wire-level semantic (the client sees `DEADLINE_EXCEEDED`, not `UNAVAILABLE`) without distorting breaker metrics.

## What gRPC clients can rely on

- **Single Trailers-Only frame on errors** — every error path produces the wire shape gRPC clients expect: HEADERS with `END_STREAM` carrying `:status 200` + `grpc-status` + `grpc-message`. Clients do not need to handle "HTTP 4xx without grpc-status" or similar non-gRPC error shapes.
- **`grpc-status` always present on error** — even on transport-level failures (connect refused, peer reset), the gateway materializes a gRPC-shaped response.
- **`grpc-message` is best-effort, human-readable** — useful for logs, not for control flow. Status-code-driven retry / fallback should key off `grpc-status` only.
- **Deadline is enforced even if the upstream does not honor `grpc-timeout`** — the gateway's own `ArmGrpcDeadline` closure will fire `DEADLINE_EXCEEDED` regardless of upstream behavior.

## gRPC-Web bridge

The gateway ships a per-route gRPC-Web ↔ gRPC serialization shim. When `proxy.grpc_web.enabled = true`, the gateway admits requests with `content-type: application/grpc-web[-text]` (with optional `+suffix` such as `+proto` / `+json`) and translates the wire bytes into the canonical gRPC HTTP/2 framing before forwarding to the upstream. On the response side, the gateway re-encodes the response into the gRPC-Web wire shape — DATA frames carry the upstream body verbatim (binary mode) or per-flush base64 (text mode) and the canonical `grpc-status` / `grpc-message` trailers are appended to the body as an in-stream "trailer frame" (`0x80 + 4-byte BE length + ASCII lowercase header lines`).

### Configuration

```yaml
upstreams:
  - name: my-grpc
    host: my-grpc.svc
    port: 9000
    proxy:
      route_prefix: "/svc.Test/"
      protocol: "grpc"          # or "auto"; "rest" rejects the gate at boot
      grpc_web:
        enabled: true
```

Restart-only — the flag is baked at route registration so the H1 + H2 classifier hooks pick it up on every request.

### Supported carriers + variants

| Carrier | Content-Type | Wire | Notes |
|---------|--------------|------|-------|
| HTTP/1.1 | `application/grpc-web[-text]` | Binary or text | Bridge is the only gRPC-shaped path on H1; raw `application/grpc` over H1 stays unclassified (PROTOCOL-HTTP2 §3.2 requires HTTP/2). |
| HTTP/2 | `application/grpc-web[-text]` | Binary or text | Bridge runs in parallel with native gRPC; classifier picks based on content-type. |

`+proto` / `+json` / vendor `+x.y` suffixes are accepted and echoed back on the response content-type so the client's wire variant round-trips.

### Compatibility limitations

- **Path must be `/Service/Method` (two segments).** Both the H2 classifier (`ClassifyRequest`) and the H1 hook (`MaybeClassifyGrpcWebOnH1`) require the request path to contain at least two non-empty slash-separated segments. Paths like `/` or `/ServiceOnly` produce a Trailers-Only `INVALID_ARGUMENT` response without forwarding — the path is used to derive `rpc.method` and must be well-formed.
- **Symmetric request/response mode only.** The bridge derives the response wire encoding (binary vs text) from the REQUEST `content-type`. The HTTP `Accept` header is not consulted — classification is by `Content-Type` and per-route `proxy.grpc_web.enabled`. A client sending `content-type: application/grpc-web` + `Accept: application/grpc-web-text` will receive a BINARY response. Clients that require text-mode responses must send a text-mode request.
- **No CORS.** Browser clients require an external CORS middleware. Without one, preflight OPTIONS requests fail and traffic blocks. Run a CORS reverse-proxy (Envoy, NGINX, dedicated middleware) in front of the gateway. The bridge will not synthesize CORS responses or intercept OPTIONS requests.
- **No per-message compression transform.** `grpc-encoding` and `grpc-accept-encoding` headers pass through verbatim. The bridge is a wire-format shim, not a message decompressor — if the client sends `grpc-encoding: gzip` the upstream must support that algorithm.
- **Buffered responses count the post-bridge byte size against `MAX_RESPONSE_BODY_SIZE` (64 MB).** Text-mode base64 expansion is ~4/3, plus the trailer-frame. A 50 MB upstream body that base64-expands past the cap will be served as a deterministic Trailers-Only `INTERNAL` response. Operators expecting large gRPC-Web responses should configure `request_mode: streaming` on the upstream.
- **`grpc_web.enabled` is restart-only.** SIGHUP toggles surface the "restart required" warning via `ProxyConfig::operator==`.
- **Trailer-frame wire format: no trailing CRLF.** The bridge emits the in-stream trailer frame as `0x80 + 4-byte big-endian length + ASCII lowercase `key: value\r\n` lines` with no trailing CRLF after the last header line. This matches the format consumed by grpc-web-js 0.x and Connect-Web. gRPC-Web client libraries that expect a trailing CRLF after the last header (a minority; no production library surveyed does this) will need a custom frame parser.

### Observability

The bridge is invisible to OpenTelemetry — `rpc.system.name = "grpc"` is correct regardless of wire serialization, and every OpenTelemetry RPC attribute / metric (`rpc.method`, `rpc.response.status_code`, `rpc.grpc.status_code`, `rpc.server.call.duration`, `rpc.client.call.duration`) emits unchanged. The on-wire encoding is a transport concern; the underlying RPC system is gRPC. Dashboards do not need to distinguish bridge traffic from native gRPC.

Malformed inbound (e.g. invalid base64 in text mode) maps to `RESULT_PARSE_ERROR` → `INTERNAL` on the wire, with the breaker admission released as NEUTRAL — the failure is client-traffic-shape, not upstream health.

## Current limitations

| Limitation | Workaround |
|------------|------------|
| Trailer-status retry requires `proxy.protocol: "grpc"` or `"auto"` (not `"rest"`) | `"rest"` explicitly opts out of gRPC classification regardless of content-type. |
| Trailer-status retry only for Trailers-Only shape (zero body bytes) | DATA-then-trailers with body forwarded cannot be retried — body was already sent to client. |
| Trailer forwarding overrides operator `forward_trailers` knob | By design — gRPC requires trailers regardless. Non-gRPC routes still respect the operator setting. |
| `proxy.protocol` change requires restart | Live SIGHUP cannot toggle the mode for an already-registered route. The "restart required" warning fires on the affected fields. |
| H2 async safety-cap (`http2.max_concurrent_streams` or `async_stream_timeout_ms`) expires a gRPC-Web stream with a bare RST_STREAM | The cap fires `NGHTTP2_CANCEL` without a Trailers-Only `grpc-status: 14` (UNAVAILABLE) HEADERS frame first — gRPC-Web clients see the abort as UNKNOWN/INTERNAL. A `TODO:` is in `server/http2_session.cc::ResetExpiredStreams`. Until fixed, size the async timeout generously relative to the upstream's p99 latency. |
| H2 `Expect:` value rejection on a gRPC/gRPC-Web stream | The gateway synthesizes a Trailers-Only `FAILED_PRECONDITION(9)` response (H2 gRPC) or an in-body trailer frame with `grpc-status: 9` (H1/H2 gRPC-Web) via `MaybeSynthesizeGrpcRejectFromHttpStatus` in `server/http2_session.cc`. When the request side is not yet END_STREAM, a cleanup RST_STREAM follows so the client stops sending body bytes. gRPC clients do not send `Expect:` in practice, so this path is exercised only by misconfigured clients. |
| `Expect: 100-continue` on an H1 gRPC-Web route sends `100 Continue` before the client forwards the body | The gateway correctly issues `100 Continue` per RFC 7231 §5.1.1 on the streaming path. Clients that withhold the body until receiving `100` will not observe a Trailers-Only response until they send the body. This is correct behavior; no workaround is needed for well-formed clients. |

## Troubleshooting

### Client sees `UNKNOWN` or `INTERNAL` instead of the expected status

Most often this means a path in the gateway delivered a non-Trailers-Only response (raw HTTP 5xx). Check the logs for any error that DID NOT route through `MakeGrpcErrorResponse` / `MaybeSynthesizeGrpcRejectFromHttpStatus`. Custom middleware injected via embedder code must call `MaybeSynthesizeGrpcRejectFromHttpStatus` on its response.

### Retry does not fire despite `retry_on_grpc_unavailable: true`

Check that:
1. `proxy.protocol` is `"grpc"` (forced) OR `"auto"` (content-type sniff) — the flag is silently ignored on `"rest"` routes (a warn is logged at config load).
2. `proxy.retry.max_retries` ≥ 1.
3. The upstream returned `grpc-status: UNAVAILABLE` in its trailers — other statuses are not retried.
4. The host-level retry budget is not exhausted — see [circuit_breaker.md](circuit_breaker.md) for `circuit_breaker.retry_budget_percent` / `circuit_breaker.retry_budget_min_concurrency`, the per-host cap that bounds in-flight retries against non-retry traffic.
5. The upstream did not include `grpc-retry-pushback-ms` with a negative value (Terminal pushback = "do not retry").
6. The response shape is Trailers-Only (HEADERS+END_STREAM with `grpc-status` in headers) OR `proxy.buffering=always` is set — with the default `buffering=auto`, streaming relay commits response headers eagerly on HEADERS, which blocks the OnTrailers defensive retry path for HEADERS-then-TRAILERS shapes. A warn is logged at config load if this combination is detected.

### `rpc.response.status_code` shows `__missing__` in dashboards

This means the gateway terminated the request before receiving `grpc-status` from the upstream (e.g. connect failure, deadline expiry before headers, TLS failure). These outcomes carry their classification in `error.type` on the CLIENT span instead. If `__missing__` appears on a request that should have had a response, check for a missing `set_grpc_response_status` call in the synthesis chain and report as a bug.

### Client times out earlier than `response_timeout_ms`

Check the client's `grpc-timeout` header. The effective deadline is `min(client, route)` — a tight client timeout overrides the route setting. Tools like `grpcurl` set `grpc-timeout` via the `-d <duration>` flag.

### Client sees `DEADLINE_EXCEEDED` immediately

Confirm the `grpc-timeout` value parses as ≥ 1 ms. Sub-millisecond values (`"500u"`, `"100n"`) and the empty string `""` are rejected pre-dispatch.

### Backend never receives the request

Confirm `http2.prefer: "always"` (or `"auto"` with confirmed ALPN `h2` negotiation). gRPC over HTTP/1.1 to the upstream is not supported; the gateway would fail-fast with `RESULT_CHECKOUT_FAILED` → `UNAVAILABLE`.

### Trailers stripped despite `forward_trailers` configured

By design — on gRPC routes the gateway overrides the operator knob and always forwards trailers. The `forward_trailers` setting applies only to non-gRPC routes.

## See also

- [`docs/configuration.md`](configuration.md) — full `proxy.*` field reference including `protocol` and `retry.*`.
- [`docs/http2_upstream.md`](http2_upstream.md) — HTTP/2 upstream client tuning (`prefer`, ALPN, session settings).
- [`docs/observability.md`](observability.md) — span / metric emission; `rpc.*` attributes and `rpc.server/client.call.duration` metrics.
- [`docs/circuit_breaker.md`](circuit_breaker.md) — breaker policy; `RESULT_GRPC_DEADLINE_EXCEEDED` folds into `FailureKind::RESPONSE_TIMEOUT`; UNAVAILABLE on a non-retrying route still counts as a breaker failure.
