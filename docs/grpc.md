# gRPC Proxying (Phase 1)

Operator guide for forwarding gRPC traffic through the gateway. Phase 1 ships HTTP/2-native gRPC proxying with full Trailers-Only synthesis, `grpc-timeout` deadline enforcement, and HTTP→gRPC status translation at every error surface. Phase 2 (trailer-status retry, OTel `rpc.*` emission) and Phase 3 (gRPC-Web bridge for HTTP/1.x clients) are deferred.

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
| Middleware deny (auth, rate-limit) | Mapped per HTTP→gRPC table (401 → `UNAUTHENTICATED`, 403 → `PERMISSION_DENIED`, 429 → `RESOURCE_EXHAUSTED`) |
| Route not found (404) | `UNIMPLEMENTED` |
| Method not allowed (405) | `UNIMPLEMENTED` |
| Body size limit exceeded (413) | `RESOURCE_EXHAUSTED` |
| Upstream connect failure | `UNAVAILABLE` |
| Upstream disconnect | `UNAVAILABLE` |
| Upstream 5xx (502/503/504) | `UNAVAILABLE` |
| Response deadline expiry | `DEADLINE_EXCEEDED` (Phase 1 enforces locally via `ArmGrpcDeadline` — distinct from generic `RESPONSE_TIMEOUT`) |
| Circuit breaker open | `UNAVAILABLE` |
| Retry budget exhausted | `UNAVAILABLE` |
| Internal gateway error (500, malformed `grpc-timeout`, etc.) | `INTERNAL` |

The mapping follows the canonical [http-grpc-status-mapping](https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md) table.

### On happy-path responses

- **Upstream's `grpc-status` / `grpc-message` / `*-bin` Custom-Metadata in trailers**: forwarded to the client unconditionally, overriding the operator's `forward_trailers` setting. gRPC clients depend on these trailers to know whether the call succeeded.
- **Upstream's `grpc-status` is also captured for observability** (per-attempt CLIENT span; Phase 1 stores it on the snapshot but does not yet emit `rpc.*` attributes — that's Phase 2).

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

## Circuit breaker classification

`RESULT_GRPC_DEADLINE_EXCEEDED` is distinct from `RESULT_RESPONSE_TIMEOUT` in the breaker's internal classification, but both fold into `FailureKind::RESPONSE_TIMEOUT` for breaker-state accounting. The dedicated code preserves the wire-level semantic (the client sees `DEADLINE_EXCEEDED`, not `UNAVAILABLE`) without distorting breaker metrics.

## What gRPC clients can rely on

- **Single Trailers-Only frame on errors** — every error path produces the wire shape gRPC clients expect: HEADERS with `END_STREAM` carrying `:status 200` + `grpc-status` + `grpc-message`. Clients do not need to handle "HTTP 4xx without grpc-status" or similar non-gRPC error shapes.
- **`grpc-status` always present on error** — even on transport-level failures (connect refused, peer reset), the gateway materializes a gRPC-shaped response.
- **`grpc-message` is best-effort, human-readable** — useful for logs, not for control flow. Status-code-driven retry / fallback should key off `grpc-status` only.
- **Deadline is enforced even if the upstream does not honor `grpc-timeout`** — the gateway's own `ArmGrpcDeadline` closure will fire `DEADLINE_EXCEEDED` regardless of upstream behavior.

## Phase 1 limitations

| Limitation | Workaround |
|------------|------------|
| No retry on upstream `grpc-status: UNAVAILABLE` trailers | The retry policy fires on HTTP-level signals (5xx, disconnect, timeout); trailer-status retry is Phase 2. |
| No OTel `rpc.*` attribute emission | Snapshot owns the data (`grpc_service_`, `grpc_method_`, `grpc_response_status_`); emission is Phase 2. The HTTP attributes (`http.method`, `http.status_code`, etc.) are emitted today. |
| No gRPC-Web bridge | HTTP/1.x clients carrying `application/grpc-web` are not translated. Deploy a dedicated gRPC-Web proxy (Envoy, `grpcwebproxy`) in front of the gateway. Phase 3. |
| Trailer forwarding overrides operator `forward_trailers` knob | By design — gRPC requires trailers regardless. Non-gRPC routes still respect the operator setting. |
| `proxy.protocol` change requires restart | Live SIGHUP cannot toggle the mode for an already-registered route. The "restart required" warning fires on the affected fields. |

## Troubleshooting

### Client sees `UNKNOWN` or `INTERNAL` instead of the expected status

Most often this means a path in the gateway delivered a non-Trailers-Only response (raw HTTP 5xx). Check the logs for any error that DID NOT route through `MakeGrpcErrorResponse` / `MaybeSynthesizeGrpcRejectFromHttpStatus` — Phase 1 wired every known emission site, but a custom middleware injected via embedder code may bypass the wrap.

### Client times out earlier than `response_timeout_ms`

Check the client's `grpc-timeout` header. The effective deadline is `min(client, route)` — a tight client timeout overrides the route setting. Tools like `grpcurl` set `grpc-timeout` via the `-d <duration>` flag.

### Client sees `DEADLINE_EXCEEDED` immediately

Confirm the `grpc-timeout` value parses as ≥ 1 ms. Sub-millisecond values (`"500u"`, `"100n"`) and the empty string `""` are rejected pre-dispatch.

### Backend never receives the request

Confirm `http2.prefer: "always"` (or `"auto"` with confirmed ALPN `h2` negotiation). gRPC over HTTP/1.1 to the upstream is not supported; the gateway would fail-fast with `RESULT_CHECKOUT_FAILED` → `UNAVAILABLE`.

### Trailers stripped despite `forward_trailers` configured

By design — on gRPC routes the gateway overrides the operator knob and always forwards trailers. The `forward_trailers` setting applies only to non-gRPC routes.

## See also

- [`docs/configuration.md`](configuration.md) — full `proxy.*` field reference including `protocol`.
- [`docs/http2_upstream.md`](http2_upstream.md) — HTTP/2 upstream client tuning (`prefer`, ALPN, session settings).
- [`docs/observability.md`](observability.md) — span / metric emission; Phase 1 captures gRPC identity on the snapshot, Phase 2 will emit it.
- [`docs/circuit_breaker.md`](circuit_breaker.md) — breaker policy; `RESULT_GRPC_DEADLINE_EXCEEDED` folds into `FailureKind::RESPONSE_TIMEOUT`.
