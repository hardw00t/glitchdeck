---
name: glitchdeck
description: Reproduce and regression-test HTTP, webhook, SSE, WebSocket, and gRPC failures using local YAML tapes and the built-in MCP server.
---

# Glitchdeck regression loop

Validate tapes without running them with `glitchdeck validate faults.tape.yaml`. Run a local tape with `glitchdeck test --json examples/checkout-dup-webhook.tape.yaml`, or wrap a command with `glitchdeck exec --tape faults.tape.yaml --json -- your-command`. The child receives `GLITCHDECK_PROXY_URL` and standard proxy environment variables. Version 1 test JSON is an array; versions 2 and 3 and exec use an envelope. `--report` writes the envelope to a file.

Use `--tls-passthrough` or v2 `tls_passthrough` for pinned CONNECT hosts that should keep their upstream certificate; the upstream allowlist still applies.
Exec fails closed on `tls_rejected_only`, `egress_denied_only`, `zero_traffic`, or `zero_faults`; `--allow-zero-traffic` skips those checks but not tape expectations. To assert that a client rejects the interception CA, use `--allow-zero-traffic` with `expect.child_exit: nonzero`.
Go skips environment proxies for localhost; use reverse mode by setting the client base URL to `GLITCHDECK_PROXY_URL`.

Default `--mode passthrough` uses the live upstream. Use `exec --mode record --tape-out recorded.yaml` to capture HTTP responses before fault mutation, including decoded gzip SSE. Then `exec --mode replay` or `test --mode replay` serves the recorded response in-process and applies faults without dialing the upstream. Misses and ambiguous matches fail closed; `--allow-zero-traffic` cannot override them. Try `glitchdeck test --mode replay examples/tapes/your-app-openai-sse-cassette.tape.yaml`.

Exports redact matches from the [secret pattern set](CHANGELOG.md#export-secret-gate) and rescan before writing. Use `--redact-secrets=false` or MCP `redact_secrets: false` to block on detection instead. Review before sharing even after redaction.

For LLM streams, start with `examples/tapes/your-app-openai-sse-cut.tape.yaml` or its Anthropic counterpart.
Use `--target http://127.0.0.1:<port>` to change a starter tape's port. To change the route, copy the tape and edit `match.path_prefix` and the client request path together.
Assert the application's `finish_reason` or `stop_reason`, not just that the SDK returned without an exception.
`expect.faults` with `min_applied: 1` fails if the fault did not fire; a non-zero `exec` alone is not proof it fired.
Use `dup-webhook` with `sequential`, `concurrent`, or `timeout_retry`; inspect `faults_triggered[].replays` for copy statuses and outcomes.
For a receiver that verifies Stripe signatures, run `glitchdeck test --json examples/tapes/your-app-stripe-signed-replay.tape.yaml`. Export the same local test secret as `STRIPE_WEBHOOK_SECRET` for Glitchdeck and the receiver; never put the secret in the tape. Set `signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}` on `script[].http` and `dup-webhook` `fault.params`. Old signature timestamps can expire before the handler checks idempotency. The default `fresh` signs the raw body at each send and leaves the original of a replay rule untouched. `preserve` keeps the incoming `Stripe-Signature` for stale-signature tests and does not read the secret. `signing_secret_missing` names only the variable; no delivery is sent or counted as applied.
Set `ws-glitch` `frames: data` to count data frames and leave Close, Ping, and Pong untouched.
For `rate-limit`, `retry_after_sec` sets `Retry-After` explicitly. Otherwise, `retry_after_ms` rounds up to whole seconds, with a minimum of 1; if neither is set, the header defaults to 5 seconds.

For piped tapes and CI reports, use `glitchdeck validate -` and `glitchdeck report --junit report.json`.

Inspect failed assertions and fault counts, fix the application, then rerun the same tape. Keep the tape in the repository as a regression test; the composite action supports exec mode with its `command` input. Exit 0 means pass; 1 means a mismatch; 2 means invalid input; 3 means runtime failure; 124 means timeout; 125–127 mean child startup failure.

The stdio server exposes 10 MCP tools. `exec_run` requires `glitchdeck mcp --allow-exec` and runs argv arrays, never shell strings, through a tape; check `ok`, `child_exit`, `traffic`, and `diff`. Live remote targets require server `--upstream-allow`. Use `mode: "record"` with workdir-relative `tape_out` and optional `redact_secrets`; `EXPORT_BLOCKED` means no tape was written. Use `mode: "replay"` with the saved `tape_path` for cassette playback with no proxy egress.
`tape_export` returns v3 for a recording with cassettes and v2 otherwise; `format: "v1"` or `"v2"` strips cassettes from inline output. `out_path` is only available for request-only recordings. Inspect `-32602` errors via `data.field` and `data.reason`; cancel a running job with `notifications/cancelled`.
