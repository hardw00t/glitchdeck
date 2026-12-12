# Changelog

## v2.5.1 — 2026-12-12

### Maintenance

No user-facing behavior changes.

- Consolidated release notes in this changelog and removed unreferenced screenshots.
- Removed unused code and moved test-only helpers out of production builds.
- Added CI checks for static analysis findings, dead code, and function size.
- Made `TestExecLegacyTerminalEvidence` deterministic by flushing the event-stream response headers before writing events.

## v2.5.0

### Fresh webhook replay signing

A shared traffic listener needs sender authentication before it can mint a fresh signature for a duplicate webhook. Configure `--ingress-token-env NAME` on `proxy`, `demo`, or `exec`. `NAME` is a POSIX environment variable name. Set it to a dedicated, high-entropy token distinct from the outbound signing secret. A missing, empty, or invalid configured value prevents startup. Rotate the token by restarting the listener.

Send exactly one `X-Glitchdeck-Ingress-Token` request header over a confidential transport. TLS interception (`--tls`) does not protect the incoming connection. The header is consumed locally and is not forwarded or captured. Duplicate, comma-joined, and trailer-only credentials do not authenticate the sender. If a copy lacks proof, `signing_ingress_unauthenticated` is recorded in the existing replay outcomes. The original still follows the configured fault behavior; the copy is not sent or counted as applied. There is no new exit code, but unmet expectations still fail normally.

- If all senders are local, bind to loopback and omit the flag to retain the previous behavior. A wildcard bind is shared even for clients connecting over loopback. If a relay exposes a loopback bind, configure a token there too; an explicit token is enforced on any bind.
- Sender authentication does not change the permitted recipient or the egress policy. Fresh live replay signing is incompatible with `--insecure-upstream`. Invalid deployment configuration exits `2`; the console rejects unsafe changes with HTTP `400`.
- Preserve mode and authored `script[].http.signing` are unchanged. Cassette replay still cannot dial the upstream. On a shared listener it requires sender proof for fresh copies, just as live replay does.
- Reverse forwarding no longer passes caller-supplied `Forwarded` or `X-Forwarded-For` headers or trailers upstream.

### Recording and export

Record mode, console downloads, and MCP exports now rewrite supported credentials, rescan the result, and publish only if the rescan succeeds. Clean exports contain no redaction marker. Uninspectable material, unsafe rewrites, and ambiguous cassette matches still block publication.

- CLI: omit `--redact-secrets` or pass `--redact-secrets=true` (the bare flag also works). Use `--redact-secrets=false` to block on detection, as before.
- Console: **Redact secrets** is checked by default. In the download API, omit `redact_secrets` or use `?redact_secrets=true` to rewrite; use `?redact_secrets=false` to block.
- MCP: omit `redact_secrets` or set it to `true` for `tape_export` and record-mode `exec_run`; set it to `false` to block. Selecting an older export format does not bypass scanning.

No setting disables scanning. A blocked record does not replace the destination; the CLI exits `2` and MCP returns `EXPORT_BLOCKED`. The scanner covers more credential headers, webhook paths, form fields, structured bodies, and retained diagnostics. Review artifacts before sharing. The export setting does not screen live child output from unsigned CLI runs.

### Migration

- Credential redaction is now on by default. Record mode, console downloads, and MCP exports rewrite supported credentials instead of blocking. To keep the previous block-on-detection behavior, pass `--redact-secrets=false` (CLI) or set `redact_secrets` to `false` (MCP).
- The console export **Redact secrets** checkbox is now checked by default. To opt out, uncheck it, or send `?redact_secrets=false` to the download API.

## v2.4.27

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Field names:** names ending in `_signature` or `-signature`, such as OAuth 1.0 `oauth_signature`, and OAuth secret names such as `oauth_token_secret` are recognized in previews, history and exports, including inside dotted names.
- **Exec reports:** HTTPie `--auth` and `-a` operands (including clustered short options) are redacted in the reported command. Credential environment names, such as `SSHPASS`, `PGPASSWORD`, `AWS_SECRET_ACCESS_KEY`, `AZURE_STORAGE_KEY` and names with a `SECRET`, `PASSWORD` or `TOKEN` component, are redacted in `env` assignments and withheld from retained and imported output tails. The variable named by `sshpass -e` is redacted too. Google OAuth access tokens (`ya29.`) are recognized as credentials. The child process, its arguments and live output are unchanged.
- **Exports:** credential-named XML elements are blocked in Base64-encoded HTTP XML as in direct XML bodies, and encoded XML that is not UTF-8 is withheld. Partial JSON bodies (range responses, `Content-Range` requests and byte-range parts) and untyped partial bodies are withheld.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.26

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Field names:** `passwd` is recognized as a credential name, and so are names with a `password` or `passwd` component, such as `db_passwd` or `user-password`. Ordinary names such as `passport` are not affected.
- **Exec reports:** credential assignment lines, such as `password=...` or `export TOKEN=...`, are withheld from retained and imported output tails, including multiline quoted values and lines whose start was evicted. The `sshpass -p` password is redacted in the reported command, and the command run by `sshpass` is screened like a direct invocation. The child process, its arguments and live output are unchanged.
- **Exports:** CSV with semicolon or tab delimiters is screened for credential columns, and CSV whose delimiter is ambiguous is withheld when a credential column is possible. CSV inside multi-range (`206`) responses, untyped byte-range parts, and requests carrying `Content-Range` are treated as partial and withheld.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.25

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Form and field names:** credential names in dotted form fields, such as `credentials.password`, are recognized in previews and exports, as bracketed names already were.
- **Headers:** any header whose name ends in `-Authorization`, such as `X-Emby-Authorization`, is treated as a credential.
- **Exec reports:** private JSON Web Key members, such as a symmetric `k`, are withheld from the retained output tails even when the JSON object was not completed. OpenPGP private key blocks are withheld like other private keys. The child process and live output are unchanged.
- **Exports:** OpenPGP private key blocks, including ones with armor headers, block export. CSV bodies with a populated credential column, named like a credential field or header, block export. CSV that cannot be screened reliably is withheld: a `sep=` directive, a partial range response, or records separated only by carriage returns.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.24

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **MCP recordings:** a record-mode `exec_run` checks the recorded tape, including its final encoded bytes, against the signing registries of both the child proxy and the MCP server before `tape_out` is written.
- **Exec reports:** credential-named JSON members, such as an OAuth `refresh_token`, are withheld from the retained stdout and stderr tails and from imported report tails. The child process and live output are unchanged.
- **GraphQL exports:** GraphQL operations sent as JSON (`query`, single or batched) with credential arguments, including values passed through `variables`, block export and are left out of previews. Operations that cannot be fully scanned are treated as unsafe.
- **Headers:** the Swift temp-URL key headers `X-Account-Meta-Temp-URL-Key` and `X-Container-Meta-Temp-URL-Key`, and their `-2` variants, are treated as credentials.
- **Windows CA store:** `ca init` creates the CA directory and key with access limited to the current user, SYSTEM and Administrators. It refuses directories or keys that other users can read or write, including access that would be inherited by new files.

### Compatibility
go.mod and action.yml are unchanged. On Windows, an existing CA directory that other accounts can access is now rejected with an insecure-permissions error.

## v2.4.23

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Exec reports:** sensitive header lines such as `Set-Cookie`, including folded continuation lines and verbose client trace rows, are withheld from the retained stdout and stderr tails and from imported report tails. The password in `redis-cli AUTH`, including `--cluster call` and `--quoted-input` forms, is omitted from the report copy. The child process runs with its arguments unchanged, and live output is unchanged.
- **XML exports:** nonempty credential-named XML elements, such as a SOAP `Password` element outside WS-Security, block export, including in recorded WebSocket messages.
- **GraphQL and YAML exports:** `application/graphql` bodies with literal credential arguments, including variable defaults used in fragments, and unsigned YAML bodies with credential-named keys, such as `stringData.password`, block export. YAML that cannot be screened reliably is withheld.
- **Headers and URLs:** `X-Storage-Pass` is treated as a credential. The `old_password`, `new_password1` and `new_password2` query and form names are redacted. Telegram bot tokens in URL paths are redacted in published URLs, history and recordings; the forwarded request is unchanged.
- **Recordings:** successful legacy vCenter `POST /rest/com/vmware/cis/session` response bodies are withheld, like `/api/session`.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.22

*Credential screening hardening*

A security patch for v2.4.x credential screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Exec reports:** sensitive header lines such as `Set-Cookie` and `X-API-Key`, including verbose client trace lines and their continuation rows, are withheld from the retained stderr tail. Values passed to `wget --post-data` and `--body-data`, `docker login -p`, `redis-cli -a` and `redis-cli --cluster-from-pass` are omitted from the report copy, including abbreviated and BusyBox forms. The child process runs with its arguments unchanged, and live output is unchanged.
- **XML exports:** nonempty credential-named XML attributes, such as `password` and `token`, block export, including in Base64-decoded documents and recorded WebSocket messages.
- **JSON exports:** private JSON Web Keys, meaning symmetric key material and private asymmetric parameters, block export. This also covers JWKs in structured `json_eq` expectations and assertion diagnostics. Public key sets are unchanged.
- **Headers and URLs:** `X-Hasura-Access-Key` and `Cf-Access-Jwt-Assertion` are treated as credentials. The `pwd`, `PHPSESSID` and `X-Plex-Token` query and form names are redacted.
- **Recordings:** successful vCenter `POST /api/session` response bodies are withheld, matched on the upstream path.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.21

*Signing hardening*

A security patch for v2.4.x signing protection. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Fresh replay signing:** a fresh signed replay is sent only when its recipient matches the configured target's scheme, host and port. Hosts must be plain ASCII and are compared without case. Otherwise the replay is skipped with `signing_recipient_mismatch`. Signed replays to the configured target, preserve mode and cassette replay are unchanged.
- **SOAP and XML exports:** recordings with a nonempty WS-Security `PasswordText` password are blocked at export, whatever the declared media type. XML bodies that cannot be fully scanned are blocked too.
- **Exec reports:** values passed to `kubectl --token`, `--docker-password` and `--from-literal` are omitted from the report copy, including when kubectl runs under `nice`. The child process still runs with its arguments unchanged.
- **Headers:** `vmware-api-session-id` is treated as a credential.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.20

*Signing hardening*

A security patch for v2.4.x signing protection. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Inspector and history:** `Content-Type` parameter values, such as a multipart boundary, are checked against registered signing material, including encoded forms, parameter names and the language field of extended parameters. If one matches, or a value is not valid UTF-8, the whole header is left out. Forwarded requests are unchanged.
- **URLs:** the `auth` query parameter is treated as a credential and redacted in history and recorded tapes. Forwarded requests are unchanged.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.19

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Exec and MCP:** `exec --tape-out` exports are screened against both the capture and live signing registries, and the file is not written if either changes. `exec_run` replies are screened against the live proxy registry and published under the same fence as `tape_run`. Stopping the proxy during `exec_run` no longer turns a completed job into an error.
- **Assertions:** assertion names are checked against the final signing registry, including encoded forms. Scalar assertion failures use the JSON member policy, applied to each path member against its own value.
- **Console and JSON output:** `proxy --json` events and the `/api/faults` and `/api/state` responses are written only while the signing registry is unchanged since screening.
- **Markup and form exports:** credential-named textareas, XHTML link destinations, `srcset`, `imagesrcset` and `ping` candidates, meta refresh destinations and whitespace-padded links are screened. Callback URLs are screened in URL-encoded, multipart, `text/plain` and Base64-decoded form fields and in form previews.
- **Headers and URLs:** `X-Auth-User-Service-Key` is treated as a credential. `SAMLResponse` and `X-Amz-Security-Token` query parameters are redacted. Userinfo in nested URLs is redacted, and so are credentials in relative callback references. Signing reset keeps earlier signing material when a retained value contains markup it cannot fully read.
- **Reports:** in imported reports, `Authorization: Bearer` values are screened, including diff-marked lines and header maps. Imported proxy URLs are reduced to scheme and host, or omitted when malformed.
- **Exec reports:** operands of `timeout` and `gtimeout` wrappers are omitted from the report copy. Displayed `NO_PROXY` entries and warnings are screened. The child process still runs with its arguments and bypass list unchanged.
- **Proxy diagnostics:** TLS handshake failures publish the host and SNI only after screening, including decoded labels. If they match, only a fixed reason is shown.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.18

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **MCP:** `proxy_start` targets and `tape_run` replies are withheld if matching signing material is registered later in the same batch; file exports are not written if signing material changes between screening and the final write. Unsigned MCP sessions are unchanged.
- **Console:** tape downloads, history and event-stream responses are discarded if signing material changes between screening and the write.
- **Stream previews:** `Authorization: Bearer` header lines are screened in WebSocket, SSE and gRPC previews and in recorded WebSocket messages at export. Live WebSocket traffic is unchanged.
- **Markup exports:** XHTML inputs under any XML media type, populated password inputs, JSON script elements, and links carrying credential query parameters are screened; HTML and form checks also apply to Base64-decoded documents.
- **Bodies without a `Content-Type`:** semicolon-separated form fields and newline-delimited JSON records are screened at export.
- **Headers and URLs:** `Es-Secondary-Authorization` and `X-Ms-Copy-Source-Authorization` are treated as credentials and `X-Ms-Copy-Source` is recorded with credential query values removed; `accessToken` and `SAMLart` query parameters and credentials inside nested redirect URLs are redacted.
- **Exec reports:** GitLab and Slack tokens are recognised, and positional arguments of shell `-c` scripts are omitted from the report copy. The child still runs with its arguments unchanged and live output is unchanged.
- **Reports:** imported reports are screened before every output format, including JUnit and GitHub annotations.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.17

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Headers:** the Parse Server `X-Parse-Master-Key` and `X-Parse-Read-Only-Master-Key` headers are treated as credentials. Original-request URL headers such as `X-Original-URL` and `X-Envoy-Original-Path` are recorded with credential query values removed, for requests and cassette responses.
- **URLs:** `jsessionid` path parameters (including percent-encoded names) are redacted in history, recordings and gRPC call labels. Forwarded requests are unchanged.
- **Exports and previews:** request bodies sent without a `Content-Type` get the form checks at export; hidden HTML inputs that carry a token are blocked whatever the attribute order; `Authorization: Bearer` header lines in HTTP bodies are screened in previews and exports, including percent- and character-reference-encoded text; `code_verifier` is treated as a credential.
- **Exec reports:** Basic authorization headers after carriage-return progress lines are suppressed; credentials in curl `--proxy1.0` endpoints are omitted from the report copy. The child still runs with its arguments unchanged and live output is unchanged.
- **Reports and names:** `report --json` screens imported reports, including assertion names; assertion names carrying encoded credentials are redacted in results and diffs; replay-capacity and unsupported-SSE-encoding warnings and skip reasons screen rule IDs and encodings even without signing.
- **MCP:** names in batched replies are withheld if matching signing material is registered later in the same batch. Unsigned MCP sessions are unchanged.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.16

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Reset:** signing keys written with HTML character references stay protected after the signing configuration is removed and the proxy is reset.
- **MCP:** inline `tape_export` replies are withheld if signing material is registered before the reply is written. Unsigned MCP sessions are unchanged.
- **Exports and previews:** Socket.IO packets sent over HTTP polling (including JSONP `d` fields and other text subtypes), JSON documents inside URL-encoded form values, request bodies sent without a `Content-Type`, and newline-delimited JSON previews served as `text/plain` are screened for credential members.
- **Exec reports:** `Authorization: Bearer` header lines are suppressed in retained output whatever the token format, including after carriage-return progress lines and across output truncation; credentials in curl SOCKS and `--preproxy` endpoints are omitted from the report copy. The child still runs with its arguments unchanged and live output is unchanged.
- **Names and headers:** Base64- and repeatedly percent-encoded credentials in tape labels are screened; the `api-key` query parameter and the `X-Tableau-Auth` header are treated as credentials.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.15

*Recording, export and report hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.0.

### Fixed
- **Recording:** `X-Goog-Encryption-Key`, `X-Goog-Copy-Source-Encryption-Key` and `X-Ms-Encryption-Key` headers are not recorded; `private_token` is treated as a credential name in recorded URLs and wire-event paths.
- **Exports:** JSON members named like sensitive headers (for example an echoed `Authorization`), serialized JSON inside string members, JSON lines served as `text/plain`, credential-bearing `json_eq` assertion paths, token-bearing `Content-Location` in multipart part headers, Base64-named headers with sensitive names, and SSE `id`/`event` values with credential members (also when percent-encoded) are now screened. Numeric counters such as `max_tokens` stay exportable.
- **History and live events:** Socket.IO connection packets carrying credentials, including in the namespace query, are omitted from WebSocket previews; structured gRPC error messages with credential members are dropped from `grpc_call` history (the client still receives them unchanged).
- **Exec reports:** curl `--expand-*` credential, header and proxy options, PowerShell command-mode parameters (including abbreviations and `-CommandWithArgs`) and `cmd.exe /C` or `/K` scripts (including attached text) are omitted from the report copy; PEM private keys split by output truncation are suppressed; credentials in tape filenames, including Base64-encoded ones, are screened without signing. The child still runs with its arguments unchanged and live output is unchanged.
- **MCP and demo:** while signing is active, MCP `wire_events` and fault-rule replies are withheld or reduced if signing material is registered before the reply is written; fault summaries and demo ledger IDs screen Base64- and percent-encoded credentials. Unsigned MCP sessions are unchanged.

### Compatibility
go.mod and action.yml are unchanged.

## v2.4.14

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.13.

### Fixed
- **History and live events:** WebSocket and SSE previews, and SSE event names and IDs, are omitted when they carry credential-named JSON members, including Base64-encoded JSON, as HTTP previews already were.
- **Exports:** NDJSON (including `text/x-ndjson`) and JSON-sequence bodies are exported only when every record parses completely and contains no credential-named members; HTTP Basic credentials in exported content are now detected.
- **Recording:** `Fastly-Key` and `X-JFrog-Art-Api` headers are not recorded, and exec reports use the same header list; `refreshToken` and `oauth_token` are treated as credential names.
- **Exec reports:** inline request bodies and `--variable` values passed to curl are omitted from the report copy, recorded command names are classified with either path separator, fault-expectation names and diffs use screened rule IDs, and HTTP Basic credentials are suppressed in retained output, including headers split by output truncation. The child still runs with its arguments unchanged and live output is unchanged.
- **Results:** failed assertions on credential-named fields no longer print expected or actual values, including Base64-encoded keys; MCP `tape_run` results and errors are screened against both the tape's keys and the keys of any proxy running when the reply is sent.

### Compatibility
go.mod and action.yml are unchanged. Without signing, the visible changes are omitted stream previews and curl body operands, blocked exports of incomplete or credential-bearing NDJSON, dropped headers in recordings, and suppressed values in credential-field assertion failures.

## v2.4.13

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.12.

### Fixed
- **GitHub Action:** the authenticated release API requests run `curl -q`, so a runner's default curl configuration (for example a trace file) cannot capture the authorization header.
- **Exports:**
  - JSON bodies with credential-named members (such as `refresh_token` or `client_secret`) at any depth are blocked, or redacted when redaction is requested, including JSON inside Base64; bodies declared as JSON that cannot be parsed completely are not exported
  - nested form field names such as `user[password]` are treated like their plain names, and `device_code` is treated as a credential name
- **Recording and history:**
  - S3 customer-provided encryption-key headers and `X-Auth-Key` are not recorded
  - `Link` and `Refresh` response headers are no longer recorded verbatim
  - JSON body previews with credential-named members are omitted
  - replay cassette misses (path and method), HTTP body previews that decode to UTF-16, fault state, applied rule IDs and the `X-Glitchdeck-Run` label are screened like other history fields, including Base64-encoded values
- **Exec reports:** URL operands are redacted including fragments, inline commands for `dash`, `zsh`, `ksh`, `ash` and BusyBox shells are omitted, and triggered fault IDs are screened; the child still runs with its arguments unchanged.
- **MCP:** file exports return screened paths with fixed error messages, and argument-validation errors name the known field path instead of the rejected spelling.
- **Diagnostics:** `validate`, `ca`, `mcp`, `version` and `report` flag errors print a fixed usage line instead of the raw value.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are dropped headers in recordings, blocked exports of credential-bearing or incomplete JSON, omitted JSON previews with credential members, screened history fields and exec reports, and shorter flag and MCP error messages. Live child output is unchanged.

## v2.4.12

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.11.

### Fixed
- **GitHub Action:** the release API requests read the `Authorization` header from standard input, so the token no longer appears in the `curl` command line.
- **Exports and previews:**
  - form fields with credential names (`password`, `client_secret`, `client_assertion`, `subject_token` and similar) are blocked in URL-encoded, multipart and `text/plain` form bodies, and their body previews are omitted
  - URL-encoded bodies containing a literal `;` are treated as ambiguous in exports, as previews already were
- **Recording and history:**
  - `X-Goog-Signature` and `X-Amz-Signature` query parameters are redacted
  - the `DD-APPLICATION-KEY` header is not recorded
  - gRPC status messages that contain credentials, including encoded ones, are dropped from `grpc_call` events and history; the status code and the client's response are unchanged
- **Diagnostics:** `exec`, `proxy` and `demo` flag errors print a fixed usage line instead of the raw value; `exec` tape decode and validation errors no longer quote tape content.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are additional redacted query parameters, a dropped header, blocked exports of credential-bearing forms, dropped credential-bearing gRPC messages in history and shorter `exec`, `proxy` and `demo` errors. Live child output is unchanged.

## v2.4.11

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.10.

### Fixed
- **GitHub Action:** release-version resolution runs Python in isolated mode (`python3 -I`) from the runner temp directory instead of the checkout, and the GitHub token is no longer exported to the parsers; it is used only for the authenticated release fetch.
- **Exports:** Base64 text is decoded and scanned recursively through the full text scanner, so registered keys encoded twice (including percent-encoded inner values) are caught; reset keeps protection for keys found that way.
- **Recording and history:**
  - `code` and `password` query parameters are redacted
  - `X-ClickHouse-Key` and `X-Functions-Key` headers are not recorded
  - inspector header values, including decoded media-type parameters, are screened for common credential formats with or without signing
- **Results:** assertion and fault-expectation names that look like credentials are redacted in `test` and `exec` output, reports and MCP `tape_run`, including transport-error messages.
- **Diagnostics:** `test` flag errors print the usage line instead of the raw value; inherited `SSL_CERT_FILE` / `SSL_CERT_DIR` problems are reported by variable name only; MCP `fault_set` validation errors return a fixed reason and the submitted rule index.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are additional redacted query parameters and dropped headers in recordings and history, redacted credential-like result names, shorter `test` flag errors and the fixed `fault_set` validation message. Live child output is unchanged.

## v2.4.10

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.9.

### Fixed
- **Console API:** `GET /api/state` returns only the target's scheme and host, and its rules are screened for registered keys and common credential formats, matching `/api/faults`.
- **History and live events:**
  - SSE and WebSocket previews, and SSE `id` and `event` labels, are screened for common credential formats even when no signing key is registered, including percent-encoded forms
  - text previews with JSON-escaped strings are kept only when every escape can be decoded and screened
  - Base64 previews that decode to UTF-16 are dropped
  - retained gRPC service and method names are screened again on read, as a full path, against keys registered after the call
  - `client_secret` and `subscription-key` query parameters are redacted; a `#` inside a request query value is treated as part of the value
- **Exports:** Base64 values that decode to UTF-16 documents (with a byte-order mark) are converted and checked like ordinary bodies, including markup checks; folded Base64 is checked as one document. Reset keeps protection for registered keys found inside JSON strings in encoded rule values.
- **Recording:** `Ocp-Apim-Subscription-Key` headers are not recorded.
- **MCP `tape_run`:** results return only the target's scheme and host; tape file names and assertion names are screened; tape decode and file errors use fixed messages.
- **Exec reports:** curl `-w` / `--write-out` operands are parsed so that later header values are still redacted; the child still runs with its arguments unchanged.
- **`report`:** imported reports are screened for common credential formats, and their exec command is redacted like a new exec report, before any output format is rendered.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are a scheme-and-host-only target in `/api/state` and `tape_run`, screened state rules and stream previews, additional redacted query parameters, the dropped `Ocp-Apim-Subscription-Key` header in recordings, and screened imported reports. Live child output is unchanged.

## v2.4.9

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.8.

### Fixed
- **History and live events:**
  - request URIs have credential query parameters (`token`, `access_token`, `id_token`, `refresh_token`, `api_key` and similar) redacted, with or without signing
  - body previews are kept only when they can be fully screened; previews containing common credential formats are dropped
  - registered keys are also caught in Base64 and Base64URL forms of URI components, and in JSON strings inside Base64 previews, including JSON with a byte-order mark
  - gRPC service and method names are omitted when the request URI is not safe to show
  - events that grow past the size limit after screening are dropped
- **Exports:** JSON documents inside Base64 values are scanned recursively, including documents with a byte-order mark.
- **Recording:**
  - user names and passwords in `Location` and `Content-Location` URLs are removed, on requests and responses
  - redirect values with ambiguous leading slashes or backslashes are not recorded
  - `id_token` and `refresh_token` are redacted in query strings as well as fragments
  - `X-Registry-Auth` and `X-Registry-Config` headers are not recorded
- **Fresh replay:** a stale `Stripe-Signature` trailer from the original request is removed when the replay is re-signed.
- **Exec reports:** credentials inside `sh -c` / `bash -c` command strings (including `env` wrappers and option clusters such as `-co`), and user names and passwords in scheme-less `--proxy` / `-x` operands, are redacted; the child still runs with its arguments unchanged.
- **Diagnostics:** MCP `proxy_start` and CLI proxy startup report tape decode errors with a line number and a fixed message, and `proxy_start` no longer returns a target URL containing registered keys; `exec` failures before the tape opens no longer include the tape path.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are redacted credential query parameters in history and recordings, dropped body previews that cannot be fully screened, removed userinfo in recorded redirects, and more redaction in exec reports. Live child output is unchanged.

## v2.4.8

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.7.

### Fixed
- **Exports:**
  - decoded Base64 values are checked against the full credential pattern set, including escaped JSON strings inside them, and npm tokens are now part of that set
  - HTML attribute values are checked after entity decoding; in-document charset declarations are followed as browsers do, and ambiguous declarations block the export
  - XHTML visible text is scanned as rendered, without `iframe` fallback content
  - multipart parts without a `Content-Type` are no longer treated as plain text, so calendar and other typed content is detected
  - damaged compressed data that still yields bytes is treated as unscannable
- **Recording:** credential parameters in `Location` and `Content-Location` URL fragments (`access_token`, `id_token` and similar) are redacted.
- **Signing protection:**
  - reset no longer forgets digests that were seen only in compressed Base64 form
  - history previews also check compressed content inside Base64
  - once signing material has been seen, upstream connections are no longer pooled for HTTP/1 and earlier pooled connections are closed, so stray bytes on an idle connection cannot reach Go's default log
- **Exec reports:** certificate options such as `--cert` and `--proxy-cert` have their password part redacted, and option operands are parsed as curl parses them; the child still runs with its arguments unchanged.
- **Diagnostics:** these no longer carry signing material or common credential formats:
  - `incomplete_reason` in MCP `tape_run` and CLI `exec` results
  - MCP `tape_run` names, screened against both the run and the live proxy
  - report write failures, which no longer include the raw filesystem error
  - demo stream wait text, demo gRPC messages and HTTP/2 GOAWAY errors

### Compatibility
go.mod is unchanged. Without signing, the visible changes are redacted fragment credentials in recorded redirects, redacted certificate passwords in exec reports, and exports that now block on more hidden credentials and ambiguous HTML charsets. A proxy that has seen signing material stops reusing HTTP/1 upstream connections. Live child output is unchanged.

## v2.4.7

*Signing and export hardening*

A security patch for v2.4.x signing protection and export screening. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.6.

### Fixed
- **History previews:** protected request, SSE and WebSocket previews also check Base64 forms of registered keys, and drop the preview when that check cannot finish within its budget.
- **Exports:**
  - compressed payloads inside Base64 values (gzip, zlib, raw DEFLATE) are inspected within the existing limits; unsupported archive formats and trailing data block the export
  - credentials split across HTML or XHTML elements, including hidden elements, are caught in the rendered text
  - folded `text/calendar` lines are unfolded before scanning
- **Exec reports:**
  - password options such as `--pass`, `--http-password`, `--proxy-password` and `--tlspassword` are redacted in the reported command, in both `--opt=value` and separate-argument forms; the child still runs with its arguments unchanged
  - retained stdout and stderr tails drop recognizable credentials, including ones that start just before the retained window
- **Diagnostics:** these no longer carry signing material or common credential formats:
  - failed JSON assertions in CLI `test` and `exec` output and saved reports, with or without signing
  - `validate` file names, and labels across multi-file runs
  - the input file name in `test` result envelopes and early failures
  - MCP `tape_validate` names and errors, and MCP fault-clear summaries
  - demo order and charge IDs

### Compatibility
go.mod is unchanged. Without signing, the visible changes are redacted password options and credential-bearing tails in exec reports, screened assertion and validation output, and exports that now block on credentials hidden in compressed Base64 values, split markup or folded calendar lines. MCP `tape_validate` returns a fixed name for tapes that configure fresh signing. Live child output is unchanged.

## v2.4.6

*Signing hardening*

A security patch for v2.4.x signing. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.5.

### Fixed
- **Signing keys:** keys on disabled fresh-signing rules are now protected too, including in exec reports produced before the proxy starts. Protection for values still present in the fault configuration survives a reset.
- **Exports:** protected HTML exports check the text a browser would show, including named character references and text split across elements.
- **Observed signatures:** scripted HTTP, SSE and gRPC steps through TLS passthrough or blind tunnels register response signatures and trailers. Direct assertions watch informational responses even before any signature is known.
- **Diagnostics:** these no longer carry signing material or common credential formats:
  - exec reports (credential-bearing child arguments are redacted; the command itself still runs unchanged)
  - the demo app state and gRPC demo responses
  - `validate --json` tape names and rule-ID warnings
  - MCP `tape_run` assertion failures, including SSE assertions
  - tape decode errors, which now give the line and a fixed message instead of quoting the input
  - JSON event output and clipped SSE event names, IDs and previews
- **Validation:** npm and AWS session token formats are rejected as `secret_env` names, and missing-key diagnostics print only safe names.

### Compatibility
go.mod is unchanged. Without signing, the visible changes are redacted credential arguments in exec reports, screened validate and MCP assertion output, and shorter tape decode errors. Live child output is unchanged.

## v2.4.5

*Signing hardening*

A security patch for v2.4.x signing. It adds no features, no schema change and no dependencies. All 46 example tapes produce the same reports and exit codes as v2.4.4.

### Fixed
- **Fresh signatures:**
  - Fresh `dup-webhook` copies (sequential, concurrent and `timeout_retry`) are signed after the upstream connection is set up, right before the request is written. If signing fails at that point, the copy isn't sent and no retry follows.
  - Scripted signed HTTPS requests through TLS passthrough tunnels are signed the same way.
  - A stale `Stripe-Signature` on a fresh request is replaced, never validated or sent.
- **Exports:** when signing protection is active, exports also block:
  - base64 forms of signing material, including folded or URL-safe text
  - HTML with scripts, event handlers, `javascript:` links or `srcdoc`
  - XHTML and other XML markup with scripts or processing instructions
  - SVG bodies
  YAML stays blocked.
- **Diagnostics:** these no longer carry signing material:
  - applied-fault rule IDs in `test` reports and MCP results
  - fault API responses, including imports and errors
- **Recordings:** sensitive query values in recorded `Location` and `Content-Location` headers are redacted.
- **Validation:** invalid TLS passthrough entries are reported by index and reason, without repeating the value.

### Compatibility
go.mod is unchanged. Without signing, the only visible changes are the redacted redirect headers in recordings and the shorter TLS passthrough errors.

## v2.4.4

- Protected exports block JavaScript and XML with CDATA, references, or comments; YAML remains blocked.
- Fresh scripted webhook signatures are refreshed immediately before upstream writes, including WebSocket upgrades. Fresh keys are registered before tape execution, and signing protection covers decoded inspector headers, trailers, errors, warnings, and demo console state.
- Proxy startup is refused while Go's HTTP/2 debug logging is enabled, even without signing rules.

## v2.4.3

- Stripe signing protection now screens observed request and response signatures in wire history, cassette exports, and assertion diagnostics. Protected exports omit partial response bodies and block or replace YAML bodies.
- Exec screens retained output against observed signing material; live CLI output is not screened when the tape has no signing block.
- Preserve signing is also refused while Go's HTTP/2 debug logging is enabled.

## v2.4.2

- Exec protects fresh script keys before traffic starts and after a reset. Diagnostics and request previews are checked again before they are shown, and pasted credentials are rejected as environment variable names.
- Recording exports omit clipped bodies when signing protection is active. If the proxy cannot track every signing key, exports are blocked until reset.
- Fresh signing is refused while Go's HTTP/2 debug logging is enabled. Signed WebSocket upgrade steps cannot carry a request body.

## v2.4.1

This patch changes the digest overflow behavior from v2.4.0.

- Exec sessions can only enable signing if they started with child output protection. Signed exec reports omit the child command line, including on startup failure.
- Signing configuration rejects pasted credentials as environment variable names. Denial, cassette, and TLS diagnostics filter matching signing material. Unsupported SSE encodings use a fixed category when signing is configured.
- When signing is configured, wire previews are checked before truncation and omitted if they cannot be safely inspected. New recordings keep conservative digest protection after session overflow until the proxy is reset. Signing-enabled upstream and assertion clients do not reuse idle connections.

## v2.4.0

### Fresh Stripe webhook signatures

Stripe verifiers reject stale signature timestamps, usually after five minutes. Use fresh signatures to test how your handler deduplicates events instead of testing whether it rejects an old header. The [signed replay tape](examples/tapes/your-app-stripe-signed-replay.tape.yaml) sends one scripted event and one concurrent copy to a local receiver. Without idempotency the event can be processed twice; a receiver that deduplicates atomically by event `id` processes it once.

Export the same locally generated Stripe webhook signing secret (with the `whsec_` prefix) for your handler and for the Glitchdeck process. Keep the value out of commands, tapes, and version control. The tape names the variable only:

```yaml
signing:
  scheme: stripe
  secret_env: STRIPE_WEBHOOK_SECRET
  mode: fresh
```

- Supported on `script[].http` and `dup-webhook` `fault.params` in tape versions 2 and 3. `secret_env` must be a POSIX environment variable name. Validation rejects inline secrets, unknown signing fields, and signing settings shadowed by YAML merges.
- `fresh` is the default. It signs the exact raw body with HMAC-SHA256 and the current Unix second on every send, including delayed retries. Replay signing does not replace the original request’s header. Existing unsigned tapes behave as before.
- `preserve` keeps the existing `Stripe-Signature` unchanged without reading the secret. Use it to exercise stale signatures intentionally.
- An unset or empty variable skips the delivery before any upstream dial. A scripted step fails; a skipped replay does not count toward `expect.faults`. The `signing_secret_missing` diagnostic identifies the variable name, not its value.
- Generated signatures are sent on the wire, not written into replay reports, logs, MCP results, or captures. Replay responses are not recorded. The export scanner continues to check bodies and headers for inline Stripe secrets.
- Recordings keep fresh signing configuration rather than the header, including when the response is SSE. A recording that would need a preserved signature is marked non-replayable. Exports block or redact captured signing material. Any signing configuration causes exec to omit child output and show generic assertion diagnostics.
- Export checks include decoded content, such as JSON strings in HTTP bodies and WebSocket messages. Retained wire events are checked again on read. Digest overflow blocks the affected recording without blocking a new one.
- New recordings inherit known signing values without inheriting overflow. Stopped recordings keep their own guard. Exports fail closed if the guard changes during scanning, and event copies held across a filter rotation lose their payload.

## v2.3.2

- HTTP/2 fault reports now wait for pending frame writes to settle. A connection closing immediately after a frame was sent could previously leave the fault marked `not_triggered`.
- CI adds Windows and cross-language checks for TLS interception and can now run on demand. The setup guide covers certificate trust and proxy bypass settings.

## v2.3.1

- `rate-limit` accepts `provider: stripe` for a Stripe-shaped HTTP 429 with `Stripe-Rate-Limited-Reason: global-rate` and no `Retry-After` or `Retry-After-Ms`. See [the example tape](examples/tapes/stripe-api-rate-limit.tape.yaml).
- `expect.fail_on_denied_only: true` fails `exec` and `test` when all intercepted requests are egress-denied, with the denied hostnames in the result. It also applies when `exec --allow-zero-traffic` skips the default traffic checks.
- MCP `exec_run` (still gated by `--allow-exec`) accepts `mode: "record"` with a `tape_out` inside the workdir and optional `redact_secrets`, or `mode: "replay"` for cassette playback without proxy egress. Omitting `mode` preserves passthrough.
- MCP recording rejects `..` components and symlinks in `tape_out`, including links to files or directories inside the workdir. An existing output must be a regular file.

### Known limitations

- Export secret scanning is a best-effort accidental-leak guard, not a security boundary. Deliberately crafted tapes or encodings can disguise secrets.
- Other local processes can reach MCP replay's loopback listeners. Replay does not restrict the child's direct sockets.
- `--allow-exec` permits arbitrary command execution, not a sandbox. A writable `cwd` symlink can change between validation and process start. A process with write access to the workdir can move the record output directory during a run and relocate the recording with it.

## v2.3.0

*Hybrid Cassettes*

A v3 tape can store the live upstream response separately from the client script and fault rules. Existing v1 and v2 tapes still use the live upstream by default.

| Mode | Commands | Upstream |
| --- | --- | --- |
| `passthrough` (default) | `exec`, `test` | Live, with the existing egress and TLS policy |
| `record` | `exec --mode record --tape-out recorded.yaml` | Live; save the response before faults alter it |
| `replay` | `exec --mode replay`, `test --mode replay` | In-process cassettes; no upstream dial, DNS, redirect follow, or passthrough tunnel |

### Capture and matching

Record mode requires an explicit output path and changes the input only if it is also the output. Recording retains the status, permitted response headers and up to 4 MiB of body. Gzip SSE is stored decoded without `Content-Encoding`; recorded responses also exclude `Set-Cookie` and the request credential-header deny-list. Encoded partial responses are incomplete rather than replayed with stale byte offsets. Synthetic responses and resets before headers have no upstream body to record. Truncation, in-flight bodies, and buffer eviction can make the recording incomplete and unusable for replay.

Legacy versions 1 and 2 have a 64 MiB serialized input limit. Version 3 also has a 16 MiB serialized limit and a 256-cassette limit, with at most 8 MiB of decoded response bodies combined and 4 MiB per body. Plain v3 version declarations are checked before parsing oversized input; other YAML forms use the 64 MiB raw ceiling before version validation. The recorder shares its 8 MiB byte budget across retained traffic and in-flight captures. At most 32 response captures can run at once per recording; reaching that limit marks the recording incomplete without interrupting live proxy traffic.

`cassettes` and `ignore_json_paths` require `version: 3`. Cassette keys use the case-insensitive HTTP method, exact path without query, and host when present. Ties compare SHA-256 digests of canonical JSON after removing the tape's dotted `ignore_json_paths`. Non-JSON request bodies are hashed as raw bytes. Response bodies are UTF-8 or use `body_encoding: base64` when binary.

Replay applies fault rules to the selected response. A miss returns HTTP 502 and reports `cassette_miss`; unresolved ties report `cassette_ambiguous`. Matching stops with `cassette_match_limit` if JSON exceeds the structural bound or concurrent matching exhausts its shared budget. These failures cannot be overridden with `--allow-zero-traffic`. A v3 tape with no cassettes cannot run in replay mode. CONNECT can only be intercepted locally; redirects can stay on the replay listener but are not followed upstream. Child endpoint variables point to local replay listeners, not live services. The proxy does not sandbox arbitrary child sockets.

```sh
glitchdeck validate examples/tapes/your-app-openai-sse-cassette.tape.yaml
glitchdeck test --mode replay examples/tapes/your-app-openai-sse-cassette.tape.yaml
```

### Export secret gate

Console export, record tape output, and all MCP tape export formats scan URLs, remaining headers, and request and response bodies, including decoded gzip and encoded cassette bodies. The closed, case-sensitive pattern set (except the Bearer prefix) covers:

- OpenAI `sk-` followed by at least 20 token characters; Anthropic `sk-ant-`.
- Stripe `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, and `whsec_`.
- AWS `AKIA` followed by 16 uppercase alphanumeric characters.
- PEM private key blocks.
- GitHub `ghp_` and `github_pat_`.
- `Bearer eyJ` JWT-like values.

Export fails closed with `unsupported_encoding` or `uninspectable` when a representation cannot be inspected safely. This includes invalid or unsupported compression, transfer encodings, charsets and archive containers; malformed MIME, `message/*`, and `multipart/digest`; MIME encoded words and encoded or continued header parameters; unfinished escape-bearing JSON strings; and private-key spans that cannot be removed in full. Declared and signature-detected gzip and zlib use bounded decoding. Every retained HTTP and MIME header value is scanned both as text and with URL/query semantics. Inspection has depth and work limits; exceeding either blocks export.
Blocked exports report the secret family and a scanner-defined field path, not the credential, header name, or local file path. CLI exits `2`; MCP returns `EXPORT_BLOCKED`. `--redact-secrets`, the console redaction option, or MCP `redact_secrets: true` replaces safely rewritable material with `REDACTED` and sets `redacted: true`. Output is emitted only after a clean rescan. There is no bypass. Review recordings before sharing; patterns cannot find arbitrary credentials.

As of [v2.5.0](#v250), export redacts by default and sets `redacted: true` only when it rewrites. Explicit `false` selects block-on-detection, not raw output.

The secret check is a best-effort guard against accidental credential leaks in recorded traffic. It is not a defence against a deliberately crafted tape or upstream response; review tapes from untrusted sources before sharing.
Wire logs and telemetry are not secret-scanned; do not share them.

Console and MCP exports use v3 when cassettes are present and v2 for request-only recordings. MCP `format: "v1"` or `"v2"` removes cassettes only after scanning and only affects inline output for cassette recordings. `out_path` remains available for request-only v1/v2 exports inside the MCP workdir. Record mode streams the child's own output to the terminal as passthrough does. Child output is not scanned or redacted; JSON reports and `--report` omit it, the child arguments, and local paths. Glitchdeck's own record diagnostics never log wire data, and a failed report write does not replace an `EXPORT_BLOCKED` verdict.

### Known limitations

- The recorder allows 32 concurrent response captures, an 8 MiB capture budget, and 4 MiB per body. These are not process-memory limits: temporary decoder buffers for compressed MIME parts, headers held while responses stream, and duplicate-webhook replay buffers are not all charged to those budgets.
- Redirects and demo TLS replay are best-effort. A followed redirect can change when a fault activates or which hop gets credit for it; replay can also misidentify a hop when the query was redacted or the request body changed. Host-scoped demo TLS rules and tapes recorded through the TLS console can depend on the original authority.
- Same-origin browser writes can be rejected when sent through an explicit proxy to the replay target listener; connect directly to that listener.
- In request-only recordings, a provisional cassette path can retain additional bytes that are not charged to the recording budget.
- The export scanner checks retained representations, but does not detect credentials split across separate SSE events and reassembled only by a client.
- Bodies with encodings glitchdeck cannot decode for scanning (for example gRPC message compression) and XML documents that declare entities or an internal DTD subset are blocked from export (or replaced by a redaction marker with --redact-secrets) by design.
- Text bodies outside UTF-8, US-ASCII and UTF-16 (with BOM) are blocked from export (or replaced by a redaction marker with --redact-secrets) by design.
- Binary bodies (images, archives, media, etc.) are redacted or blocked on export; replay of recorded tapes is unaffected.
- Binary formats that are also valid UTF-8 text are treated and scanned as text.
- Export writes gzip and deflate bodies decoded, without compression headers or metadata. Brotli is not supported by the standard-library decoder and is blocked or redacted.

### Local-mock smoke checks ($0)

`TestExecHybridCassette` exercises recording ordinary HTTP and gzip SSE from loopback, replaying the SSE cut after three events, and exporting a response with a planted credential. It checks zero target accepts in replay, live accepts in passthrough, a blocked export with no output file, and a clean redacted export. No provider credentials or paid calls are used.

## v2.2.4

*First-Run Friction Patch*

- `exec` now counts failed reverse-target dials in `exec.traffic.dial_failed` and exits nonzero with the target host and port, even if the child accepts the proxy's error response.
- `exec.traffic.egress_denied_hosts` and stderr name up to 10 distinct denied hosts in sorted order, even when other requests succeed. Remote tape targets rejected by `exec` now suggest forward mode with `--tls` and an upstream allowlist. Egress policy and TLS verification are unchanged.
- `rate-limit` derives `Retry-After` by rounding `retry_after_ms` up to whole seconds (minimum 1). An explicit `retry_after_sec` wins; without either setting, the default remains 5 seconds. The Anthropic preset still emits `Retry-After-Ms` when set; this header has not been verified against the live Anthropic API.
- Starter tapes document the existing `--target` port override. The README and SKILL explain how to adapt route matchers, and the README shows how to pin `--listen` for a config-file base URL. The Stripe timeout/retry starter accepts senders that exit nonzero on the injected `504` and still requires the fault to fire.
- Target reports omit URL paths and invalid targets and normalize ports. Denial events and host lists share the same bounded hostname filter. Dial accounting includes refused reverse replays, excludes cancellations and discarded reset generations, and records dial-time policy blocks as egress denials without changing the response.
- Dial accounting counts request-visible failures, not background attempts abandoned by the transport. Traffic snapshots retain completed counters and their denied hosts on drain timeout. Public denial events omit request paths, headers and body previews; protocol assertions still match using private admission metadata.
- Assertion evidence retains tape-owned match keys and resets with traffic. Denied webhook replay events keep the replay mode and the original delivery result without exposing request URLs, headers, or bodies.

## v2.2.3

- `exec_run` runs an argv array through a tape when the server starts with `--allow-exec`. This grants arbitrary command execution as the server user, not a sandbox; the child can access files and open sockets directly. Proxy egress is limited by the server's `--upstream-allow`, which a call cannot widen.
- MCP tape exports default to v2; `format: "v1"` preserves compatible v1 exports and rejects v2-only recordings. Incomplete exports report `replayable: false`.
- Invalid-params errors include sanitized `data.field` and `data.reason`; fault parameter errors include known range and enum hints.

### Execution isolation and limits

The execution path addresses five hazards: inherited MCP stdout descriptors could let a child forge protocol frames; inherited stdin could let it consume requests; output teeing could corrupt the protocol stream; the reverse-proxy target exemption could bypass the egress allowlist; and the old 4 KiB output tail repeatedly copied on overflow. Execution detaches stdio, enforces server egress policy, and captures bounded output with byte counts.

The default timeout is 30 seconds, with a maximum of 300 seconds. The worst-case wall time including the two-second grace period, process wait delay, and drain is under 320 seconds. Unix cleanup uses process groups; Windows cleanup is best-effort and does not guarantee stopping grandchildren. Workdir-relative `cwd` is checked after resolving symlinks, but a symlink writable by the child can be swapped between validation and process start (TOCTOU); this is not a sandbox.

On Linux the detached helper must acknowledge startup within the job deadline before it can start the command. It receives argv separately rather than packing it into one environment variable; native process-launch limits still apply. Standalone Unix MCP marks launcher-inherited descriptors above stderr close-on-exec, and the detached child receives EOF on stdin, a `PWD` matching `cwd`, and only the private listener in `NO_PROXY`.

Detached HTTP assertions use the server's dial policy, pin `localhost` to loopback, reject oversized JSON bodies, and report mismatched fields without values. The final proxy wait gets a fresh grace window bounded by the job deadline. Detached warnings are collected in the report; MCP stderr diagnostics are best-effort so a blocked reader cannot prevent cleanup. These changes do not alter legacy CLI execution.

### Batches and cancellation

Only one `exec_run` or non-batch `tape_run` job runs at a time; a second long call returns `BUSY`. Other methods, including `ping`, remain responsive. `exec_run` is not batchable; `tape_run` in a batch runs inline and is not cancellable. Send `notifications/cancelled` with the request ID to cancel a non-batch job; no response is sent for the cancelled request. Responses to other requests can arrive out of order and are matched by ID.

`BUSY` diagnostics bound the displayed request ID without changing cancellation matching. The next sequential call waits for the prior response's write to finish without admitting a second running job. Clean stdin EOF still waits for the running job; a scanner or transport error cancels it immediately.

File exports retain `out_path` and add a workdir-relative `tape_path` usable by `exec_run`. The SSE decode regression also checks that the decoder has not read the whole compressed source at the line limit.

### Local stdio smoke results

- `EXEC_DISABLED` without opt-in.
- SSE cut: `ok=false`, `child_exit=1`, stdout `missing finish_reason after a clean SSE EOF`.
- Cancel: `ping` id 8 answered, no reply for id 7, process group gone.
- Child fd listing: `0, 1, 2, 3` (the listing opens fd 3); no MCP stdout pipe.
- Remote target without server allowlist: `EGRESS_POLICY`.
- With the target allowlisted and TLS enabled, the anonymous request returned HTTP `401` (`intercepted_ok=1`, `egress_denied=0`).
- Export: v2 validated and v1 bytes matched v2.2.2.
- Invalid params: `type_mismatch`, `unknown_field`, and `too_long`.
- SSE decode limits: `-race -count=200` passed in 434.358 s. The 50-repeat run also passed alongside three full race-suite runs at `GOMAXPROCS=2`. Raising the decoder limit in a temporary overlay made the unit test fail for all three encodings.

## v2.2.2

- `dup-webhook` now supports simultaneous `concurrent` delivery and `timeout_retry` after an upstream attempt, in addition to the unchanged default stagger. Replays share the buffered request body, respect the same egress policy, and report status counts, outcomes, and capacity skips.
- `ws-glitch` can target `data`, `control`, or `all` frames. `all` remains the default; `data` leaves Close, Ping, and Pong untouched and excludes them from `after_frames` and `every`.
- The WebSocket proxy sends Close `1009` for payloads over 4 MiB and `1002` for malformed frames. These errors appear in wire events and reports. Intentional `close_1006` still simulates a silent disconnect.
- CLI and MCP validation reject invalid mode, frame class, range, and parameter combinations without changing the tape schema.

### Release review fixes

- Concurrent delivery counts as applied only when a copy clears egress policy. Denied and canceled copies remain visible even when no fault applies. Closing the proxy waits for admitted copies to settle.
- `timeout_retry` reserves the entire retry group before substituting a sender failure. If capacity is insufficient, the client gets the ordinary upstream result. Default sequential mode keeps legacy partial admission and staggered timing. When replay labels are enabled, the original never forwards a sender-supplied replay marker.
- Reports expose only the fixed replay-capacity skip reason on webhook fault rows. MCP exposes replay and frame diagnostics and advertises fault parameters without closing the `params` object.
- The WebSocket proxy rejects malformed headers before waiting for their payload, records known lengths and timestamps, and closes both peers if cancellation races error handling. The frame fuzzer exercises both production pumps.

### Local smoke tests

| Scenario | Observed result |
| --- | --- |
| Python receiver with a non-atomic check and insert | `HTTP 200`, `rows=5`, replay status `200×4`. |
| Python receiver with a locked check and insert | `HTTP 200`, `rows=1`, replay status `409×4`. |
| Timeout after commit | `curl --max-time 1` printed `glitchdeck: simulated sender timeout after upstream commit HTTP 504`; `rows=1`, `retries=1`, `committed_status=200`. |
| Reset after commit | curl exited `56`; `rows=1`, `retries=1`, `committed_status=200`. |
| 100 simultaneous webhook senders | `originals=100`, `sent=64`, `capacity_exceeded=136`, `replay_capacity_exceeded=68`, one warning. |
| Python WebSocket server, `ping_interval=0.05` | Ten runs each dropped `data_seq=3`; Node received `[1,2,4,5,6]`. |
| Oversized WebSocket frame | Node reported `1009 glitchdeck: frame exceeds 4 MiB proxy limit`; the upstream received masked Close `1009`; the report recorded `declared_bytes=4194305`. |

All 43 bundled tapes validated. The 37 existing tapes matched their v2.2.1 exit codes and JSON after excluding only elapsed duration and the new `dup-webhook` replay statistics. The six new tapes matched their expected exits.

The Go race run reproduced the double insert in `20/20` trials. The p95 RoundTrip start delta was `0 ms` at millisecond resolution, the largest receiver arrival spread was `1.79 ms`, and the 100-sender test peaked at 64 pending copies.

During overlapping race and fuzz runs, the unchanged SSE test `TestDecodedLimitsStopReadingUpstream/flate/truncated=false` exceeded its source-write bound once (`2162688` bytes). The subsequent isolated `go test -race -count=1 ./...` passed in every package. No SSE code or test was changed. All six fuzz targets completed 15-second campaigns; formatting, vet, and the Node model tests passed.

## v2.2.1

- Pass pinned CONNECT hosts through without interception while keeping the upstream allowlist and resolved-IP restrictions in force.
- Merge inherited proxy bypasses and CA files into the child environment. Drop inherited bypasses that cover the target; explicit `--no-proxy` entries still win.
- Fail `exec` on TLS-rejected-only, egress-denied-only, or empty intercepted traffic, and report traffic counters and runtime hints.

### Local smoke tests

| Scenario | Observed result |
| --- | --- |
| curl with the merged private CA | Exit `0`; upstream `Issuer:CN = Demo Private Root`; `passthrough_ok=1`, `tls_rejected=0`. The proxy wire event had `tunnel: passthrough, passthrough: localhost`. |
| Python Requests and Node fetch with inherited `SSL_CERT_FILE` | Both exited `0` with HTTP `200` and `passthrough_ok=1`. Node also passed with the private root supplied through `NODE_EXTRA_CA_CERTS`. |
| Git through intercepted HTTPS | `git ls-remote` returned `refs/heads/main`; `intercepted_ok=1`. Deno was not installed. |
| Passthrough without corresponding egress permission | Exit `1`; `egress_denied_only` named `evil.test`, with no dial failure. |
| Passthrough on a `0.0.0.0` listener | CONNECT to `localhost`, `127.0.0.1`, and `169.254.169.254` each returned `502` before connecting upstream. |
| Inherited `NO_PROXY` covered the loopback target | `no_proxy: dropped "localhost" from inherited NO_PROXY`; both child variables matched, and the forwarded curl request triggered a fault. |
| Client TLS handshake failure | curl with `/dev/null` and Python Requests with unrelated roots each produced one `tls_handshake_failed` event, `tls_rejected=1`, and `tls_rejected_only`. `--allow-zero-traffic` allows a wrapper that handles the failure to exit `0`. |
| Mixed traffic | Exit `0`; `warning: tls_rejected: 1 handshake(s) failed for hosts localhost`; `intercepted_ok=1`, `tls_rejected=1`. |
| Absolute-form request without an egress allowlist match | Exit `1`; `egress_denied_only` named `example.com`. |
| Go loopback bypass and reverse mode | Direct localhost access reported `zero_traffic` and the reverse-mode hint. Using `GLITCHDECK_PROXY_URL` triggered the fault and exited `0`. |

For Node on Linux, a runtime that supports `NODE_USE_SYSTEM_CA` can load the inherited `SSL_CERT_FILE` through the merged bundle. On older runtimes, macOS, or Windows, put private Node roots in `NODE_EXTRA_CA_CERTS`.
The child CA variables still point at `bundle.pem`; on platforms without a PEM system bundle, it cannot include roots available only through a native trust store.

Once the TLS handshake begins, every handshake error counts as `tls_rejected`, including EOF and protocol errors. After a successful handshake, only an observed client certificate alert counts as `tls_rejected`; a silent close without an inner request instead reports `no_usable_traffic` if the run saw no other usable traffic. `--allow-zero-traffic` skips these traffic checks but does not override child-exit expectations.
In a local curl 8 TLS 1.3 smoke, curl rejected the leaf and its wrapper returned `0`. With no alert or inner request, `exec` returned `1` with `no_usable_traffic` and both `intercepted_ok` and `tls_rejected` at `0`. The same wrapper returned `0` under `--allow-zero-traffic`.

All 37 example tapes validated. The 36 existing replays matched v2.2.0 exit codes, stderr, and JSON results apart from elapsed `duration_ms`.

## v2.2.0

- Decode gzip, x-gzip, and deflate before applying matching SSE faults. Unmatched and unsupported encodings pass through unchanged.
- Assert provider and custom SSE terminal events independently of the transport close. Inject provider errors or corrupt streamed tool arguments without breaking the outer JSON.
- Simulate a bounded retry storm with provider rate-limit envelopes and headers.

### Loopback SDK smoke tests

Python OpenAI 3.60.0 and Anthropic 2.14.0 ran through `glitchdeck exec` against a local fixture, without provider network calls.

| Scenario | Observed result |
| --- | --- |
| OpenAI starter, cut after three events | Returned `tok0 tok1 tok2`, `finish_reason: null`, no exception. |
| Anthropic starter, cut after three events | Returned `tok0`, `stop_reason: null`, no exception. |
| OpenAI midstream error | Raised `APIError: Overloaded` after three text chunks. |
| Anthropic midstream overload | Raised `APIStatusError`. |
| OpenAI retry storm | Retried twice and returned HTTP 200. Observed request gaps: 204 ms and 202 ms. |
| OpenAI tool arguments, truncate | The stream finished with `finish_reason: tool_calls`; `json.loads(arguments)` raised `JSONDecodeError`. |

All six runs met their tape expectations. Assert the finish reason or stop reason when a short answer must not count as success.

## v2.1.3

- Uploads stream outside webhook replay. Exposed listeners restrict outbound traffic while keeping the configured reverse target reachable.
- Runs fail when no traffic is observed and report rejected TLS connections. Recordings redact credentials and report truncated exports.
- Tape validation rejects invalid targets and fault expectations, fractional fault bounds and inverted event counts.

## v2.1.2

Added XML test reports for CI and tape validation from standard input.

## v2.1.1

Standardized command help and added tape validation through the server.

## v2.1.0

Added tape validation and support for running child commands in CI. Clarified expected exit codes and run summaries.

## v2.0.0

Added streaming and RPC fault controls, demo tapes, automated tape checks, release binaries and an installer.
