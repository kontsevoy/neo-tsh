# Harness — local Teleport cluster & conformance runner

Everything here is outside the Teleport repo and uses only a Teleport binary + shell/Python 3.

## Prerequisites
- Linux with `bash`, `python3` (stdlib only), `curl`, `openssl` (OpenSSL 3.5+ for the baseline adapter's synthetic expired cert), `ssh-keygen` (optional for fixture capture), and `zbarimg` (`apt-get install -y zbar-tools`) for automated TOTP signup seeding.
- A **Community/OSS** `teleport` + `tctl` binary. The preinstalled Enterprise binary in this environment fails without a license (`license.pem`). Download a Community build, e.g.:
  ```bash
  curl -fSL -o /tmp/teleport-oss.tar.gz https://cdn.teleport.dev/teleport-v18.11.16-linux-amd64-bin.tar.gz
  mkdir -p /tmp/teleport-oss && tar -xzf /tmp/teleport-oss.tar.gz -C /tmp/teleport-oss
  export TELEPORT_BIN=/tmp/teleport-oss/teleport/teleport
  ```
  `start-cluster.sh` auto-picks `tctl` next to `TELEPORT_BIN`.
- Ports `3080` (web/ALPN), `3025` (auth), `3022` (node SSH), `15432` (fake PostgreSQL target) free on `127.0.0.1` (override with `HARNESS_WEB_PORT`, `HARNESS_AUTH_PORT`, `HARNESS_SSH_PORT`, `HARNESS_DB_TARGET_PORT`).

## One-command cluster
```bash
export TELEPORT_BIN=/path/to/community/teleport
export HARNESS_RUN_DIR=/tmp/teleport-client-spec-harness   # optional, default shown
./harness/start-cluster.sh
# prints: /tmp/teleport-client-spec-harness/cluster.env
# stop: ./harness/stop-cluster.sh [--clean]
```
`start-cluster.sh` starts Auth + Proxy (`auth_service.proxy_listener_mode: multiplex`, TLS routing on) + SSH node named `harness-node` with labels `env=test,harness=true`; starts a fake TLS PostgreSQL target (`harness/fake_postgres.py`) and a Teleport database service registering database `harness-db` (protocol `postgres`, user `alice`, database `postgres`, CA in `$RUN_DIR/dbcerts/ca.crt`); creates roles `dev-ssh` (direct SSH), `dev-db` (DB access to `harness-db`), `requestable-ssh` (only via request), `requester` (may request `requestable-ssh`); creates local user `alice` with roles `requester,dev-ssh,dev-db`; and completes the invite via WebAPI with a TOTP device. Seeded values in `cluster.env`:
- `HARNESS_PROXY_ADDR=localhost:3080`, `HARNESS_PROXY_URL=https://localhost:3080`, `HARNESS_CLUSTER_NAME=local.teleport.test`, `HARNESS_NODE_NAME=harness-node`, `HARNESS_USER=alice`, `HARNESS_PASSWORD=Harness-Test-Pass-123!`, `HARNESS_TOTP_SECRET=<base32>`, `HARNESS_LOGIN=<current OS user>`, `HARNESS_REQUESTABLE_ROLE=requestable-ssh`, `HARNESS_DB_NAME=harness-db`, `HARNESS_DB_DATABASE=postgres`, `HARNESS_DB_USER=alice`, `HARNESS_DB_PROTOCOL=postgres`, `HARNESS_DB_TARGET_PORT=15432`.
- `HARNESS_SECOND_FACTOR=off` (with `zbarimg` not installed) falls back to password-only local auth (cluster config `second_factor: off` + `TELEPORT_ALLOW_NO_SECOND_FACTOR=1`); default `otp` exercises password+TOTP.

**TOTP replay note:** signup consumes the current 30-second TOTP code; a login immediately after startup using the same code window is rejected by server replay protection. The baseline adapter retries in the next window; candidate adapters should use a fresh code (or wait/retry) and must not reuse a code. TOTP secrets come from the invite QR (`otpauth://` URI decoded by `zbarimg`); never log them in production.

## Conformance runner
```bash
./harness/verify.sh --adapter /path/to/adapter --out /tmp/report.json [--binary /path/to/candidate]
# optional: --env-file /path/to/cluster.env
```
`verify.py` starts the adapter with `HARNESS_ENV_FILE`, `HARNESS_RUN_DIR`, and `ADAPTER_STATE_DIR` (fresh per run unless `--keep-state`), runs the tests below, measures binary size (original + `strip --strip-debug` copy if `strip` exists) and cold-start latency, prints a summary and writes JSON. Exit code 0 iff all tests pass.

### Adapter interface (language-agnostic shell executable)
An adapter is any executable path (script or binary wrapper) implementing subcommands; credentials come from `cluster.env`/environment, local state lives in `$ADAPTER_STATE_DIR`, never print secrets to logs:
| Command | Expected behavior |
|---|---|
| `login` | Authenticate using local user+password+TOTP from env (`HARNESS_USER`, `HARNESS_PASSWORD`, `HARNESS_TOTP_SECRET`, `HARNESS_PROXY_ADDR`), persist state in `$ADAPTER_STATE_DIR`; exit 0 on success. If TOTP code was consumed by signup in the same 30s window, wait/retry with a fresh code. |
| `list-nodes` | Print discovered resources (JSON ideally) containing node name `HARNESS_NODE_NAME` and its label `env: test`; exit 0. |
| `ssh-exec <login> <node> <command>` | Run a non-interactive SSH exec; exit 0 and print command output to stdout. |
| `ssh-pty <login> <node> <command>` | Run `<command>` over an SSH session with a PTY allocated (`-t` semantics); exit 0 and print output (harness checks a TTY marker). |
| `port-forward <login> <node> <local_port> <target_host> <target_port>` | Open a loopback-only local TCP forwarder to `target_host:target_port` over the SSH session (`direct-tcpip`), print nothing required; keep running until terminated. Harness connects through it to a harness-owned echo server. |
| `request-create <role> <reason>` | Create an access request for role; print its request ID (line `Request ID: <id>` or lone ID); exit 0. |
| `request-show <id>` | Print request details including `PENDING`/`APPROVED`/`DENIED` state and ID; exit 0. |
| `request-list` | Print requests visible to user (must include previously created IDs; allow eventual consistency, harness retries 5s); exit 0. |
| `invalid-cert-check` | Negative test: with a corrupted/invalid cert (or tampered state copy), verify the client rejects it; exit 0 if rejection confirmed, non-zero if it accepted or unsupported (code 2 = unsupported). |
| `expired-cert-check` | Negative + recovery test: reject an expired certificate (print detail containing `expired`) and re-authenticate using env credentials so persisted state is valid for subsequent commands; exit 0 only if both succeed. Baseline replaces the leaf `.crt` with an expired self-signed cert, verifies `tsh ls` fails with `expired certificate`, performs a fresh login, and checks `tsh ls`. |
| `local-tunnel db <local_port>` | Start a loopback TLS/ALPN tunnel for the seeded database `HARNESS_DB_NAME` on `127.0.0.1:<local_port>` (plaintext PostgreSQL accepted locally, mTLS+ALPN upstream); keep running until terminated. Harness performs a minimal PostgreSQL SSLRequest/startup/simple-query exchange through it. |
| `binary-path` | Optional: print candidate binary path for size measurement. |
| `version` | Print version string (used for cold-start latency). |

### Test cases (all recorded pass/fail)
1. `login` — local password+TOTP login succeeds.
2. `list_nodes` — node `harness-node` + labels discovered.
3. `ssh_exec` — `ssh-exec <login> harness-node "echo harness-ok-<ts>"` returns marker.
4. `ssh_pty` — `ssh-pty` runs a command with a PTY and must report TTY allocated (`pty-ok-` marker, not `pty-missing`).
5. `port_forward` — harness echo server on loopback; `port-forward` local listener must forward a marker through `direct-tcpip` and return `PORTFORWARD-OK:<marker>`.
6. `rbac_deny` — `ssh-exec definitely-not-allowed-login harness-node "echo must-not-run"` fails/denies (cert principal not granted).
7. `access_request` — create request for `requestable-ssh`, show state, list contains ID (with list polling for cache propagation).
8. `invalid_cert` — corrupted cert state copy must be rejected by the candidate.
9. `expired_cert` — expired cert must be rejected with an expiry-related error, re-auth must succeed, and post-reauth `list-nodes` must pass.
10. `local_tunnel` — DB local TLS/ALPN tunnel: loopback PostgreSQL handshake (`SSLRequest`→`N`, StartupMessage→auth/ReadyForQuery, `SELECT 1`→`ECHO:SELECT 1`) through candidate tunnel to fake TLS DB target.
Metrics: binary size (`original_*`, `stripped_*` bytes/MB), `list_nodes` latency (3 runs + median), `version` latency (3 runs + median).

Coverage limits: PTY test checks TTY allocation and command output, not full keystroke/terminal-resize interaction; port forwarding checks local `-L` (`direct-tcpip`) only, not remote `-R`; local tunnel checks the DB PostgreSQL path only (kubectl/kube path is not harness-tested); expired cert uses a synthetic self-signed expired leaf cert placed in state and requires an expiry-related rejection, not a CA-issued expired cert.

### Baseline
Official `tsh` (v18.11.16, `harness/adapters/tsh_baseline.py`) passes **10/10** tests; see `harness/baseline-report.json`: binary 148,402,456 bytes (141.53 MB; `strip --strip-debug` no change), median `list-nodes` ~156 ms (process start + RPC). Run:
```bash
TSH_BIN=/tmp/teleport-oss/teleport/tsh \
  ./harness/verify.sh --adapter harness/adapters/tsh_baseline.py --binary "$TSH_BIN" \
  --out harness/baseline-report.json
```
`start-cluster.sh` must be running first (`HARNESS_RUN_DIR` default used by both).

## SSO / mock connectors
The local cluster has no real OIDC/SAML/GitHub IdP. For SSO experiments, configure a real connector (OIDC/SAML web handlers are Enterprise-repo code; GitHub is in OSS) and point the client browser flow at the proxy; see `03-open-questions-and-quirks.md`. Do not treat absence of a mock SSO server as a client bug; harness SSO adapter tests are left to experiment-specific setup.

## v1.1 WebAuthn / passwordless / browser MFA
`verify.sh` remains the v1 conformance suite (10 tests). v1.1 wire schemas and live-captured fixtures are documented in `01-protocol-spec.md` §3.3–3.5 and `fixtures/README.md`; they were captured from a separate temporary cluster configured with `second_factor: on`, `webauthn.rp_id: localhost`, `passwordless: true`, `allow_cli_auth_via_browser: true`, and a test-only software WebAuthn authenticator. No harness adapter subcommands were added for v1.1, so the baseline remains **10/10**.
