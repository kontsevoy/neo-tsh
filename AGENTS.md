## Goal

The goal of this project is to build a new CLI tool for interacting with 
[Teleport](https://github.com/gravitational/teleport) clusters. 

## Prerequisites

The instructions (spec) are stored in the `client-spec` folder, along with
the harness for creating a live Teleport cluster to test against.

Make sure `client-spec` symlink exists before doing anything at all, and complain/request
to fix it. It must point to `../neo-ds/client-spec/`

## Sequence of preparation steps

- Read `00-overview-and-scope.md` first.
- Read 01-protocol-spec.md, 02-capabilities.md, and 03-open-questions-and-quirks.md before coding.
- Use only proto-minimal/ for wire messages; do not read Teleport Go source.
- Implement the adapter in `harness/README.md`.
- Validate with harness/verify.sh before claiming completion.
- Report spec gaps; never guess silently.
- Keep all experiment outputs in the workspace.

## User interface
The focus of this rewrite is UX. I want the output to be beautiful: well-formatted output 
for --help and everything else.

But let's make sure not to use more than 4 different colors, not counting the default
text color.

The choice of colors must be intelligent, each of the 4 must represent something consistent,
like errors, tips, flags, etc. 

There should be two sets of colors: one for terminals with dark background, and another
for terminals with a light background, to make sure readability doesn't suffer. The current
background color must be detected at startup, default to dark if that's not possible.

The colors to use are in examples/terminal-colors.sh

## Design considerations

Begin by building a small reusable protocol core. The core would handle tasks such as 
HTTP ping/login, minimal gRPC/protobuf framing, cert parsing, SSH transport, local 
tunnel helper—and validate it against the harness. 

When I say to smoke-test, start the harness cluster, run the official tsh baseline, 
and confirm 6/6 passes. When confirming, print "PASSED" in bold green color or "FAILED" 
in red, followed by the summary.

## Codebase & Architecture

- Go module `neo-tsh` (`go 1.26`, zero CGo, minimal deps: `x/crypto`, `x/net`, `x/term`, `yaml.v3`).
- Avoid `google.golang.org/grpc` and `google.golang.org/protobuf` to keep binaries tiny; use the hand-encoded protobuf + HTTP/2 gRPC client in `internal/protocol/`.
- Package layout:
  - `internal/protocol/` — Reusable Teleport protocol core: `/webapi/ping`, local TOTP/WebAuthn/passwordless/browser MFA, SSO AES-GCM callback, headless login, X.509/SSH cert parsing & fail-closed validation, minimal Cluster-CA mTLS gRPC over `teleport-auth@<hex(cluster)>.teleport.cluster.local`.
  - `internal/fido2/` — Pure-Go CTAP2 / FIDO2 HID stack over Linux `/dev/hidraw*` (self-contained canonical CBOR, CTAPHID framing, PIN/UV Auth Protocol v1 & v2, `GetAssertion`/`GetNextAssertion`).
  - `internal/store/` — `~/.tsh`-compatible (`$TELEPORT_HOME`) credential/profile store (`0600` private keys, `flock`-locked `known_hosts`, `ssh-agent` support, `file`/`openssh`/`kubernetes` identity export).
  - `internal/ui/` — Adaptive terminal UX (TrueColor/ANSI/`NO_COLOR`, UTF-8 rounded boxes with ASCII fallback, Braille TTY spinners, grouped `--help` renderer, structured error callouts).
  - `internal/cli/` & `cmd/neo-login/` — `neo-login` CLI (`login`, `logout`, `headless approve|deny`, `version`) with full `tsh login`/`logout` flag parity (~8.7 MB stripped vs. `tsh` 141.5 MB; ~5.4 ms cold start vs. `tsh` 317.5 ms).

## Session Learnings & Quirks (Live-Verified on Teleport v18.11.16)

- **Spec gap — `CreateAccessRequestV2` (`Metadata.Name`):** Teleport v18.11.16 rejects an empty `Metadata.Name` with gRPC error `missing parameter Name` (even though `01-protocol-spec.md` §5.4 says the server generates a ULID). Always populate `Metadata.Name` with a CSPRNG UUIDv4 (compatible with both v18 and v19).
- **Harness binaries & isolation:** System `/usr/local/bin/teleport` is Enterprise and fails without a license; use the Community/OSS binaries under `/tmp/opencode/oss/teleport/` (`TELEPORT_BIN`, `TSH_BIN`). Always isolate tests with a dedicated `TELEPORT_HOME` and custom ports (`HARNESS_WEB_PORT`, `HARNESS_AUTH_PORT`, `HARNESS_SSH_PORT`) if port `3080` is busy, and tear down with `client-spec/harness/stop-cluster.sh --clean`.
- **TOTP replay protection:** Back-to-back logins (or login right after cluster signup) within the same 30s TOTP window are rejected by the server; automated tests must wait for the next 30s window on retry.
- **WebAuthn JSON encoding split:** Server `webauthn_challenge` fields (`publicKey.challenge`, `allowCredentials[].id`) are **standard base64**, while client `webauthn_challenge_response` fields (`id`, `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle`) and `clientDataJSON.challenge` MUST be **unpadded base64url** (`RawURLEncoding`).
- **Linux `hidraw` CTAPHID writes:** Writing to `/dev/hidraw*` (`*os.File`) requires prepending a `0x00` report ID byte (65 bytes for a 64-byte CTAPHID packet). When `/dev/hidraw*` returns `EACCES`, fall back seamlessly to Browser MFA in `--mfa-mode=auto` or surface a Linux udev hint.
- **Headless auth invariants (v1.2):** Derive `headless_id` as SHA-256 UUIDv5 over `16 zero bytes || sshPublicKey` (verified against `fixtures/headless_auth_id_vector.json`); use ≥185s HTTP timeout on blocking `POST /webapi/headless/login`; query base `/webapi/ping` (not `/webapi/ping/headless`, which omits fields on v18); never persist headless keys/certs/profiles to disk or `ssh-agent`.
- **`~/.tsh` interop check:** Writing standard `~/.tsh` layout (`<proxy>.yaml`, `current-profile`, `keys/<proxy>/<user>{,.pub,.key,.crt}`, `keys/<proxy>/<user>-ssh/<cluster>-cert.pub`, `cas/<cluster>.pem`, `certs.pem`, `known_hosts`) enables quick cross-verification with official `tsh status` and `tsh ls`.
