# 00 — Overview & Scope

## 1. Purpose and baseline

This pack specifies the **server-facing protocol contract and verification harness** for building new Teleport clients (CLI, TUI, desktop, or web) without reading Teleport's Go implementation. It was traced against the checkout at `gravitational/teleport` commit `1283425b60e` (`api.Version = 19.0.0-prealpha.2`, `api/version.go`). The live verification harness and captured fixtures were generated with **Teleport Community v18.11.16** (`cdn.teleport.dev/teleport-v18.11.16-linux-amd64-bin.tar.gz`) because the preinstalled Enterprise binary on this machine refuses to start without a license file. **v1.1** adds WebAuthn MFA, passwordless login, and browser MFA wire schemas/fixtures on top of the v1 baseline; the harness suite remains v1 (`10/10`), and v1.1 additions are validated by `proto-minimal/` + captured fixtures. Version differences are called out in `03-open-questions-and-quirks.md`.

No Teleport source files are modified. Everything in this directory is derived from the repository and live-captured server responses.

## 2. Fixed architecture boundary

```
┌──────────────────────────── New client (untrusted, replaceable) ───────────────────────────┐
│  UX shell (CLI/TUI/GUI)  ──►  tiny protocol core  ──►  local loopback helper (optional)     │
└───────────────────────────────────┬───────────────────────────────┬────────────────────────┘
                                    │ HTTPS (public web cert)       │ mTLS TLS-routing (cluster CA)
                                    ▼                               ▼
                      Proxy Web/ALPN listener, port 443 (or 3080 in harness)
                     ┌───────────────────────────────────────────────────────────────┐
                     │ TLS ClientHello routing: SNI + ALPN (lib/srv/alpnproxy)       │
                     │  http/1.1,h2 ──► WebAPI (lib/web/apiserver.go)                 │
                     │  teleport-auth@<hex-cluster> ──► Auth gRPC (proto.AuthService) │
                     │  teleport-proxy-ssh-grpc ──► TransportService (ProxySSH)        │
                     │  teleport-proxy-ssh ──► SSH proxy subsystem / direct-tcpip      │
                     │  kube-teleport-proxy-alpn.* SNI ──► Kube proxy                   │
                     │  teleport-<db> ALPN ──► DB TLS proxy                            │
                     │  http/1.1,h2 with app route cert / app SNI ──► App proxy        │
                     └───────────────────────────┬───────────────────────────────────┘
                                                 ▼
                         Fixed Teleport Auth Service + cluster agents
                         (User/Host CAs, RBAC, sessions, access requests, reverse tunnel)
```

**Fixed backend (not replaced):** Teleport Auth + Proxy, including their CA keys, RBAC, reverse tunnel, WebAPI, ALPN router, Auth gRPC `proto.AuthService`, Proxy gRPC `teleport.transport.v1.TransportService`, SSH proxy, Kube/DB/App proxies. The client only speaks the wire protocols documented in `01-protocol-spec.md`.

**Client-owned:** UX, local credential storage, key generation, profile/multi-cluster state, optional local loopback tunnel helpers, error presentation, re-auth orchestration.

**Boundary assumptions:**
- The proxy is reached on its **single multiplexed web/TLS listener** (`ProxySettings.TLSRoutingEnabled == true`). This is the default when `auth_service.proxy_listener_mode: multiplex` (`lib/web/proxy_settings.go:buildProxySettingsV2`, `lib/web/apiserver.go:ping`). Legacy separate-port routing is explicitly out of v1 scope; clients MUST fail closed with a clear message if `tls_routing_enabled` is false.
- HTTP WebAPI requests verify the proxy's **web certificate** against the OS trust store (or explicit `--insecure` in test-only flows). gRPC/ALPN connections use **cluster CA trust** and an encoded-cluster SNI (see §4 of `01-protocol-spec.md`).
- The client cert is the user's short-lived X.509 mTLS certificate issued by the cluster User CA.

## 3. v1 capability scope

| Area | Included in v1 | Primary transport |
|---|---|---|
| Discovery | `GET /webapi/ping`; auth type, second factor mode, SSO connector metadata, `cluster_name`, `proxy.tls_routing_enabled`, proxy addresses, version, MOTD flag | HTTPS WebAPI |
| Local auth | username + password (+ TOTP or WebAuthn challenge/response), new keypair generation, CSR/public-key submission, cert retrieval | HTTPS WebAPI `/webapi/mfa/login/{begin,finish}` |
| WebAuthn MFA (v1.1) | WebAuthn credential-assertion challenge/response for local login and per-session MFA (`ChallengeExtensions` incl. user verification/scope/reuse), local user only; no U2F-only path | HTTPS WebAPI begin/finish + Auth gRPC `CreateAuthenticateChallenge` / `GenerateUserCerts.MFAResponse` |
| Passwordless (v1.1) | Username-less resident-key/discoverable WebAuthn login via `passwordless:true` challenge, user resolved from assertion `userHandle`; requires WebAuthn + `allow_passwordless` | HTTPS WebAPI begin/finish |
| Browser MFA (v1.1) | CLI/desktop login completed by authenticating in a browser session and returning an encrypted WebAuthn assertion to a loopback callback; requires WebAuthn device + `allow_cli_auth_via_browser` | HTTPS WebAPI `login/begin`, authenticated `mfa/authenticatechallenge`, `PUT /webapi/mfa/browser/:request_id`, `login/finish` |
| SSO auth | OIDC / SAML / GitHub browser flow initiated by console endpoints; localhost callback; encrypted response; cert retrieval | HTTPS WebAPI `/webapi/{oidc,saml,github}/login/console`, browser redirect to Proxy callback, AES-GCM encrypted redirect to client |
| Resources | List/search SSH nodes; basic metadata for Kubernetes clusters, databases and web apps; label filters, keyword search, predicate expressions, pagination | gRPC `proto.AuthService/ListUnifiedResources` |
| SSH | Non-interactive exec, interactive PTY/shell, env, port forwarding (`direct-tcpip`), agent forwarding | gRPC `teleport.transport.v1.TransportService/ProxySSH` over ALPN `teleport-proxy-ssh-grpc`; optional proxy subsystem/SSH-over-ALPN `teleport-proxy-ssh` |
| Local tunneling | Loopback TCP/TLS listener that upgrades external tools (system `ssh`, `kubectl`, DB clients) to the Proxy's TLS/ALPN router | Local helper + mTLS ALPN to Proxy |
| Access Requests | List/filter/paginate, create, inspect state/reviews, update state (approve/deny/cancel), query requestable-role capabilities | gRPC `proto.AuthService/*` |

### Explicit cutlist (NOT specified, do not pull in)

- `tsh` CLI flags, subcommand hierarchy, output formatting, config files, or auto-update behavior.
- Teleport Connect Electron/`tshd` architecture and desktop UI.
- Cloud CLI wrappers: AWS/GCP/Azure credential helpers (`tsh aws`, `gcloud`, `az`), app AWS credential process, Roles Anywhere.
- PIV/PKCS11/HSM smartcards, hardware-key attestation, FIPS mode, PIV PIN caching.
- WebAuthn device registration/creation and device management, U2F-only devices, hardware-key attestation/PIV/FIPS, headless authentication, SSO MFA (`sso_challenge`/`sso_response`), and browser-MFA UI implementation (v1.1 specifies only the wire protocol for WebAuthn MFA, passwordless, and browser MFA; SSO MFA remains out of scope).
- Legacy pre-ALPN/separate-port routing, reverse-tunnel/peer/relay protocols, node/agent joining RPCs.
- Desktop Access (Windows/Linux desktops), Git servers, MCP, Databases/Kube application data-plane sessions (only basic resource metadata and local TLS/ALPN tunnel mechanics are specified).
- `tctl` admin RPCs, role/user CRUD, CA rotation, session recording/playback, audit event search.
- Full protobuf surface: `proto-minimal/` contains only the RPCs/messages/fields needed by v1; unknown/omitted fields are simply not parsed.

## 4. Why `tsh` is huge, and binary-size strategy

Measured on this machine (unstripped distribution binaries, Teleport v18.11.16):

- `tsh`: **142 MB**; `teleport`: **373 MB** (Community), **427 MB** (Enterprise).
- The legacy protocol surface alone is huge: `api/proto/teleport/legacy/client/proto/authservice.proto` is **4,042 lines** and `api/proto/teleport/legacy/types/types.proto` is **9,970 lines**; generated `api/client/proto/authservice.pb.go` is **71,766 lines**.

Major contributors linked into `tsh` today (traceable from imports in `tool/tsh/common`, `lib/client`, `api/client`):
- Kubernetes `client-go`/kubeconfig libraries in `lib/kube/kubeconfig` and `tool/tsh/common/kube*.go`, plus a full Kubernetes API/protobuf surface.
- Cloud SDKs pulled by cloud credential wrappers and app/database helpers (hundreds of MB of generated AWS/GCP/Azure service types, e.g. visible in `go.mod` and `tool/tsh/common/aws_profile.go`, `lib/cloud/...`).
- Huge legacy gRPC/protobuf tree (`proto.AuthService` with hundreds of RPCs and all resource schemas) plus gRPC/HTTP2 OpenTelemetry stacks.
- Database protocol clients/helpers and local-proxy machinery (`lib/client/db`, `lib/srv/alpnproxy`), web terminal/playback code, session recording, desktop/RDP, hardware-key/TPM/PKCS11 stacks.

**Minimal client core (recommended):**
- HTTPS JSON client with `ping`, local MFA login, SSO console/callback decrypt, and target metadata retrieval.
- Minimal gRPC/protobuf codec containing only `proto-minimal/` (`AuthService` subset + `TransportService.ProxySSH`), or even a hand-written protobuf/gRPC encoder in a non-Go language.
- X.509/SSH certificate parsing (ASN.1 OIDs/Subject fields + OpenSSH cert format) and SSH client protocol (`x/crypto/ssh` equivalent or system `ssh`).
- Tiny loopback TCP forwarder that wraps each connection in mTLS + SNI + ALPN.

**Heavy capabilities delegated to OS tools instead of linked:**
- **SSH UX:** system `ssh` via `ProxyCommand` (helper pipes stdio through `TransportService.ProxySSH`) with generated cert/key/host-CA files; or native in-process SSH only for the small set of needed features.
- **Kubernetes:** emit a standard kubeconfig pointing at the cluster/proxy with `tls-server-name`, client cert/key, and CA; no `client-go` linkage. Optional local TLS/ALPN forwarder for environments needing loopback endpoints.
- **Databases:** loopback local TLS forwarder + database cert; use system `psql`/`mysql`/etc. No DB protocol implementation in the client.
- **SSO:** system browser; standard library HTTP/TLS + AES-GCM for callback decryption.
- **WebAuthn / passwordless / browser MFA (v1.1):** delegate credential creation/assertion to the OS/browser WebAuthn API or an external authenticator (no embedded FIDO2/COSE attestation library needed); browser MFA reuses the SSO loopback callback + AES-GCM decryption path.

**Two experimentation modes:**
1. **Pure standalone spec-to-binary:** each experiment implements everything (including minimal protobuf framing) in its target language from this directory only. Best for measuring size/latency and radical UX.
2. **Tiny reusable protocol core + thin UX shells:** build one small core library (HTTP + minimal gRPC + cert + SSH/tunnel primitives) per language; experiment with many UX shells on top. Recommended for faster iteration and comparable benchmarks.

## 5. Reference environment and quick start

- Harness: `harness/start-cluster.sh` starts a local Teleport Community cluster with `proxy_listener_mode: multiplex`, local auth with TOTP, seeded roles/user, and a test SSH node. It requires a Linux `teleport`/`tctl` binary (OSS/Community build; Enterprise builds need a license). `harness/README.md` documents env vars and failure modes.
- Conformance runner: `harness/verify.py --adapter <path>` runs the black-box suite against any adapter implementing the documented shell interface; it records per-test pass/fail, stripped binary size, and cold-start latency.
- Fixtures: `fixtures/` contains real captured `ping`, TOTP/WebAuthn/passwordless/browser-MFA login, certs, and access-request payloads from local test clusters, plus provenance notes.
- Open issues: see `03-open-questions-and-quirks.md` before making design decisions or large experiment runs.
