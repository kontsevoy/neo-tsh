# Experiment Brief — <EXPERIMENT NAME>

You are building a **new user-facing Teleport client** from the specification pack in `./client-spec` only. You must not read or copy Teleport's Go source code. The backend is a fixed Teleport Auth+Proxy service; do not change it.

## Target
- **Language / framework:** <LANGUAGE, STANDARD LIBRARY vs LIBRARIES, TARGET OS/ARCH>
- **UX paradigm / vision:** <RADICALLY NEW CLI / TUI / DESKTOP / WEB UX; what makes it different from `tsh`/Connect/Web UI; core user journeys>
- **Scope (v1 baseline + optional v1.1 extensions):** discovery/`ping`, local user+password+TOTP login, OIDC/SAML/GitHub SSO browser flow, resource list/search (SSH nodes + basic Kube/DB/app metadata), SSH exec/PTY/port-forward, local TLS/ALPN tunnel for external `ssh`/`kubectl`/DB clients, Access Requests list/create/inspect. **v1.1 optional extensions** (schemas/fixtures in `01-protocol-spec.md` §3.3–3.5 and `proto-minimal/`): WebAuthn MFA (login + per-session), passwordless login, browser MFA. Do not implement cloud CLI wrappers, WebAuthn device registration/management, PIV/HSM/FIPS, U2F-only, headless authentication, SSO MFA, desktop access, legacy non-ALPN routing, or `tsh` flag/command clones.
- **Binary-size budget:** <TARGET MB STRIPPED> (baseline `tsh`: 141.53 MB; report original and stripped bytes/MB).
- **Cold-start budget:** <TARGET MS> (baseline `tsh` median `list-nodes`: ~156 ms).
- **Local credential storage:** clean-slate allowed; optional `~/.tsh` interop per `02-capabilities.md` appendix.
- **Constraints:** no Teleport repo imports; keep secrets 0600/loopback-only; fail closed on TLS/cert/host verification; no silent downgrade; report spec gaps instead of guessing.

## Required reading (in order)
1. `00-overview-and-scope.md` — boundary, scope/cutlist, binary-size strategy.
2. `01-protocol-spec.md` — wire contract (HTTP/gRPC/ALPN/SNI/certs/SSH/errors).
3. `02-capabilities.md` — journeys/state machines/storage/security invariants.
4. `03-open-questions-and-quirks.md` — known ambiguities before you guess.
5. `proto-minimal/` + `MAPPING.md` — only wire messages/RPCs you need.
6. `fixtures/` — real captured examples.
7. `harness/README.md` — start cluster + adapter interface + `verify.sh`.

## Definition of done / validation
1. Implement adapter executable per `harness/README.md` (login, list-nodes, ssh-exec, request-create/show/list, invalid-cert-check, binary-path, version).
2. Start harness cluster: `TELEPORT_BIN=<community teleport> ./client-spec/harness/start-cluster.sh` (needs `zbarimg` for TOTP; see README).
3. Run `./client-spec/harness/verify.sh --adapter <your adapter> --binary <your binary> --out <report.json>`.
4. All 10 conformance tests must pass (including `ssh_pty`, `port_forward`, `rbac_deny`, `invalid_cert`, `expired_cert`, and `local_tunnel`). Report binary size (stripped bytes/MB) and cold-start latency from the JSON report.
5. If the spec is insufficient/contradictory/ambiguous: **stop and report a spec gap** with exact file/section and your proposed clarification; do not silently invent protocol details.

## Deliverables
- Source + build instructions for the client.
- Adapter executable path and a `verify.sh` JSON report.
- Short UX demo (script/recording/description) and size/latency summary vs `tsh` baseline.
- List of any spec gaps encountered.
