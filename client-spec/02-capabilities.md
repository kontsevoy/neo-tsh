# 02 — Capabilities, State Machines & Security Invariants

This document is UX-agnostic. It defines required behavior and state, not commands, screens, flags, or output formats.

## 1. User journeys and state machines

### 1.1 States

```
UNCONFIGURED ──(user enters proxy address)──► DISCOVERED
DISCOVERED ──(no usable credentials)──► UNAUTHENTICATED
UNAUTHENTICATED ──(local+TOTP, WebAuthn MFA, passwordless, browser MFA, or SSO success)──► AUTHENTICATED
AUTHENTICATED ──(select target/resource)──► ACTIVE_SESSION  (SSH/Kube/DB/local tunnel)
ACTIVE_SESSION ──(session ends)──► AUTHENTICATED
AUTHENTICATED ──(cert near/after expiry, logout, revoked lock)──► EXPIRED_OR_LOCKED
EXPIRED_OR_LOCKED ──(successful re-auth)──► AUTHENTICATED
EXPIRED_OR_LOCKED ──(cert remains invalid after re-auth attempt)──► UNAUTHENTICATED / error
```

- **DISCOVERED** requires successful `GET /webapi/ping`; store proxy addresses, cluster name, `tls_routing_enabled`, auth type, `second_factor`, `preferred_local_mfa`, `allow_passwordless`, `webauthn.rp_id`, SSO connector metadata, server version, `default_session_ttl`, `device_trust` hint. If `tls_routing_enabled` is false → unsupported (ALPN TLS routing required), fail closed. Offer local WebAuthn/passwordless login only when the server advertises WebAuthn capability (`webauthn.rp_id`, allowed second factor) and `allow_passwordless` for passwordless; treat a challenge containing only unadvertised/unsupported modes (e.g. SSO MFA) as unsupported rather than silently downgrading.
- **UNAUTHENTICATED → AUTHENTICATED** must complete one of:
  - Local TOTP: username+password, TOTP challenge (`/webapi/mfa/login/begin` → `/webapi/mfa/login/finish`), fresh keypair, certificate validation.
  - Local WebAuthn MFA (v1.1): username+password begin → `webauthn_challenge` → authenticator assertion → finish with `webauthn_challenge_response`, fresh keypair, certificate validation. If the response offers both TOTP and WebAuthn, choose one offered method; never ignore a challenge when MFA is required.
  - Passwordless (v1.1): `passwordless:true` begin → discoverable WebAuthn assertion with `userHandle` → finish with empty user; username comes from the authenticated response, then certificate validation.
  - Browser MFA (v1.1): begin with loopback callback URL → browser opens `/web/mfa/browser/<requestId>` and authenticates in a web session → browser returns encrypted assertion to loopback callback → decrypt/unmarshal → finish with `browser_response`; enforce callback validation and timeouts.
  - SSO: console login endpoint → browser IdP → loopback callback with AES-GCM response → cert validation.
  - Existing valid local credential restore: load profile + cert/key + trusted CAs, verify cert/key match, cert not expired/not revoked-by-lock, cluster name matches, host CAs present; otherwise go to EXPIRED_OR_LOCKED.
- **AUTHENTICATED** exposes: list/search resources, list/create/inspect access requests, start SSH/Kube/DB/local tunnel sessions, optional target-scoped cert issuance (`GenerateUserCerts` with `Usage` target). Per-session MFA may require TOTP or WebAuthn (`CreateAuthenticateChallenge` → `GenerateUserCerts` with `Purpose=SINGLE_USE_CERTS`); if the challenge offers WebAuthn, perform the WebAuthn assertion and send `MFAAuthenticateResponse.Webauthn`; do not fall back to an unoffered method.
- **ACTIVE_SESSION** requires verified node host certificate (SSH), verified proxy/server certificate, least-privilege credentials, and bounded lifetimes; session end never deletes login credentials unless requested.
- **EXPIRED_OR_LOCKED** includes: cert expiry, clock skew detection, missing/invalid cluster CA, server `PermissionDenied` for expired identity, revoked access request, lock, MFA-required target, device-trust requirement, or server-side auth rejection. Must surface reason and require explicit re-auth; MUST NOT silently fall back to unencrypted/insecure transport.

### 1.2 Journeys

1. **First run:** prompt for proxy → ping + TLS verification → detect auth type → run local or SSO login → persist profile/keys/CAs (0600) → show authenticated summary (username, cluster, roles, allowed logins from cert, expiry) → resource list.
2. **Returning run:** load profile; ping (to refresh addresses/clock/auth settings); validate stored cert/key/CA; if valid, authenticated; if expires soon, proactively re-auth; preserve multi-cluster profile entries.
3. **Resource discovery/search:** choose cluster/site → call `ListUnifiedResources` with `Kinds` (`node`,`kube_cluster`,`db`,`app`) and optional labels/keywords/predicate/sort → paginate with `NextKey` → present resources with name, labels, protocol/URI/public address, allowed logins (for nodes), requestable hint; RBAC-limited response is normal (only permitted resources).
4. **SSH exec / interactive / forwarding:** select node+login → (optional per-session MFA: `IsMFARequired` → TOTP or WebAuthn challenge → single-use cert) → `TransportService.ProxySSH` stream → SSH handshake with user SSH cert + host-CA validation → exec/PTY/direct-tcpip → exit status. For external `ssh`, helper via ProxyCommand (see protocol spec).
4a. **WebAuthn / passwordless / browser MFA login (v1.1):** honor cloud/cluster capability gates; verify challenge `rpId` equals `ping.auth.webauthn.rp_id` and WebAuthn origin matches proxy host; for passwordless reject missing/`discouraged` challenge and require `userHandle`; for browser MFA bind loopback callback, generate one-time 32-byte `secret_key`, open the browser URL, wait bounded by callback timeout (180s), decrypt only with the matching key, and close the listener on every exit path.
5. **Local tunnel:** request target-scoped TLS cert (`Usage=Kubernetes|Database|App`) → bind loopback listener → on each tool connection wrap TLS with cluster SNI/ALPN + client cert → validate server cert → stream bytes; print/emit only connection info needed by the external tool.
6. **Access Request:** list pending/approved/denied via `ListAccessRequests`; create via `CreateAccessRequestV2` (roles or resource IDs + reason); inspect via filter ID; optionally poll until resolved; after approval reissue login certs with `AccessRequests:[id]`; update state only for permitted reviewers/requesters.
7. **Logout / expiry:** delete local private material and trusted CAs for selected profile (or all), close tunnels; on expiry, clear active session tokens and enter EXPIRED_OR_LOCKED.

### 1.3 Multi-cluster and profile model

- A profile keyed by proxy hostname (port default 443; harness `localhost:3080`) stores: `web_proxy_addr`, `ssh_proxy_addr`, `kube_proxy_addr`, `postgres_proxy_addr`, `mysql_proxy_addr`, `user`, `cluster` (selected site/leaf), `tls_routing_enabled`, `tls_routing_conn_upgrade_required`, `auth_connector`, `load_all_cas`, `private_key_policy`, `sso_host`, `ssh_dial_timeout`; optional relay fields (v1 ignores relays).
- Each profile has current username and per-cluster cert material (root cluster + leaf clusters), trusted Host CA set (TLS certs + SSH checking keys) for root and known leaf clusters, and `ActiveRequests`.
- Multiple clusters: selecting a leaf cluster means issuing certs with `RouteToCluster=<leaf>` from root auth (`GenerateUserCerts`), and validating proxy/leaf server certs against the corresponding Host CA; never mix CAs between clusters.

## 2. Local state & credential storage requirements

- **Private keys:** generate CSPRNG keys; never log private keys, passwords, TOTP seeds/codes, session tokens, or decrypted SSO responses. Store private keys only in files with mode `0600` (or OS keychain/keystore); directories `0700`. Public certs/CA files may be `0640` (reference uses `0600` for keys and `0640` for certs/known_hosts, `lib/client/keystore.go`, `lib/client/trusted_certs_store.go`).
- **Atomic writes + locking:** write via temp file + rename, fsync as needed; lock shared `known_hosts`/profile updates to avoid concurrent corruption (reference uses file locks with timeout, `lib/client/trusted_certs_store.go:addKnownHosts`).
- **File inventory (clean-slate allowed):** at minimum profile metadata, TLS private key + cert, SSH private key + user cert, trusted Host CA TLS PEM(s), SSH Host CA authorized_keys, optional per-target certs (kube/db/app), known-hosts line(s). Do not store plaintext password or TOTP secret; do not persist SSO callback secret beyond ceremony.
- **SSO callback and browser MFA callback:** bind only loopback; validate `secret_key`/`response`; enforce timeout 180s; close listener immediately; use one-time random 32-byte AES-GCM key; never reuse callback URL/secret. Browser MFA callback body is a `CLILoginResponse` JSON payload whose `browser_mfa_webauthn_response` carries the WebAuthn assertion; never accept an unencrypted assertion, mismatched `secret_key`, arbitrary redirect target, or non-loopback callback by default.
- **WebAuthn credentials:** private keys/passkeys remain in the OS/browser/external authenticator; the client stores only issued Teleport certs/keys and never prompts for or transmits WebAuthn secrets. Challenge/response values may be logged only with explicit redaction; do not persist assertions or callback ciphertexts.
- **Local tunnel:** bind loopback only (`127.0.0.1`/`::1`); reject non-loopback unless explicit unsafe opt-in with warning; verify upstream TLS certificate (cluster Host CA for cluster-SNI, system roots for web-cert mode); do not expose proxy credentials to the local client beyond the listener (no open proxy to arbitrary destinations); close listeners on exit; clean temp cert/key/kubeconfig files (0600).
- **Clock:** use system clock; detect `NotBefore` in future/`NotAfter` past; allow small skew only if cert validity permits (Teleport sets NotBefore 1 minute in past). Never disable verification to work around clock issues except explicit test flag.

## 3. Security invariants & negative requirements checklist

MUST:
1. Verify proxy web TLS certificate on all WebAPI calls (OS trust store; SNI proxy host) before sending passwords, TOTP codes, public keys, or SSO callback URLs. Fail closed on verification error.
2. Verify server certificates on all cluster-CA mTLS connections against the cluster Host CA TLS certs from trusted login response; set `ServerName`/SNI to `<hex(cluster)>.teleport.cluster.local`; require DNS SAN match (`*.teleport.cluster.local` / `teleport.cluster.local`). Pin/verify `identity.TeleportCluster`/issuer cluster consistency when parsing peer certs.
3. After login/reissue, verify: cert/key public key match; X.509 and SSH cert usernames equal requested user; certificate issuer is expected cluster User CA (or host CA for host certs); cert is unexpired; SSH cert type is user cert and KeyId matches; reject mismatched/invalid certs before persisting.
4. Present the user TLS cert on every mTLS connection; present the SSH user cert for SSH; never downgrade to unauthenticated SSH or plaintext HTTP for auth material.
5. Set ALPN routing protocol before `h2` where both are offered; verify negotiated ALPN on TLS connection; do not continue if server negotiates an unexpected protocol.
6. Verify target host keys in SSH sessions against trusted Host CA SSH keys (`@cert-authority` checking keys); reject unknown/untrusted host keys and mismatched hostnames. (Reference `lib/client/keyagent.go:HostKeyCallback`, `lib/utils/sshutils` host callback.)
7. On `MFARequired`/MFA challenge requirements, complete the offered TOTP or WebAuthn ceremony and send `MFAResponse` with `Purpose=SINGLE_USE_CERTS`; do not reuse expired/replayed TOTP codes or expired/reused WebAuthn challenges; honor `UserVerificationRequirement` (required ⇒ UV flag present); do not ignore `MFA_REQUIRED_YES`. For passwordless, reject missing/`discouraged` user-verification challenges and require the assertion `userHandle`; for WebAuthn login verify `rpId` matches the server RPID and origin host matches and never lower verification flags. Never bypass device trust/private-key policy errors; surface them.
8. Validate SSO callback URL rules server-side expectations: loopback host, exact `/callback`, exactly one `secret_key`, no fragment/userinfo; decrypt only with the matching one-time key; reject `err` responses.
9. Keep all local private material at `0600`/keychain; never write secrets to logs, terminal echo, temp files without cleanup, or command-line args visible to other users.
10. Enforce TLS 1.2+ (reference `utils.TLSConfig` sets MinVersion TLS1.2, disables session tickets) and honor server-provided timeouts/limits; bound response bodies (4 KiB error body, 30s IO timeouts).
11. Bind local proxies to loopback only; validate local proxy upstream verification; discard ping framing correctly on `-ping` ALPN; enforce max chunk framing (4-byte length, no integer overflow).
12. Treat RBAC `PermissionDenied` as final; do not retry with impersonation/alternate credentials; do not enumerate resources not returned by server.

MUST NOT:
- Accept self-signed/invalid proxy or server certs in normal mode; no silent `InsecureSkipVerify`.
- Send passwords/TOTP/codes over HTTP (TLS-only); fall back to legacy non-TLS-routing/separate-port mode in v1.
- Trust client-controlled certificate OIDs/SANs without from-CA validation; never construct certs locally.
- Persist passwords, TOTP seeds, SSO response plaintext, or reusable MFA responses beyond their intended lifetime.
- Log secrets, private keys, or raw cert/key material; redact tokens in errors.
- Allow non-loopback local listener by default or expose proxy credentials through an open forward proxy.
- Ignore expired certs, failed re-auth, or server errors; never downgrade MFA/device-trust/private-key-policy requirements. Never downgrade WebAuthn/passwordless/browser MFA to password-only or a less strict offered method, and never accept a browser MFA callback assertion from a non-loopback/unvalidated callback or without secret-key decryption.
- Use deprecated/hidden endpoints or `tctl` admin RPCs for user-facing actions; stay within v1 scope.

## 4. Appendix — optional `~/.tsh` interoperability format

Reference layout is documented in `api/utils/keypaths/keypaths.go` (file layout comment and helper functions), `api/profile/profile.go`, `lib/client/keystore.go`, `lib/client/trusted_certs_store.go`. A client may optionally read/write this format to interoperate with official `tsh`:

- Base directory `~/.tsh` (or `TELEPORT_HOME` environment variable). Permissions `0700` (`profileDirPerms`), key files `0600` (`keyFilePerms`), CA/known_hosts `0640`.
- `current-profile`: plain text name of current profile (proxy host without port, e.g. `localhost`).
- `<proxy-host>.yaml`: YAML profile (`api/profile/profile.go:Profile`). Relevant fields: `web_proxy_addr`, `ssh_proxy_addr`, `kube_proxy_addr`, `postgres_proxy_addr`, `mysql_proxy_addr`, `user`, `cluster`, `tls_routing_enabled`, `tls_routing_conn_upgrade_required`, `auth_connector`, `load_all_cas`, `mfa_mode`, `private_key_policy`, `ssh_dial_timeout`, `sso_host`, `scope`. **Quirk:** `Profile.saveToYaml` serializes untagged `Dir`/`MissingClusterDetails` (observed `dir: ""`, `missingclusterdetails: false` in live file); readers must ignore unknown keys.
- `keys/<proxy-host>/`:
  - `certs.pem` — legacy concatenated TLS CA certs for proxy's clusters; `cas/<cluster>.pem` — per-cluster TLS Host CA certs (read preferred; write both for compatibility).
  - `<username>` — SSH private key; `<username>.pub` — SSH public key; `<username>.key` — TLS private key; `<username>.crt` — TLS leaf cert PEM (legacy `<username>-x509.pem` for v16 and older also read by reference; write `.crt`).
  - `<username>-ssh/<cluster>-cert.pub` — SSH user certificates per cluster (file contents = authorized_keys cert line; filename uses cluster name).
  - `<username>-db/<cluster>/<service>.crt` + `.key`, `<username>-kube/<cluster>/<kube>.cred` (combined TLS key+cert) and `*-kubeconfig`, `<username>-app/<cluster>/<app>.crt` + `.key` — optional target creds.
- `known_hosts`: OpenSSH `@cert-authority <hosts> <authorized_key> type=host` lines (`lib/sshutils/marshal.go:MarshalKnownHost`). Hosts list includes proxy host, cluster name, `*.<cluster>`; example live: `@cert-authority localhost,local.teleport.test,*.local.teleport.test ssh-ed25519 AAAA... type=host`. Used to verify node host certs and proxy host certs; comment is URL-encoded query (`type=host`).
- Optionally write `keys/<proxy>/<user>-kube/...` kubeconfig with `tls-server-name` = `kube-teleport-proxy-alpn.<proxyHost>` and CA/cert/key data; this is how official `tsh` interoperates with `kubectl`.
- Reading old `known_hosts` formats or missing `cas/` must fall back to `certs.pem`; never trust entries for other proxy hosts/clusters. Unknown files in `~/.tsh` must be preserved.
