# 01 — Protocol Specification (v1.1)

Citations are paths relative to `teleport.git/`. Unless noted: HTTPS JSON endpoints require `Content-Type: application/json` (`lib/httplib/httplib.go:readJSON`), success is HTTP 200 JSON, and non-200 errors use `{"error":{"message":"..."}}` (`api/client/webclient/webclient_test.go`, `trace.WriteError`). Verified live against Teleport Community v18.11.16 (v1 plus v1.1 WebAuthn MFA, passwordless, and browser MFA flows); source baseline is checkout `1283425b60e` (v19.0.0-prealpha.2). Sections marked **(v1.1)** are additions beyond the v1 harness scope.

## 1. Discovery — `GET /webapi/ping`

Request `GET https://<proxy-host>:<web-port>/webapi/ping` (optional query `agent_update_group`, `agent_update_id`; `api/client/webclient/webclient.go:Ping`). Verify the proxy **web certificate** against the OS trust store (test-only insecure mode for local self-signed clusters). Variants: `GET /webapi/ping/:connector` (per-connector settings, `lib/web/apiserver.go:pingWithConnector`), `GET /webapi/find` (agent-oriented subset, `lib/web/apiserver.go:find`), `GET /webapi/motd` (`{"Text":"..."}`, `api/client/webclient/webclient.go:MotD`).

Response (`api/client/webclient/webclient.go:PingResponse`):

| Field | Type | Meaning |
|---|---|---|
| `auth` | object | `AuthenticationSettings` (below) |
| `proxy` | object | `ProxySettings` (below) |
| `server_version` | string | Proxy version |
| `min_client_version` | string | Min client semver |
| `auto_update` | object | `{tools_version, tools_auto_update, agent_version, agent_auto_update, agent_update_jitter_seconds}` |
| `cluster_name` | string | Root cluster name |
| `automatic_upgrades` | bool | Feature flag |
| `edition` | string | `oss`, `ent`, or `community` |
| `fips` | bool | FIPS build |

`proxy` (`api/client/webclient/webclient.go:ProxySettings`, `lib/web/proxy_settings.go:buildProxySettings*`):
- `tls_routing_enabled` (bool): v1 requires `true`; otherwise fail closed ("TLS routing required").
- `ssh.listen_addr`, `ssh.tunnel_listen_addr`, `ssh.web_listen_addr`, `ssh.public_addr`, `ssh.ssh_public_addr`, `ssh.ssh_tunnel_public_addr`, `ssh.dial_timeout` (Go duration integer nanoseconds).
- `kube.enabled`, `kube.listen_addr`, `kube.public_addr`.
- `db.postgres_listen_addr`, `db.postgres_public_addr`, `db.mysql_listen_addr`, `db.mysql_public_addr`, `db.mongo_listen_addr`, `db.mongo_public_addr`.
- `scopes_enabled` (bool), `group_id` (string).
In multiplex mode all `listen_addr` values equal the web listener (`lib/web/proxy_settings.go:buildProxySettingsV2`).

`auth` (`api/client/webclient/webclient.go:AuthenticationSettings`, populated in `lib/web/apiserver.go:getAuthSettings`, `localSettings`, `oidcSettings`, `samlSettings`, `githubSettings`):
- `type`: `local`, `oidc`, `saml`, or `github`.
- `second_factor`: legacy string: `off`, `otp`, `u2f`, `webauthn`, `on`, `optional` (`api/constants/constants.go:SecondFactorType`); `preferred_local_mfa`; `allow_passwordless`; `allow_headless`.
- `local.name`: local connector name (e.g. `local`, `passwordless`, `headless`, or empty = default local).
- `oidc`: `{name, display, IssuerURL}` (note Go fields `IssuerURL`/`SSO`/`EndpointURL` lack JSON tags); `saml`: `{name, display, singleLogoutEnabled, SSO}`; `github`: `{name, display, EndpointURL}`.
- `webauthn`: `{rp_id}`; `u2f`: `{app_id}`.
- `private_key_policy`, `piv_slot`, `piv_pin_cache_ttl` (ns), `device_trust: {disabled, auto_enroll}`, `has_motd`, `load_all_cas`, `default_session_ttl` (Go duration string, e.g. `"12h0m0s"`; `api/types/duration.go:Duration.MarshalJSON`), `signature_algorithm_suite`, `scopes` (`enabled`/`disabled`/`unknown`).

For v1 local+TOTP, require `auth.type == "local"` and `auth.second_factor` in `otp`/`on`/`webauthn` (the server still sends TOTP challenge when TOTP is enabled); if `second_factor` is `webauthn` only, local TOTP is unsupported. For **v1.1 WebAuthn/passwordless**, require `auth.type == "local"`, WebAuthn enabled for local second factor (`webauthn` or `on`; no WebAuthn configured means WebAuthn login is unavailable), and a non-empty `auth.webauthn.rp_id`; clients MUST use that `rp_id` for the WebAuthn ceremony and reject a challenge whose `rpId` differs. `auth.allow_passwordless == true` gates passwordless login (server default: `true` when WebAuthn is configured). `allow_cli_auth_via_browser` is **not** advertised in `ping`; browser MFA is available only when the cluster enables it (`auth_service.authentication.allow_cli_auth_via_browser: true`, which requires WebAuthn) AND the client supplies `browser_mfa_tsh_redirect_url`; otherwise only regular WebAuthn/TOTP/SSO challenges are returned. `auth.device_trust.disabled == false` may block cert issuance; clients do not implement device trust and MUST surface the server error.

## 2. Transport, TLS and ALPN multiplexing

All v1 traffic goes to the Proxy **web listener** (`ProxySettings` addresses; port 443 in production, 3080 in harness). The ALPN router reads the TLS ClientHello without terminating, routes by SNI/ALPN, then either terminates TLS itself or forwards raw TLS (`lib/srv/alpnproxy/proxy.go:handleConn`, `getHandlerDescBaseOnClientHelloMsg`, `lib/service/service.go:setupALPNRouter`).

### 2.1 Two trust modes

1. **Web certificate mode (WebAPI):** SNI = proxy public hostname; verify the certificate against the OS trust store (or explicit insecure mode for local test clusters). No client certificate is required for `/webapi/ping` and login endpoints. `kube-teleport-proxy-alpn.` SNI is also a special case (see 2.4).
2. **Cluster-CA mTLS mode (gRPC, SSH-gRPC, kube, app):** SNI = `<hex(clusterName)>.teleport.cluster.local`, computed by `api/utils/cluster.go:EncodeClusterName` as `hex(clusterName) + "." + constants.APIDomain` (`teleport.cluster.local`). Verify server certs against the cluster Host CA TLS certs returned at login in `host_signers[].tls_certs`; proxy/agent identities are signed by the Host CA and have DNS SANs `*.teleport.cluster.local` and `teleport.cluster.local` (`lib/auth/auth.go:DefaultDNSNamesForRole`). Present the user TLS certificate as the client certificate. This is `KeyRing.TeleportClientTLSConfig` (`lib/client/interfaces.go:clientTLSConfig`) and server-side `ClientTLSConfigGenerator` (`lib/auth/client_tls_config_generator.go:GetConfigForClient`, `verifyPeerCert`).
   - Server-side client-cert verification also checks `identity.TeleportCluster == issuer cluster`, that CA type matches primary role (Host CA for builtin roles, User CA for user roles), and rejects invalid certs (`verifyPeerCert`). First connection to a cluster may use SNI without encoded cluster for legacy fallback; v1 clients MUST always encode cluster name in SNI.

### 2.2 ALPN protocol table

Exact strings from `lib/srv/alpnproxy/common/protocols.go` and `api/constants/constants.go`:

| Purpose | ALPN (offer order) | Server routing | Certificate / auth |
|---|---|---|---|
| WebAPI HTTP | `http/1.1`, `h2` | `MatchByProtocol(http/1.1,h2)` → web handler, TLS terminated (`lib/srv/alpnproxy/proxy.go:634`) | web cert; no mTLS |
| Auth gRPC | `teleport-auth@<hex(cluster)>.teleport.cluster.local`, `h2` | `MatchByALPNPrefix("teleport-auth@")`, `ForwardTLS: true` → `AuthProxyDialerService` decodes cluster from ALPN and dials local/remote auth (`lib/srv/alpnproxy/auth/auth_proxy.go`) | cluster-CA SNI + user mTLS; auth TLS endpoint requires HTTP/2 (`lib/auth/middleware.go:223`) |
| Proxy SSH gRPC | `teleport-proxy-ssh-grpc`, `h2` | `MatchByProtocol`, `ForwardTLS: true` → `sshGRPCServer` with `ClientAuth=RequireAndVerifyClientCert` (`lib/service/service.go:6121-6127, 6931`) | cluster-CA SNI + user mTLS |
| SSH proxy (legacy/subsystem) | `teleport-proxy-ssh` | `MatchByProtocol`, TLS terminated by `proxySSHTLSConfig` (`NextProtos=[teleport-proxy-ssh]`) → SSH proxy server (`lib/service/service.go:6922`) | proxy identity cert; SSH user cert authenticates inside SSH |
| Kubernetes HTTP | SNI prefix `kube-teleport-proxy-alpn.` (ALPN usually `h2`/`http/1.1`) | SNI checked before ALPN (`shouldRouteToKubeService`), `ForwardTLS: true` → kube proxy (`lib/srv/alpnproxy/proxy.go:163,663`; `lib/service/service.go:6843`) | mTLS with kube TLS cert; server SNI is `kube-teleport-proxy-alpn.<proxyHost>` (`lib/client/api.go:GetKubeTLSServerName`) or `kube-teleport-proxy-alpn.teleport.cluster.local` when host is IP/empty |
| Databases | `teleport-postgres`, `teleport-mysql`, `teleport-mongodb`, `teleport-oracle`, `teleport-redis`, `teleport-sqlserver`, `teleport-snowflake`, `teleport-cassandra`, `teleport-elasticsearch`, `teleport-opensearch`, `teleport-dynamodb`, `teleport-clickhouse`, `teleport-spanner` | `MatchByProtocol`/`MatchByALPNPrefix("teleport-mysql")`; native-TLS DB protocols terminated once by proxy; DB cert route OID decides target (`lib/service/service.go:6453-6470`, `lib/srv/alpnproxy/proxy.go:645`) | mTLS with database cert (`Usage=Database`, `RouteToDatabase`); SNI = proxy host (web cert, OS trust) unless using L7 upgrade (see 2.5) |
| Apps | `http/1.1`, `h2` with app certificate/SNI | app proxy routes by `RouteToApp` OIDs / SNI | mTLS app cert (`Usage=App`, `RouteToApp`) |
| Local ALPN tunnel (TCP/MCP) | `teleport-tcp`, `teleport-mcp`, `teleport-app-https-ping` | handled by proxy web handler/listeners (`lib/service/service.go:5953-5960, 6888`) | depends on service |

`-ping` variants: protocols supporting ping are `teleport-postgres`, `teleport-mysql`, `teleport-mongodb`, `teleport-oracle`, `teleport-redis`, `teleport-sqlserver`, `teleport-snowflake`, `teleport-cassandra`, `teleport-elasticsearch`, `teleport-opensearch`, `teleport-dynamodb`, `teleport-clickhouse`, `teleport-spanner`, `teleport-tcp`, `teleport-mcp`, `teleport-app-https-ping` (`lib/srv/alpnproxy/common/protocols.go:ProtocolsWithPingSupport`). For long-lived connections, offer `<proto>-ping` before `<proto>` (`ProtocolToStringsWithPing`). With a `-ping` negotiated ALPN, both sides wrap data in `api/utils/pingconn` framing: **4-byte big-endian length prefix** per payload; length 0 is a ping (discarded by reader); ping packets are sent every `defaults.ProxyPingInterval` = 30s (`lib/web/conn_upgrade.go:startPing`; `api/utils/pingconn/pingconn.go`). Clients MUST implement framing for negotiated `-ping` protocols or use non-ping protocol names.

### 2.3 gRPC service names and connection

- Auth: gRPC service `proto.AuthService` (`api/proto/teleport/legacy/client/proto/authservice.proto:3150`), full method path `/<package>.<Service>/<Method>`, e.g. `/proto.AuthService/GenerateUserCerts`. Because ALPN router matches the first supported protocol (`getHandleDescBasedOnALPNVal`), put `teleport-auth@<encoded>` **before** `h2` and set TLS `ServerName` to `<encoded>`.
- Proxy transport: `teleport.transport.v1.TransportService` (`api/proto/teleport/transport/v1/transport_service.proto`), full path `/teleport.transport.v1.TransportService/ProxySSH`. Put `teleport-proxy-ssh-grpc` before `h2` if the TLS stack appends h2 (see `api/client/proxy/client.go:112-118`).
- Both use gRPC over HTTP/2 with mTLS, context deadlines, and standard gRPC status errors. Default max message size is configured by `api/utils/grpc` (`grpcutils.MaxClientRecvMsgSize`); clients should request no larger than server limits and handle `ResourceExhausted`.

### 2.4 TLS routing connection upgrade (L7 load balancers)

If a load balancer strips SNI/ALPN, a probe of ALPN `teleport-reversetunnelv2`,`teleport-reversetunnel` yields empty negotiated protocol and the client sets `ALPNConnUpgradeRequired` (`api/client/alpn_conn_upgrade.go:IsALPNConnUpgradeRequired`). In that mode the client first makes a normal web-TLS connection to proxy port 443 (system roots), sends HTTP/1.1 `GET /webapi/connectionupgrade` with WebSocket headers: `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Key: <base64 16 bytes>`, `Sec-WebSocket-Protocol: alpn` or `alpn-ping` (constants `WebAPIConnUpgrade*` in `api/constants/constants.go:530-545`). Expect `101 Switching Protocols`; validate echoed `Upgrade`, `Sec-WebSocket-Protocol`, and `Sec-WebSocket-Accept = base64(SHA1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`; then run the second (real) TLS handshake with cluster SNI/CA and ALPN over WebSocket binary frames. `alpn-ping` sends WebSocket pings; otherwise WebSocket frames carry the inner TLS bytes (`api/client/alpn_websocket.go`, `lib/web/conn_upgrade.go`). Detection is unreliable behind some LBs; `TELEPORT_TLS_ROUTING_CONN_UPGRADE` env can force it (legacy escape hatch, `api/client/alpn_conn_upgrade.go:OverwriteALPNConnUpgradeRequirementByEnv`).

## 3. Authentication and certificate issuance

### 3.1 Local username + password + TOTP

Call path: `lib/client/api.go:localLogin` → `lib/client/weblogin.go:SSHAgentMFALogin` → `lib/web/apiserver.go:mfaLoginBegin/mfaLoginFinish` → `lib/auth/methods.go:AuthenticateSSHUser` → `generateCert` (`lib/auth/auth.go:generateCert`).

1. **Generate keys locally (never sent to server):** one SSH keypair (Ed25519 recommended; RSA/ECDSA supported) and one TLS keypair (ECDSA P-256 default; RSA supported). Public formats: SSH public key in OpenSSH `authorized_keys` format; TLS public key in PEM: PKIX/SPKI for ECDSA/Ed25519, PKCS#1 for RSA (`api/utils/keys/privatekey.go:MarshalTLSPublicKey`). Key generation uses `lib/cryptosuites/suites.go:GenerateUserSSHAndTLSKey`; keys are independent in the reference flow (a unified key is optional, `GetNewLoginKeyRing`).
2. **Begin challenge:** `POST /webapi/mfa/login/begin`, body `{"user":"<username>","pass":"<password>"}` (`lib/client/weblogin.go:MFAChallengeRequest`; JSON tag for password is `pass`). For passwordless use `{"passwordless":true}` (v1.1; see §3.4). Response `MFAAuthenticateChallenge` (`lib/client/mfatypes/mfatypes.go`):
   `{"webauthn_challenge":null|object,"totp_challenge":true|false,"sso_challenge":null|object,"browser_challenge":null|object}`.
   For a local user with a TOTP device, expect `totp_challenge:true`. If the user has a WebAuthn device and WebAuthn is enabled, expect `webauthn_challenge:<object>` (see §3.3); if the user has a WebAuthn device and the cluster enables browser MFA and the request supplied `browser_mfa_tsh_redirect_url`, also expect `browser_challenge:{"requestId":"<uuid>"}` (see §3.5). `sso_challenge` is out of scope (SSO MFA). Invalid credentials return an HTTP error with a generic message (do not distinguish user existence vs bad password/OTP).
3. **Finish login:** with TOTP code, `POST /webapi/mfa/login/finish`, body is `client.AuthenticateSSHUserRequest` (`lib/client/weblogin.go:AuthenticateSSHUserRequest`) with exact JSON keys:
   - `user` (string), `password` (string), `totp_code` (string);
   - `ssh_pub_key` (base64 string of authorized_keys bytes), `tls_pub_key` (base64 string of PEM public key bytes);
   - `ttl` (Go `time.Duration`, JSON **integer nanoseconds**; 0 = server default session TTL);
   - `compatibility` (string; `"standard"` default or `"oldssh"`, empty means server/role default; `lib/utils/utils.go:CheckCertificateFormatFlag`);
   - `scope` (optional string);
   - `RouteToCluster`, `KubernetesCluster` — **no JSON tags in Go**, so use these exact field names (Go JSON matching is case-insensitive for field names, but underscore forms do not match);
   - optional `webauthn_challenge_response` (WebAuthn assertion response; §3.3), `browser_response` (`{requestId, webauthnResponse}`; §3.5); attestation statements are out of scope.
   Include both public keys for a normal login (server returns both SSH and TLS certs; omit one to receive only the other).
4. **Response:** `authclient.CLILoginResponse` (`lib/auth/authclient/clt.go:1543`) with JSON tags:
   - `username` (string);
   - `cert` (base64 string of OpenSSH authorized_keys-format SSH user certificate);
   - `tls_cert` (base64 string of PEM X.509 user certificate);
   - `host_signers`: array of `{ "domain_name": "<cluster>", "checking_keys": [base64 string of authorized_keys SSH CA key], "tls_certs": [base64 string of PEM CA cert] }` (`TrustedCerts`, `lib/auth/authclient/clt.go:1578`);
   - `samlSingleLogoutEnabled`, `mfa_token` (SSO MFA out of scope), `client_options: {"default_relay_addr": "..."}`, optional `browser_mfa_webauthn_response` (only inside the encrypted browser-MFA callback payload, §3.5).
   Certificates are signed by the cluster User CA; Host CA is returned for server verification. Persist the returned host signers before making any mTLS connection. The reference server sets `NotAfter = now + adjusted_session_ttl` (minimum of requested TTL and role limits; see `lib/auth/auth.go:generateCert`).
5. **Sanity checks after receipt:** parse X.509 and SSH certs; verify both are signed by the returned/known CA / correspond to requested public keys; verify cert username == response username; verify `NotAfter`/`ValidBefore` in future; verify `RouteToCluster`/`TeleportCluster` identity matches the target cluster; fail closed on mismatch. `SSHLogin` in `lib/client/api.go:4023` similarly checks `len(response.HostSigners) > 0`.

Direct password-only login (cluster `second_factor: off`) uses the same endpoints: `/webapi/mfa/login/begin` returns no TOTP challenge, and `/webapi/mfa/login/finish` with `user`+`password` (no `totp_code`) issues certs. The reference client historically also used `POST /webapi/sessions/web` for web sessions (`CreateWebSessionReq {user, pass, second_factor_token}` → `{type:"bearer", token, expires_in, sessionExpires, sessionInactiveTimeout}`) — needed only for cookie/bearer WebAPI flows, not for v1 CLI cert auth.

### 3.2 SSO browser flow (OIDC / SAML / GitHub)

Client call path: `lib/client/api.go:SSOLoginFn` → `lib/client/sso.go:loginInitFn` + `lib/client/sso/ceremony.go` + `lib/client/sso/redirector.go:NewRedirector/startServer/wrapCallback`; server callback response constructed in `lib/web/apiserver.go:ConstructSSHResponse`, `SSOCallbackResponse`; validation in `lib/client/sso/redirector.go:ValidateClientRedirect`.

1. Client starts a loopback HTTP server (bind `localhost`/`127.0.0.1`/`::1`, ephemeral port unless `.BindAddr`); registers `GET/POST /callback`; generates a random **32-byte** secret key (`lib/secret/secret.go:NewKey`), hex-encoded as `secret_key` query param. Callback URL: `http://127.0.0.1:<port>/callback?secret_key=<64 hex chars>`.
2. `POST /webapi/oidc/login/console` or `/webapi/saml/login/console` or `/webapi/github/login/console` (paths per `api/client/webclient/webconfig.go`; GitHub handler is in OSS `lib/web/apiserver.go:githubLoginConsole`; OIDC/SAML web handlers live in the Enterprise repository — commit `034ac9062aa`, see quirks).
   Body `SSOLoginConsoleReq` (`lib/client/weblogin.go:42`): `redirect_url` (callback URL), `ssh_pub_key` (base64), `tls_pub_key` (base64), `cert_ttl` (ns int), `connector_id`, `compatibility`, `scope`, `client_version`, and untagged Go fields `RouteToCluster`, `KubernetesCluster`, `PKCEVerifier` (use exact keys; OIDC PKCE verifier).
   Response `SSOLoginConsoleResponse`: `{"redirect_url":"<IdP URL>", "post_form":"<optional base64 HTML auto-submit form>"}`. Use `redirect_url` in the browser; if `post_form` is set, serve an auto-submitting HTML form locally from base64-decoded bytes (`lib/client/sso/redirector.go:clickableURL` uses `saml.WriteSAMLPostRequestWithHeaders`).
3. Browser completes IdP login; Proxy callback (`/webapi/{oidc,saml,github}/callback` or `/webapi/saml/acs[/<connector>]`) validates response, creates SSH+TLS certs, then redirects browser to `redirect_url` with query params:
   - success: `response=<url-encoded JSON>` where JSON is `secret.Seal(CLILoginResponse JSON)` output: `{"ciphertext":"<base64 AES-GCM ciphertext>","nonce":"<base64 12-byte nonce>"}` (AES-GCM, no AAD; `lib/secret/secret.go:Seal/Open`; `ConstructSSHResponse`).
   - error: `err=<message>`; client treats as failure.
4. Client callback handler: reject missing/invalid `response`; decrypt with 32-byte key (hex decoded), JSON-unmarshal `CLILoginResponse`; return HTTP 302 to proxy success/error page (`/web/msg/info/login_success`, `/web/msg/error/login`, etc., `lib/client/sso/redirector.go`); wait up to `defaults.SSOCallbackTimeout` = **180s** (`lib/defaults/defaults.go:288`) for callback or context cancel.
5. Callback URL validation (`ValidateClientRedirect`): path must be `/callback`, scheme `http` (host must be `localhost`, `127.0.0.1`, `::1`) or `https` (port 443/empty and hostname matching connector `allowed_https_hostnames`), or IP inside `insecure_allowed_cidr_ranges`; query must contain exactly one `secret_key`; fragments/userinfo/opaque URLs rejected. For SSO MFA the path is `/web/sso_confirm?channel_id=<uuid>` (out of v1).
6. After decryption, run the same cert sanity checks as 3.1. `host_signers` are present in the encrypted `CLILoginResponse`.

### 3.3 WebAuthn login / second-factor MFA (v1.1)

Call path: `lib/client/weblogin.go:SSHAgentMFALogin` / `newMFALoginCeremony` → `lib/web/apiserver.go:mfaLoginBegin/mfaLoginFinish` → `lib/auth/methods.go:AuthenticateSSHUser` → `lib/auth/auth.go:ValidateMFAAuthResponse` → `lib/auth/webauthn/login_mfa.go:LoginFlow`. Canonical messages: `api/proto/teleport/legacy/types/webauthn/webauthn.proto`, `proto.MFAAuthenticateChallenge`/`MFAAuthenticateResponse` fields 3.

1. **Begin:** same `POST /webapi/mfa/login/begin` with `{"user":"<username>","pass":"<password>"}`. On success the response includes `webauthn_challenge` (JSON shape from `lib/auth/webauthntypes/webauthn.go:CredentialAssertion`):
   ```json
   {"webauthn_challenge":{"publicKey":{"challenge":"<std-base64>","timeout":300000,"rpId":"<ping auth.webauthn.rp_id>","allowCredentials":[{"type":"public-key","id":"<std-base64>"}],"userVerification":"discouraged|preferred|required"}},"totp_challenge":false,"sso_challenge":null,"browser_challenge":null}
   ```
   **Encoding quirk (verified live):** server JSON encodes `publicKey.challenge`, `allowCredentials[].id`, and creation `user.id` as **standard base64** (Go `[]byte`), not base64url. The client's assertion response fields below (`id`, `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle`) are **unpadded base64url** (`RawURLEncoding`, go-webauthn `URLEncodedBase64`). See fixtures `mfa_login_begin_webauthn.json` and `mfa_login_finish_webauthn_request.json`.
2. **Client ceremony:** verify `publicKey.rpId == ping.auth.webauthn.rp_id` and that the challenge is fresh; pass the challenge to the OS/browser WebAuthn API or external authenticator. The authenticator returns a `CredentialAssertionResponse`:
   `{"id":"<rawurl-b64>","rawId":"<rawurl-b64>","type":"public-key","response":{"clientDataJSON":"<rawurl-b64>","authenticatorData":"<rawurl-b64>","signature":"<rawurl-b64 ASN.1 DER ECDSA>","userHandle":"<rawurl-b64, optional for MFA>"},"extensions":{...optional}}`.
   `clientDataJSON` is UTF-8 JSON `{"type":"webauthn.get","challenge":"<base64url(raw challenge)>","origin":"https://<proxy>","crossOrigin":false}`; signature covers `authenticatorData || SHA256(clientDataJSON)`.
3. **Finish:** `POST /webapi/mfa/login/finish` with `user`, `password`, `webauthn_challenge_response` (above), `ssh_pub_key`, `tls_pub_key`, `ttl`, `compatibility`, etc. (same request schema as §3.1). Server finds the device by `rawId` among the user's registered WebAuthn/U2F devices, validates origin host against RPID, `rpIdHash`, challenge/scope, signature, user-present/user-verification flags, and monotonic signature counter, and issues certs as in §3.1. Missing/unknown device or invalid password/assertion collapses to HTTP 403 `invalid credentials`. Local non-SSO users only.
4. **Per-session WebAuthn MFA (gRPC):** `CreateAuthenticateChallenge` with `Request{ContextUser:{}}` and `ChallengeExtensions{scope=CHALLENGE_SCOPE_USER_SESSION=6, allow_reuse=NO(2), user_verification_requirement="required"|"preferred"}` returns `MFAAuthenticateChallenge{WebauthnChallenge: webauthn.CredentialAssertion (field 3), ...}`; solve as above and send `MFAAuthenticateResponse{Webauthn: webauthn.CredentialAssertionResponse (field 3)}` in `GenerateUserCerts.MFAResponse` with `Purpose=SINGLE_USE_CERTS`. Server enforces challenge scope/allow-reuse and `UserVerificationRequirement` (if `required`, assertion flags MUST include UV). `MFARequired=NO(2)` skips the ceremony; expired reusable response (`ErrExpiredReusableMFAResponse`) requires a new challenge.

### 3.4 Passwordless login (v1.1)

Requirements: `ping.auth.type == "local"`, `ping.auth.allow_passwordless == true` (cluster config `auth_service.authentication.passwordless`; defaults to true when WebAuthn is configured), WebAuthn enabled with `webauthn.rp_id`, and a local user with a registered WebAuthn device marked passwordless/resident (server-side device usage; not exposed on the wire). SSO-origin users are rejected (`ErrPassswordlessLoginBySSOUser`). Call path: `lib/client/weblogin.go:SSHAgentPasswordlessLogin` → `lib/web/apiserver.go:mfaLoginBegin/mfaLoginFinish` → `lib/auth/methods.go:authenticatePasswordless` → `lib/auth/webauthn/login_passwordless.go:PasswordlessFlow`.

1. **Begin:** `POST /webapi/mfa/login/begin` with body `{"passwordless":true}` (exact JSON key; `user`/`pass` omitted). Proxy sets `ChallengeExtensions{Scope=CHALLENGE_SCOPE_PASSWORDLESS_LOGIN=2}` and calls `CreateAuthenticateChallenge` with `Request{Passwordless:{}}` (oneof field 4). Response contains only `webauthn_challenge` (discoverable login: no `allowCredentials`; `userVerification:"required"`; live fixture `mfa_login_begin_passwordless.json`). If WebAuthn is not configured the server returns `ErrPasswordlessRequiresWebauthn`; if disabled `ErrPasswordlessDisabledBySettings` — the proxy returns these config errors un-obfuscated, unlike generic invalid credentials. Client MUST reject a passwordless challenge with missing `webauthn_challenge` or `userVerification == "discouraged"`.
2. **Ceremony:** discoverable credential assertion with no allow-list. The assertion response MUST include `response.userHandle` = the WebAuthn local-auth UserID bytes (live v18: ASCII UUID bytes, e.g. base64url of `"f3e08392-..."`); username is not entered by the user.
3. **Finish:** `POST /webapi/mfa/login/finish` with `user:""` (empty triggers passwordless on server), no `password`, `webauthn_challenge_response` (with `userHandle`), and the requested public keys/`ttl`/`compatibility`. Server resolves the user from the user handle index, validates the assertion under `CHALLENGE_SCOPE_PASSWORDLESS_LOGIN`, and returns `CLILoginResponse` with `username` populated; run the same cert sanity checks as §3.1 (verify cert user == response username). See fixture `mfa_login_finish_passwordless_request.json` (live verified 200).

### 3.5 Browser MFA (v1.1)

Browser MFA lets a CLI/desktop client complete MFA in a browser web session when the user has a WebAuthn device. Requirements: cluster setting `auth_service.authentication.allow_cli_auth_via_browser: true` (requires WebAuthn configured; **not** shown in `ping`), local user with at least one WebAuthn device (server synthesizes a synthetic browser device in `lib/auth/auth.go:groupByDeviceType`), and client support for the SSO-style loopback callback. Call path: `lib/web/apiserver.go:mfaLoginBegin` → `lib/auth/browser_mfa.go:BeginBrowserMFAChallenge`; browser UI calls `lib/web/mfa.go:createAuthenticateChallengeHandle` and `lib/web/browser_mfa.go:putBrowserMFA` → `lib/auth/browser_mfa.go:CompleteBrowserMFAChallenge`; client finishes `mfaLoginFinish` → `VerifyBrowserMFASession`.

1. **Client callback setup:** bind loopback HTTP server `/callback` with one-time 32-byte random `secret_key` (64 lowercase hex chars); callback URL `http://127.0.0.1:<port>/callback?secret_key=<64 hex>` (or `localhost`/`::1`; HTTPS/hostname/CIDR rules follow `ValidateClientRedirect` with `CeremonyTypeMFA` — path `/callback`, exactly one `secret_key`, no fragment/userinfo; other hosts rejected with `InvalidClientRedirectErrorMessage`).
2. **Begin:** `POST /webapi/mfa/login/begin` body `{"user":"<username>","pass":"<password>","browser_mfa_tsh_redirect_url":"http://127.0.0.1:<port>/callback?secret_key=<64 hex>"}`. JSON key is lowercase `browser_mfa_tsh_redirect_url` (Go field `BrowserMFATSHRedirectURL` is tagged). Response includes `webauthn_challenge` AND `browser_challenge:{"requestId":"<uuid>"}` (plus `totp_challenge`/`sso_challenge`/`browser_challenge` keys; see `mfa_login_begin_browser_mfa.json`). If the cluster disables browser MFA, the user has no WebAuthn device, or the redirect URL is invalid/omitted, no `browser_challenge` is returned (or begin fails for invalid redirect).
3. **Browser leg:** open `https://<proxy-host>/web/mfa/browser/<request_id>` in the user's browser (Web UI route; browser must establish its own authenticated web session for the same user). The browser calls authenticated `POST /webapi/mfa/authenticatechallenge` with body `{"browser_mfa_request_id":"<request_id>"}` and **both** the `__Host-session` cookie and `Authorization: Bearer <web-session-token>` (`WithAuth` requires the bearer token) and MUST NOT set `challenge_extensions` (server rejects `challenge_extensions must not be set when a browser MFA request ID is provided`; it reuses stored extensions from the MFA session). Response is a normal WebAuthn-only challenge (`webauthn_challenge`; fixture `mfa_browser_authenticatechallenge_response.json`).
4. **Complete in browser:** browser signs the assertion and calls `PUT /webapi/mfa/browser/:request_id` (same cookie+bearer auth) with body `{"webauthn_response": <CredentialAssertionResponse>}` (`mfa_browser_put_request.json`; alias `webauthnAssertionResponse` also accepted by `MFAChallengeResponse`). Server verifies request ownership/user, stored `ChallengeExtensions`, WebAuthn device and assertion, then returns HTTP 200 whose body is a **JSON string**: the `tsh_redirect_url` callback URL with query `response=<urlencoded JSON>` where the JSON is `{"ciphertext":"<base64>","nonce":"<base64>"}` (AES-GCM `lib/secret.Seal`, same format as SSO callback, keyed by callback `secret_key`). The plaintext is a `CLILoginResponse` JSON object containing `browser_mfa_webauthn_response` (the WebAuthn `CredentialAssertionResponse`); fixture `browser_mfa_put_response.json` shows the redacted shape.
5. **Client finish:** the browser is redirected to the callback URL; the client decrypts `response` with its `secret_key`, unmarshals `CLILoginResponse`, extracts `browser_mfa_webauthn_response`, validates request/callback and closes the listener. Then `POST /webapi/mfa/login/finish` with `user`, `password`, keys/`ttl`/`compatibility`, and `browser_response:{"requestId":"<request_id>","webauthnResponse": <CredentialAssertionResponse>}` (note inner camelCase keys; fixture `mfa_login_finish_browser_request.json`). Server validates the Browser MFA session (request ID belongs to user, WebAuthn device exists, stored extensions/challenge) and returns `CLILoginResponse` certs as in §3.1 (live verified 200). Error cases: unknown/foreign/expired request → server message `mfa session data not found`/`invalid browser MFA request`; assertion/password mismatch → generic invalid credentials. Challenge reuse follows stored `allow_reuse` (login scope defaults NO).

## 4. Issued certificate anatomy

### 4.1 X.509 user certificate

Generated by `lib/tlsca/ca.go:CertAuthority.GenerateCertificate` with subject built by `tlsca/ca.go:Identity.Subject`; parsed back by `FromSubject`; issued from `lib/auth/auth.go:generateCert`. Verified live (see `fixtures/x509_user_cert.txt`).

**X.509 fields:**
- Issuer: cluster User CA cert (Subject CN=cluster name, O=cluster name, random serialNumber; CA cert is in `host_signers`? User CA is returned in `Certs.TLSCACerts` when using gRPC; for local login `host_signers` carries Host CA. The user TLS cert's issuer is the User CA obtained from prior login/CA export; verify chain against the cluster User CA pool).
- Subject mapping (`Identity.Subject`, `FromSubject`):
  - `CN` = Teleport username
  - `O` (Organization, repeatable) = Teleport role names (`Groups`)
  - `OU` (OrganizationalUnit) = `Usage` restrictions (normally empty for standard user login certs)
  - `L` (Locality, repeatable) = allowed SSH logins/principals, including special `-teleport-internal-join`
  - `streetAddress` = `RouteToCluster`
  - `postalCode` = JSON-encoded traits (`wrappers.Traits`, e.g. `{"logins":["root"],"kubernetes_users":null,...}`)
  - Custom Teleport OIDs are encoded as additional **subject attributes** via `pkix.Name.ExtraNames` (not `x509.Extensions`): e.g. `1.3.9999.1.7=local.teleport.test`, `1.3.9999.1.9=127.0.0.1`, `1.3.9999.1.15=none`, `1.3.9999.1.20=local`.
- Validity: `NotBefore = now - 1 minute`; `NotAfter = now + sessionTTL` (capped by role `max_session_ttl`, MFA verification interval if applicable; `lib/tlsca/ca.go:GenerateCertificate`, `lib/auth/auth.go:generateCert`).
- Serial: random 128-bit integer.
- KeyUsage: `DigitalSignature` (+ `KeyEncipherment` for RSA).
- ExtKeyUsage: **both** `ExtKeyUsageServerAuth` and `ExtKeyUsageClientAuth`.
- BasicConstraints: valid, `CA:FALSE`; no SANs for user certs (DNS SANs/IPs are only set for host/server certs via `CertificateRequest.DNSNames`).
- CRLDistributionPoints optional.

**Teleport OID namespace (`lib/tlsca/ca.go:449-718`)** — v1-relevant OIDs:
| OID | Constant | Value |
|---|---|---|
| 1.3.9999.1.1 | KubeUsersASN1ExtensionOID | repeatable Kubernetes users |
| 1.3.9999.1.2 | KubeGroupsASN1ExtensionOID | repeatable Kubernetes groups |
| 1.3.9999.1.3 | KubeClusterASN1ExtensionOID | target Kubernetes cluster |
| 1.3.9999.1.4 | AppSessionIDASN1ExtensionOID | app session ID |
| 1.3.9999.1.5 | AppClusterNameASN1ExtensionOID | app cluster name |
| 1.3.9999.1.6 | AppPublicAddrASN1ExtensionOID | app public address |
| 1.3.9999.1.7 | TeleportClusterASN1ExtensionOID | origin cluster name (must equal issuer cluster) |
| 1.3.9999.1.8 | MFAVerifiedASN1ExtensionOID | MFA device UUID if verified |
| 1.3.9999.1.9 | LoginIPASN1ExtensionOID | observed client IP |
| 1.3.9999.1.10 | AppNameASN1ExtensionOID | app name |
| 1.3.9999.1.15 | PrivateKeyPolicyASN1ExtensionOID | `none`/policy string |
| 1.3.9999.1.20 | UserTypeASN1ExtensionOID | `local` or `sso` |
| 1.3.9999.2.1 | DatabaseServiceNameASN1ExtensionOID | DB service name |
| 1.3.9999.2.2 | DatabaseProtocolASN1ExtensionOID | DB protocol (postgres, mysql, ...) |
| 1.3.9999.2.3 | DatabaseUsernameASN1ExtensionOID | DB username |
| 1.3.9999.2.4 | DatabaseNameASN1ExtensionOID | DB name |
| 1.3.9999.2.7 | ImpersonatorASN1ExtensionOID | impersonator username |
| 1.3.9999.2.8 | ActiveRequestsASN1ExtensionOID | repeatable active Access Request UUIDs |
| 1.3.9999.2.9 | DisallowReissueASN1ExtensionOID | `true` blocks cert reissue |
| 1.3.9999.2.15 | PinnedIPASN1ExtensionOID | source IP pin (if enabled) |
| 1.3.9999.2.21 | BotInstanceASN1ExtensionOID | Machine ID bot instance |
| 1.3.9999.2.24 | ScopePinASN1ExtensionOID | scoped role pin (serialized) |
| 1.3.9999.2.34 | TargetScopeASN1ExtensionOID | app target scope |
| 1.3.9999.3.1/2/3 | DeviceID/AssetTag/CredentialID | device trust (out of v1) |
| 1.3.9999.4.1 | CAClusterNameExtensionOID | cluster name in CA cert (takes precedence over O=) |

Additional OIDs exist for AWS/Azure/GCP identities, bot/delegation/join fields, etc. (`lib/tlsca/ca.go` full block); clients MUST preserve/parse unknown OIDs without failing and MUST NOT invent values. All OID values are ASN.1 strings (or bool-like `true` for DisallowReissue; the OID attribute type is `string` in `ExtraNames`).

### 4.2 SSH user certificate

Generated by `lib/auth/keygen/keygen.go:GenerateUserCert*` with identity encoded by `lib/sshca/identity.go:Identity.Encode`. Verified live with `ssh-keygen -L` (see `fixtures/ssh_user_cert.txt`).

- Type: SSH user certificate (OpenSSH cert format; `CertType = ssh.UserCert`).
- `KeyId` = Teleport username.
- `ValidPrincipals` = allowed logins after role TTL filtering + `-teleport-internal-join` (always added; `lib/auth/auth.go:generateCert`); deduplicated (`lib/auth/keygen/keygen.go`).
- `ValidAfter = now - 1 minute`; `ValidBefore = now + sessionTTL` (unix seconds).
- `Extensions` map (values are SSH strings in wire format; empty-valued flags mean present=true):
  - `permit-pty` (always for user certs)
  - `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` (if role permits; exact case from `constants.go`)
  - `login-ip`, `mfa-verified`, `private-key-policy`, `impersonator`, `disallow-reissue` (`""`), `renewable` (`""`), `generation`, `bot-name@goteleport.com`, `bot-instance-id@goteleport.com`, `bot-scope@goteleport.com`, `join-token@goteleport.com`, `teleport-allowed-resources`, `teleport-allowed-resource-access-ids`, `teleport-connection-diagnostic-id`, `teleport-device-id`, `teleport-device-asset-tag`, `teleport-device-credential-id`, `prev-identity-expires`
  - `teleport-roles` = JSON `{"roles":["access","editor"]}` (only for `standard` cert format)
  - `teleport-traits` = JSON traits (only standard)
  - `teleport-route-to-cluster` = cluster name (only standard)
  - `teleport-active-requests` = JSON `{"access_requests":["<uuid>",...]}` (only standard)
  - role-defined custom SSH extensions (`CertificateExtensions`, mode=extension,type=ssh).
- `CriticalOptions`: `source-address` = `<pinnedIP>/32` or `/128` only when source IP pinning is enforced; otherwise empty.
- Cert format `oldssh` (`teleport.CertificateFormatOldSSH`) omits the `teleport-*` standard metadata extensions; `standard` includes them. v1 uses `standard`.
- Exact extension constant names are in `constants.go:486-567` (`CertExtensionPermitPTY`, `CertExtensionTeleportRoles`, `CertExtensionTeleportTraits`, `CertExtensionTeleportRouteToCluster`, `CertExtensionMFAVerified`, `CertExtensionLoginIP`, `CertCriticalOptionSourceAddress`, etc.).

## 5. Core gRPC RPCs (proto-minimal)

All are on `proto.AuthService` unless noted; connect via TLS routing with ALPN `teleport-auth@<encoded cluster>` + `h2`, client TLS cert = user cert, server verified against cluster Host CA. Request/response schemas and exact field numbers are in `proto-minimal/`. Field names below are proto names (wire numbers in proto).

### 5.1 `GenerateUserCerts(UserCertsRequest) → Certs`
- Common fields: `Username` (required; caller must equal authenticated username unless impersonation role allows otherwise), `Expires` (Timestamp; requested expiry; server caps to role TTL/MFA interval), `Format` (`standard`/`oldssh`), `RouteToCluster` (defaults to current cluster; remote cluster requires trusted-cluster access), `AccessRequests` (UUIDs to embed; must be approved/active and permitted), `DropAccessRequests`, `RoleRequests`/`UseRoleRequests`, `KubernetesCluster`, `RouteToDatabase{ServiceName,Protocol,Username,Database,Roles}`, `RouteToApp{Name,PublicAddr,ClusterName,URI,TargetPort,...}`, `NodeName`, `SSHLogin`, `Usage` (enum `All=0, SSH=1, Kubernetes=2, Database=3, App=4, WindowsDesktop=5, AccessGraphAPI=6, LinuxDesktop=7`), `SSHPublicKey` (authorized_keys bytes), `TLSPublicKey` (PEM bytes), `MFAResponse`, `Purpose` (`CERT_PURPOSE_UNSPECIFIED=0`, `LOGIN_CERTS=1`, `SINGLE_USE_CERTS=2`).
- `Usage` determines which key(s) are required/returned: `All` → both login SSH+TLS; `SSH` → SSH cert scoped to `NodeName`; `Kubernetes` → TLS cert with `KubernetesCluster`; `Database` → TLS cert with `RouteToDatabase`; `App` → TLS cert with `RouteToApp`. Passing an empty key for the needed usage yields an error from the server or an empty cert; always send the public key(s) for the requested usage (see `lib/client/cluster_client.go:prepareUserCertsRequest`).
- Response `Certs`: `SSH` (bytes, authorized_keys-cert), `TLS` (bytes, PEM leaf cert), `TLSCACerts` (repeated PEM), `SSHCACerts` (repeated authorized_keys CA keys). For `Usage=All`, validate both certs and store; for single-use certs, validate and use for the one connection/target (do not overwrite the long-lived login cert).
- For `Purpose=SINGLE_USE_CERTS` the server validates `MFAResponse` (if present) and issues a single-use/short-lived cert (`lib/auth/grpcserver.go:GenerateUserCerts`, `generateUserSingleUseCerts`). `MFAResponse` must be a challenge response for the same user and target; TOTP response is `{TOTP:{Code:"..."}}` (oneof field 2).
- Server enforces locks, MFA policy, device trust, source IP pinning, RBAC and target existence (e.g. Kubernetes cluster must exist in local cluster; `lib/auth/auth.go:generateCert`). Errors map to gRPC status (see §8).

### 5.2 MFA required check & challenge (per-session TOTP / WebAuthn; v1.1)
- `IsMFARequired(IsMFARequiredRequest) → IsMFARequiredResponse`: oneof target: `KubernetesCluster` (field 1), `Database` (2), `Node{Node,Login}` (3), `App` (6). Response `{Required: bool, MFARequired: enum(0 unspecified,1 yes,2 no)}`. Server can return `Required=false` if policy doesn't require MFA (`lib/auth/auth_with_roles.go:IsMFARequired`).
- `CreateAuthenticateChallenge(CreateAuthenticateChallengeRequest) → MFAAuthenticateChallenge`:
  - Request oneof `Request`: `UserCredentials{Username,Password}` (field 1, login scope 1), `RecoveryStartTokenID` (2, out of scope), `ContextUser{}` (field 3, default/empty means current user), `Passwordless{}` (field 4, passwordless scope 2; §3.4). Optional `MFARequiredCheck` (5), `ChallengeExtensions{scope, allow_reuse, user_verification_requirement}` (6), `SSOClientRedirectURL` (7, SSO MFA out of scope), `ProxyAddress` (8), `BrowserMFATSHRedirectURL` (9), `BrowserMFARequestID` (10, only when browser generates a challenge; §3.5).
  - For an already-authenticated user (per-session MFA): `Request{ContextUser:{}}` (oneof field 3), optional `MFARequiredCheck` (field 5), `ChallengeExtensions` (field 6). Scope for resource session is `CHALLENGE_SCOPE_USER_SESSION=6`; allow_reuse `CHALLENGE_ALLOW_REUSE_NO=2` (or `YES=1` only for local proxy/reusable flows; `CHALLENGE_ALLOW_REUSE_UNSPECIFIED=0` defaults to NO). `MFARequired` in response (`4`) may be `MFA_REQUIRED_NO=2` meaning skip prompt; server may return no TOTP/WebAuthn challenge if the user has no matching device (prompt cannot be completed).
  - Response `MFAAuthenticateChallenge` (v1.1 proto-minimal includes fields 2,3,4,6): `TOTP` (2, `TOTPChallenge{}` if TOTP device), `WebauthnChallenge` (3, `webauthn.CredentialAssertion` if WebAuthn device), `MFARequired` (4), `BrowserMFAChallenge` (6, `{request_id}` if browser MFA requested via field 9). Field 5 `SSOChallenge` is out of scope (pruned from proto-minimal; unsupported mode if received).
  - `MFAAuthenticateResponse` oneof `Response`: `TOTP` (2, `TOTPResponse{Code}`), `Webauthn` (3, `webauthn.CredentialAssertionResponse`, raw bytes in protobuf), `Browser` (5, `BrowserMFAResponse{request_id=1, webauthn_response=2}`). Field 4 SSO out of scope. Wire short forms: TOTP solve = RFC 6238 code (6 digits, SHA1, 30s) in `UserCertsRequest.MFAResponse{TOTP:{Code}}`; WebAuthn solve = assertion response in `MFAResponse{Webauthn:{...}}`; Browser solve = `MFAResponse{Browser:{RequestId, WebauthnResponse}}` (browser MFA uses the assertion obtained from the browser callback; see §3.5).
  - `ChallengeExtensions.user_verification_requirement` (`""`, `"preferred"`, `"required"`) is stored with the challenge; if `"required"`, assertion MUST carry UV; `allow_reuse=YES` only valid for scopes that permit reuse (`ADMIN_ACTION`, `USER_SESSION`, `KUBE_LOCAL_PROXY_MULTI`); reuse expiry returns `ErrExpiredReusableMFAResponse`.
- Reference flow (`lib/client/cluster_client.go:PerformSessionMFACeremony`): (1) determine target requirement via `IsMFARequired` or pass `MFARequiredCheck` to challenge; (2) `CreateAuthenticateChallenge` with ContextUser + extensions; (3) prompt/solve TOTP or WebAuthn; (4) `GenerateUserCerts` with `Purpose=SINGLE_USE_CERTS`, target `Usage`, `MFAResponse`. If `MFARequired=NO`, skip the ceremony and normal issue. If reusable response expired, server returns `ErrExpiredReusableMFAResponse` (AccessDenied message) and client must re-challenge.

### 5.3 `ListUnifiedResources` (resources/search)
Request (`proto.ListUnifiedResourcesRequest`): `Kinds` (field 1; accepted values: `node`, `kube_cluster`, `db`, `app`, plus other unified kinds; empty = server default set `lib/auth/auth_with_roles.go:1688-1713`), `Limit` (2; default/large pages should stay ≤ 1000, `api/defaults/defaults.go:DefaultChunkSize=1000`, client helper halves limit on `ResourceExhausted`), `StartKey` (3, pagination cursor), `Labels` (4, exact label map), `PredicateExpression` (5, boolean predicate DSL), `SearchKeywords` (6, fuzzy keywords), `SortBy{IsDesc,Field}` (7; field names include `name`=`ResourceMetadataName`, `kind`=`ResourceKind`; `api/types/constants.go:1588,1606`), `UseSearchAsRoles` (9), `UsePreviewAsRoles` (10), `PinnedOnly` (11), `IncludeLogins` (12), `IncludeRequestable` (14). Server enforces read/list RBAC per kind; if none accessible returns `PermissionDenied` (`User does not have access to any of the requested kinds`).
Response `ListUnifiedResourcesResponse`: `Resources` (1, repeated `PaginatedResource`), `NextKey` (2, empty = done). `PaginatedResource` oneof: `DatabaseServer` (1), `AppServer` (2), `Node` (3), `KubeCluster` (6), `KubernetesServer` (7); plus `Logins` (13) and `RequiresRequest` (14); principals field 18 is pruned in v1.
Metadata extraction for v1:
- Node (`types.ServerV2`): `metadata.name` = node UUID (also used as dial target with `:0`), `metadata.labels` = static/dynamic labels, `spec.hostname`, `spec.addr` (`host:port`), `spec.version`, `spec.use_tunnel`, `spec.public_addrs`; `spec.cmd_labels` map has command label definitions/results.
- Kubernetes cluster (`types.KubernetesClusterV3`): `metadata.name`, `metadata.labels`, `spec.dynamic_labels`; from `KubernetesServer` (if returned), embedded `spec.cluster` (field 5) has same.
- Database (`DatabaseServerV3`): `spec.database.metadata.name/labels` (embedded `DatabaseV3` field 12), `spec.database.spec.protocol` and `spec.database.spec.uri` (fields 1,2), server `metadata.name`/`spec.hostname`/`spec.version`.
- Web app (`AppServerV3`): `spec.app.metadata.name/labels`, `spec.app.spec.uri` (field 1) and `spec.app.spec.public_addr` (field 2), server metadata/version.
Pagination: repeat with `StartKey = NextKey` until empty, preserving `Kinds`/filters; deduplicate if server returns overlapping pages.

### 5.4 Access Requests
- List: `ListAccessRequests(ListAccessRequestsRequest) → ListAccessRequestsResponse`. Request: `Filter{ID,User,State,SearchKeywords,Scope,Requester}` (field 1), `Sort` (`DEFAULT=0, CREATED=1, STATE=2, USER=3`), `Descending`, `Limit` (≤1000), `StartKey`. Response: `AccessRequests` repeated `types.AccessRequestV3`, `NextKey`, `UserDisplays` map (optional). Server overwrites `Filter.Requester` with caller; visibility: explicit `list+read` permission → all matching; otherwise caller sees own requests plus requests they may review; if user only requests another user's requests without permission, returns empty (`lib/auth/auth_with_roles.go:ListAccessRequests`).
  - Legacy fallback: `GetAccessRequestsV2(types.AccessRequestFilter) returns stream types.AccessRequestV3` if `ListAccessRequests` returns `Unimplemented` (`api/client/client.go:ListAllAccessRequests`).
  - To inspect one: `Filter.ID=<uuid>` (or `Filter.User`, `Filter.State`); `tsh request show` uses `services.GetAccessRequest` = list filter ID and take first (`lib/services/access_request.go:824`).
- Create: `CreateAccessRequestV2(types.AccessRequestV3) → types.AccessRequestV3`. Construct `AccessRequestV3{Kind:"access_request", Version:"v3", Metadata.Name:"" (server generates ULID; optional explicit name), Spec.AccessRequestSpecV3{User:<caller>, Roles:[...], RequestReason:"...", SuggestedReviewers:[...], RequestedResourceIDs:[ResourceID{ClusterName,Kind,Name}], LoginHint, DryRun, MaxDuration, SessionTTL, AssumeStartTime}}`. Server validates requestability of roles/resources, sets `State=PENDING`, `Created`, `Expires`, `Thresholds`, `Reviewers`; rejects non-pending self requests and forbidden roles (`cannot request role ...`, `lib/auth/auth_with_roles.go:3517`; request creation validation in `lib/services/access_request.go`). Initial `State` may be omitted/`PENDING`; server fills defaults.
- Update state: `SetAccessRequestState(RequestStateSetter{ID,State,Delegator,Reason,Roles,AssumeStartTime}) → Empty`; valid transitions by reviewer (`APPROVED=2`, `DENIED=3`; requester can cancel/deny own pending request where allowed; `PENDING=1`); policy thresholds apply. Inspect reviews in `AccessRequestV3.Spec.Reviews[]` (`Author`, `Roles`, `ProposedState`, `Reason`, `Created`, `AssumeStartTime`, `SubmittedBy`).
- Status fields to display: `metadata.name` (request ID), `spec.user`, `spec.roles`, `spec.state`, `spec.created`, `spec.expires`, `spec.request_reason`, `spec.resolve_reason`, `spec.suggested_reviewers`, `spec.reviews`, `spec.requested_resource_ids`, `spec.assume_start_time`.
- Polling is the v1-compatible way to await resolution: repeat `ListAccessRequests` with `Filter{ID}` (e.g. 1-2s backoff) until `State != PENDING`; the reference client instead opens `WatchEvents` with kind `access_request` filtered by ID (out of proto-minimal; optional extension).

## 6. SSH session protocol

### 6.1 Native path: `TransportService.ProxySSH` (recommended)
Call path: `lib/client/cluster_client.go:DialHost` → `api/client/proxy/client.go:DialHost` → `api/client/proxy/transport/transportv1/client.go:DialHost`; server `lib/srv/transport/transportv1/transport.go:Service.ProxySSH`; router `lib/proxy/router.go:Router.DialHost`.

1. Dial Proxy web listener with TLS: SNI = encoded cluster (`<hex(cluster)>.teleport.cluster.local`), ALPN `teleport-proxy-ssh-grpc` before `h2`, client cert = user TLS cert, server verified against Host CA TLS certs. Open gRPC bidi stream `/teleport.transport.v1.TransportService/ProxySSH`.
2. First client message MUST be `ProxySSHRequest{dial_target: TargetHost{host_port:"<host>:<port>", cluster:"<cluster>"}}`, no frame. `host_port` can be hostname/IP/UUID; port `0` asks proxy to resolve node's SSH port; node resolution/ambiguity rules live in `lib/proxy/router.go:getServerWithResolver` (`ErrNodeIsAmbiguous` on equal matches unless cluster routing strategy MOST_RECENT). Proxy authenticates the gRPC peer from mTLS, checks target cluster access, resolves node via reverse tunnel, and dials it.
3. First server message is `ProxySSHResponse{details:{fips_enabled:bool}}`; all subsequent messages carry exactly one `oneof frame`: `ssh` (field 2, `Frame{payload: bytes}`) or `agent` (field 3). Client↔server payloads are raw SSH protocol bytes; client→server frames are `ProxySSHRequest{frame:{ssh:{payload}}}` or `{agent:{payload}}`; server→client `ProxySSHResponse{frame:{ssh:{payload}}}`/`{agent}`. Max chunk size is 16 KiB (`api/utils/grpc/stream/stream.go:MaxChunkSize=16384`); both sides must reassemble streams by concatenation; do not assume message boundaries. Proxy replays SSH and agent frames bidirectionally; proxy also dials target node through `router.DialHost` (with agent-forwarding support from the `agent` frames).
4. Client now creates an SSH connection over the gRPC stream (as if it were a `net.Conn`). SSH config: `User` = requested OS login; public-key auth signer = user SSH certificate + SSH private key; `HostKeyCallback` MUST verify node's SSH host certificate is signed by one of the trusted Host CA SSH keys (`host_signers[].checking_keys`) and valid; never accept bare host keys unless an explicit insecure test mode is enabled. The target node validates the SSH cert (CA signature, validity, principals, RBAC, MFA extensions, source IP, etc.).
5. Session channel (`session`) requests on the target node (`lib/srv/regular/sshserver.go:handleSessionRequests`, `lib/srv/regular/termhandlers.go`):
   - non-interactive: `exec` with `string` command; server sends `exit-status` (uint32) and `exit-signal` if applicable; stdout/stderr on channel extended data.
   - interactive: `pty-req` (TERM, dimensions, modes), optional `env`/`envs`, `shell`, `window-change`, channel data; client sends `window-change` on resize; stdout/stderr are the channel and extended data; `exit-status` on close.
   - port forwarding: client opens `direct-tcpip` channel (payload per RFC 4254: destination host/port, origin host/port) to node; node checks `canPortForward`/role `port_forwarding` and dials target; stream bytes on channel. Remote forwarding (`tcpip-forward`/`cancel-tcpip-forward`, `forwarded-tcpip`) is also standard SSH on the node but out of v1 scope.
   - SSH keepalives: `keepalive@openssh.com` global/channel requests are answered (`lib/srv/regular/sshserver.go:handleKeepAlive`); client should send periodic keepalives per cluster config/timeout; default IO/idle timeouts are 30s (`api/defaults/defaults.go`), SSH dial timeout from `ping.proxy.ssh.dial_timeout` (30s in harness).
   - agent forwarding: if role permits and requested, SSE agent channel framing uses the `agent` frame oneof; otherwise omit agent frames. On recording-proxy clusters, agent forwarding may be required by server (`handleProxyJump` comment); v1 clients can rely on ProxySSH frames for normal recording modes.
6. Teardown: close stream/conn; errors surface as gRPC status (e.g. `PermissionDenied`, `NotFound`, `Unavailable`) before SSH bytes, or as SSH channel reject reason/message (e.g. `access denied to <login> connecting to <node>`).

### 6.2 Proxy subsystem / SSH-over-ALPN path (interop and ProxyCommand)
Call path: TLS ClientHello ALPN `teleport-proxy-ssh` to proxy web listener (`lib/service/service.go:6922`); TLS is terminated at proxy with the proxy identity certificate (`NextProtos=[teleport-proxy-ssh]`, no client-cert requirement at TLS layer); then the client speaks normal SSH to the proxy's SSH server (`lib/srv/regular/sshserver.go` proxy mode, `lib/srv/regular/proxy.go`).
- SSH auth: present the user SSH certificate; SSH username/principal must be one of the cert's valid principals (typically first allowed login or the special `-teleport-internal-join`); proxy accepts cert signed by cluster User CA.
- Proxy mode only accepts:
  - `session` channel + `subsystem` request name forms (`lib/srv/regular/proxy.go:parseProxySubsysRequest`):
    - `proxy:<host>:<port>@<cluster>` (target node; port 0/empty chooses default),
    - `proxy:<host>:<port>@<namespace>@<cluster>`,
    - `proxy:@<cluster>` (dial that cluster's auth server; proxyToSite),
    - `proxy:<host>:<port>` (uses `RouteToCluster` identity extension or local cluster).
  - `env` and `envs` requests; `auth-agent-req@openssh.com` only in recording-proxy mode.
  - `direct-tcpip` channels (`teleport.ChanDirectTCPIP`) on proxy are handled as ProxyJump (`handleProxyJump`) and take the target host/port from the direct-tcpip payload, equivalent to subsystem `proxy:host:port` (`lib/srv/regular/sshserver.go:1543-1570, handleProxyJump`).
- `ProxyCommand` delegation pattern (what reference `tsh proxy ssh` does, `tool/tsh/common/proxy.go:onProxyCommandSSH`): a tiny local helper (no UX) connects to proxy via `TransportService.ProxySSH` (6.1), receives raw SSH bytes to the target node, and copies stdin/stdout (`utils.ProxyConn`). System `ssh` is then invoked with `-o ProxyCommand="<helper> ..."` and uses the generated user SSH private key + certificate (`IdentityFile` + `CertificateFile`) and a known_hosts file containing the `@cert-authority` line from `host_signers[].checking_keys` for `<proxy>,<cluster>,*.<cluster>`. SSH authentication and host verification then terminate end-to-end at the target node; the helper only transports bytes.
- Alternative for a system SSH client without TransportService: a local loopback TCP listener that pipes to TLS(ALPN `teleport-proxy-ssh`) can expose the proxy SSH server as a plain TCP SSH endpoint; client then uses subsystem/direct-tcpip above. This is less efficient and is optional.

### 6.3 Local TLS/ALPN tunneling for external tools
A local helper binds **only** `127.0.0.1`/`::1` (never `0.0.0.0` unless explicit unsafe flag), accepts tool connections, upgrades each to TLS to proxy web listener, and shuttles bytes:
- **system ssh / SSH tools:** use 6.2 ProxyCommand helper (TransportService) or loopback TLS tunnel to `teleport-proxy-ssh`; supply SSH key + cert + CA known_hosts.
- **kubectl:** issue a Kubernetes TLS cert via `GenerateUserCerts{Usage=Kubernetes, KubernetesCluster:<name>, TLSPublicKey, Expires}`; generate a standard kubeconfig whose cluster `server` is `https://<proxy-web-addr>` (or loopback local proxy), `tls-server-name` = `kube-teleport-proxy-alpn.<proxyHost>` (or `kube-teleport-proxy-alpn.teleport.cluster.local` when proxy host is IP/empty; `lib/client/api.go:GetKubeTLSServerName`), `certificate-authority-data` = cluster Host CA (or proxy root CA in local-proxy mode), `client-certificate-data`/`client-key-data` = kube TLS cred; ALPN/SNI router detects SNI prefix `kube-teleport-proxy-alpn.` before ALPN and forwards raw TLS to kube proxy (`lib/srv/alpnproxy/proxy.go:shouldRouteToKubeService`). Alternatively local HTTP reverse proxy (loopback) terminating tool HTTP and dialing kube proxy with mTLS + SNI (like `lib/srv/alpnproxy/local_proxy.go:makeHTTPReverseProxy`, `tool/tsh/common/kube_proxy.go`); loopback only.
- **Database clients:** issue DB TLS cert via `GenerateUserCerts{Usage=Database, RouteToDatabase{ServiceName,Protocol,Username,Database}, TLSPublicKey, Expires}`; run loopback TCP listener that wraps each connection in TLS to proxy with client cert and ALPN `ToALPNProtocol(protocol)` (`lib/srv/alpnproxy/common/protocols.go:ToALPNProtocol`; e.g. postgres→`teleport-postgres`, mysql→`teleport-mysql`), optional `-ping` suffix/framing; verify server against cluster Host CA when using TLS-routing upgrade, otherwise system roots for proxy web cert; the DB cert's `RouteToDatabase` OIDs tell the proxy which database service to dial (`lib/srv/db` uses `dbutils.IsDatabaseConnection`). For Postgres/MySQL, tool-specific TLS parameters/certs can be generated by the helper (e.g. local self-signed CA + cert/key files for the client; `tool/tsh/common/proxy.go:dbProxyTpl`) — the v1 spec requires only that secret material stays 0600 and the listener is loopback.
- **App access (metadata only in v1):** app cert via `GenerateUserCerts{Usage=App, RouteToApp{Name,PublicAddr,ClusterName}, TLSPublicKey}`; use HTTP reverse proxy or direct HTTPS to proxy with app certificate; not required for v1 conformance beyond metadata listing.

## 7. Error handling, expiry, and re-auth

### 7.1 HTTP WebAPI errors
- Non-200 responses from proxy JSON APIs use `{"error":{"message":"<text>"}}` (Go `trace.WriteError`); some fronting load balancers return HTML; clients MUST bound body read (reference caps at 4096 bytes, `api/client/webclient/webclient.go:maxErrorResponseBodyBytes`) and MUST NOT treat HTML as a Teleport error. `Content-Type` may be non-JSON; `webclient` still tries JSON only on 200 for ping to preserve legacy behavior.
- Common statuses (from `trace` mapping): bad request/wrong content type → 400; invalid credentials/missing rate limit → 401/403/429 depending handler (invalid login message is deliberately generic); `429` rate limiting; `404` unknown endpoint/proxy; `500` proxy/auth unhealthy. Web session cookie/bearer tokens are only for WebAPI flows; v1 cert flows should not depend on them.

### 7.2 gRPC errors
Server interceptor `trail.ToGRPC` converts trace errors: `AccessDenied`→`PermissionDenied(7)`, `BadParameter`→`InvalidArgument(3)`, `NotFound`→`NotFound(5)`, `AlreadyExists`→`AlreadyExists(6)`, `CompareFailed`→`FailedPrecondition(9)`, `LimitExceeded`→`ResourceExhausted(8)`, `ConnectionProblem`→`Unavailable(14)`, `NotImplemented`→`Unimplemented(12)`, unknown→`Unknown(2)`; message is `trace.UserMessage` (`api/trail/trail.go`). Client gRPC interceptor maps back to typed errors and retains `RemoteError`; reconnect/retry only on transient `Unavailable`/network errors, never on `PermissionDenied`/`Unauthenticated`. TLS handshake failures (expired/missing/invalid client cert) occur before gRPC and surface as connection/TLS errors; there is no plaintext fallback.

### 7.3 Certificate expiry, re-auth, MFA re-challenge
- Clients MUST track X.509 `NotAfter` and SSH `ValidBefore`; treat certs within 5 seconds of expiry as expired (`lib/client/api.go` expiry checks) and prompt for re-login before expiry. Expired certs produce TLS `expired certificate` or auth errors; a client MUST NOT silently downgrade to insecure/unauthenticated mode. Re-authentication always issues fresh keys/certs (new login) unless a valid login cert is used to `GenerateUserCerts` for a new target/access request; server reissues new certs signed by same CA, but `GenerateUserCerts` cannot resurrect an expired TLS session (TLS handshake fails first).
- Access-request reissue: after approval, call `GenerateUserCerts{Usage=All, AccessRequests:[approvedID], ...}` (reusing existing keys or new keys) to get certs with `ActiveRequests` OIDs; use those for new connections; revoke locally by dropping the cert when request expires.
- Per-session MFA: see 5.2; if `IsMFARequired`/challenge says required and no TOTP or WebAuthn response can be satisfied, abort connection; never bypass. Reusable MFA response expiry (`ErrExpiredReusableMFAResponse`) requires a new challenge. If `CreateAuthenticateChallenge` returns `MFA_REQUIRED_NO`, proceed without prompt. For WebAuthn per-session MFA, if the returned challenge is field 3 only and the client cannot perform a WebAuthn ceremony, report unsupported MFA mode rather than falling back to TOTP when the server did not offer one.
- WebAuthn/passwordless/browser MFA failures (invalid assertion, wrong RPID/origin, missing/foreign browser request ID, rejected callback URL) MUST fail closed and MUST NOT downgrade to password-only or TOTP. Browser MFA callbacks follow the same loopback/AES-GCM validation rules as SSO (§3.2/§3.5).
- RBAC denial: gRPC `PermissionDenied` / HTTP 403; surface message but do not retry with different credentials automatically. Common messages: `access denied to <login> connecting to <node>` (live), `User does not have access to any of the requested kinds: [...]`, `cannot request role <role>` (access request validation), `access denied` for cert reissue impersonation.
- Timeouts/keepalives: HTTP defaults: `DefaultIOTimeout=30s`, `DefaultIdleTimeout=30s` (`api/defaults/defaults.go`); server keepalive TTL `1m`, check interval `5m`, `KeepAliveCountMax=3`; SSH dial timeout from `proxy.ssh.dial_timeout` (30s); SSO callback wait 180s (`lib/defaults/defaults.go:SSOCallbackTimeout`); proxy `-ping` ALPN sends 4-byte zero frames every 30s. Use bounded context deadlines on every RPC/dial; handle `deadline exceeded`/`Unavailable` with jittered retry only for idempotent discovery/list calls.

## 8. Reference live-captured examples and version notes

See `fixtures/` for sanitized real payloads: `ping.json`, `mfa_login_begin.json`, `mfa_login_finish_request.json`, `cli_login_response.json`, `x509_user_cert.txt`, `ssh_user_cert.txt`, `access_request.json`, error samples, and the v1.1 set `ping_webauthn_passwordless.json`, `mfa_login_begin_webauthn.json`, `mfa_login_begin_passwordless.json`, `mfa_login_begin_browser_mfa.json`, `mfa_login_begin_*_request.json`, `mfa_login_finish_webauthn_request.json`, `mfa_login_finish_passwordless_request.json`, `mfa_login_finish_browser_request.json`, `mfa_browser_authenticatechallenge_{request,response}.json`, `mfa_browser_put_request.json`, `browser_mfa_put_response.json`. See `harness/README.md` for v1 reproduction and `fixtures/README.md` for v1.1 capture provenance. Version quirks (e.g. OIDC/SAML web endpoints are Enterprise-repository code; Enterprise binary license requirement; v19-vs-v18 diffs; v1.1 wire encoding/JSON quirks) are documented in `03-open-questions-and-quirks.md`.
