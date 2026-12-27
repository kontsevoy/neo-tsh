# proto-minimal ↔ canonical Teleport mapping

Baseline: checkout `1283425b60e` (`api.Version = 19.0.0-prealpha.2`). Minimal files are pure proto3, no gogoproto imports, no external Teleport imports. Package names, services, messages, field names/numbers, labels, oneofs and wire types match canonical definitions. Omitted fields/RPCs are absent; proto3 unknown fields are ignored.

Validation: `protoc` 3.21.12 was available and compiled the tree cleanly:

```
cd proto-minimal
protoc -I . --descriptor_set_out=/tmp/minimal.pb --include_imports $(find teleport -name '*.proto' | sort)
# exit 0, no warnings
```

## File mapping
| Minimal file | Canonical source | Package | Service(s) |
|---|---|---|---|
| `teleport/legacy/types/types.proto` | `api/proto/teleport/legacy/types/types.proto`, `metadata.proto`, `resources.proto` | `types` | — |
| `teleport/legacy/types/webauthn/webauthn.proto` | `api/proto/teleport/legacy/types/webauthn/webauthn.proto` | `webauthn` | — (assertion message subset) |
| `teleport/mfa/v1/mfa.proto` | `api/proto/teleport/mfa/v1/mfa.proto` | `teleport.mfa.v1` | — |
| `teleport/legacy/client/proto/authservice.proto` | `api/proto/teleport/legacy/client/proto/authservice.proto`, `certs.proto` | `proto` | `AuthService` subset |
| `teleport/transport/v1/transport_service.proto` | `api/proto/teleport/transport/v1/transport_service.proto` | `teleport.transport.v1` | `TransportService` (`GetClusterDetails`, `ProxySSH`) |

## Service/RPC mapping
| RPC | Canonical line | Request → Response |
|---|---|---|
| `proto.AuthService.GenerateUserCerts` | `authservice.proto:3222` | `UserCertsRequest` → `Certs` |
| `proto.AuthService.CreateAuthenticateChallenge` | `authservice.proto:3548` | `CreateAuthenticateChallengeRequest` → `MFAAuthenticateChallenge` |
| `proto.AuthService.IsMFARequired` | `authservice.proto:3234` | `IsMFARequiredRequest` → `IsMFARequiredResponse` |
| `proto.AuthService.ListUnifiedResources` | `authservice.proto:3947` | `ListUnifiedResourcesRequest` → `ListUnifiedResourcesResponse` |
| `proto.AuthService.ListAccessRequests` | `authservice.proto:3240` | `ListAccessRequestsRequest` → `ListAccessRequestsResponse` |
| `proto.AuthService.GetAccessRequestsV2` | `authservice.proto:3237` | `types.AccessRequestFilter` → stream `types.AccessRequestV3` |
| `proto.AuthService.CreateAccessRequestV2` | `authservice.proto:3243` | `types.AccessRequestV3` → `types.AccessRequestV3` |
| `proto.AuthService.SetAccessRequestState` | `authservice.proto:3247` | `RequestStateSetter` → `google.protobuf.Empty` |
| `teleport.transport.v1.TransportService.GetClusterDetails` | `transport_service.proto:30` | `GetClusterDetailsRequest` → `GetClusterDetailsResponse` |
| `teleport.transport.v1.TransportService.ProxySSH` | `transport_service.proto:37` | stream `ProxySSHRequest` ↔ stream `ProxySSHResponse` |

## Message and field-number mapping

Legend: `pkg` = canonical package (`types`, `proto`, `teleport.mfa.v1`, `teleport.transport.v1`); every included field below was compared by number/type/name against the canonical `.proto`. Fields listed as omitted are intentionally absent (higher-numbered/unused fields do not affect wire parsing).

### `proto` (`api/proto/teleport/legacy/client/proto/*.proto`)
- `Certs` (`certs.proto:27`): `SSH=1 bytes`, `TLS=2 bytes`, `TLSCACerts=3 rep bytes`, `SSHCACerts=4 rep bytes` — all included/same.
- `RouteToDatabase` (`authservice.proto:332`): included 1-5 exact.
- `RouteToApp` (`authservice.proto:362`): included `Name=1, PublicAddr=3, ClusterName=4, AWSRoleARN=5, AzureIdentity=6, GCPServiceAccount=7, URI=8, TargetPort=9 uint32, AWSCredentialProcessCredentials=10, scope=11`; reserved 2 preserved in canonical; omitted none of the numeric fields above.
- `UserCertsRequest` (`authservice.proto:137`): included `Username=2 string`, `Expires=3 Timestamp`, `Format=4 string`, `RouteToCluster=5 string`, `AccessRequests=6 rep string`, `KubernetesCluster=7 string`, `RouteToDatabase=8`, `NodeName=9 string`, `Usage=10 CertUsage`, `RouteToApp=11`, `RoleRequests=12 rep string`, `UseRoleRequests=14 bool`, `DropAccessRequests=15 rep string`, `ConnectionDiagnosticID=16 string`, `MFAResponse=18 MFAAuthenticateResponse`, `SSHLogin=19 string`, `Purpose=21 CertPurpose`, `SSHPublicKey=22 bytes`, `TLSPublicKey=23 bytes`. Nested enums: `CertUsage` values 0-7 exact; `CertPurpose` values 0-2 exact. Omitted canonical fields: 13 (WindowsDesktop), 17 (Requester), 25/26 attestation statements, 27 ReissuableRoleImpersonation, 28 LinuxDesktop. Reserved 1,20 untouched/absent.
- `CreateAuthenticateChallengeRequest` (`authservice.proto:2148`): oneof `Request`: `UserCredentials=1`, `RecoveryStartTokenID=2 string`, `ContextUser=3`, `Passwordless=4 Passwordless` (`Passwordless{}` at `authservice.proto:2144`); included `MFARequiredCheck=5`, `ChallengeExtensions=6`, `SSOClientRedirectURL=7`, `ProxyAddress=8`, `BrowserMFATSHRedirectURL=9`, `BrowserMFARequestID=10`.
- `UserCredentials` (Username=1, Password=2 bytes), `ContextUser` (empty) — exact.
- `MFAAuthenticateChallenge` (`authservice.proto:1356`): `TOTP=2 TOTPChallenge`, `WebauthnChallenge=3 webauthn.CredentialAssertion`, `MFARequired=4 enum`, `BrowserMFAChallenge=6 BrowserMFAChallenge` — exact; omitted 5 (SSO).
- `MFAAuthenticateResponse` (`authservice.proto:1385`): oneof `TOTP=2 TOTPResponse`, `Webauthn=3 webauthn.CredentialAssertionResponse`, `Browser=5 BrowserMFAResponse` — exact; omitted 4 (SSO).
- `TOTPChallenge` (empty), `TOTPResponse{Code=1 string}` — exact.
- `BrowserMFAChallenge` (`authservice.proto:1427`): `request_id=1 string` — exact. `BrowserMFAResponse` (`:1433`): `request_id=1 string`, `webauthn_response=2 webauthn.CredentialAssertionResponse` — exact.
- `MFARequired` enum values 0/1/2 exact.
- `NodeLogin{Node=1, Login=2}`, `IsMFARequiredRequest` oneof `KubernetesCluster=1 string`, `Database=2 RouteToDatabase`, `Node=3 NodeLogin`, `App=6 RouteToApp` — exact; omitted 4/5/7.
- `IsMFARequiredResponse{Required=1 bool, MFARequired=2 MFARequired}` — exact.
- `ListUnifiedResourcesRequest` (`authservice.proto:2395`): `Kinds=1 rep string`, `Limit=2 int32`, `StartKey=3 string`, `Labels=4 map<string,string>`, `PredicateExpression=5 string`, `SearchKeywords=6 rep string`, `SortBy=7 types.SortBy`, `UseSearchAsRoles=9 bool`, `UsePreviewAsRoles=10 bool`, `PinnedOnly=11 bool`, `IncludeLogins=12 bool`, `IncludeRequestable=14 bool` — exact; omitted WindowsDesktopFilter=8.
- `ListUnifiedResourcesResponse` (`authservice.proto:2438`): `Resources=1 rep PaginatedResource`, `NextKey=2 string` — exact.
- `PaginatedResource` (`authservice.proto:2321`): oneof `resource`: `DatabaseServer=1 types.DatabaseServerV3`, `AppServer=2 types.AppServerV3`, `Node=3 types.ServerV2`, `KubeCluster=6 types.KubernetesClusterV3`, `KubernetesServer=7 types.KubernetesServerV3`; `Logins=13 rep string`, `RequiresRequest=14 bool` — exact; omitted other oneof arms (5,8-10,12,15-17), `Principals=18`.
- `AccessRequestSort` (`authservice.proto:2994`): values DEFAULT=0, CREATED=1, STATE=2, USER=3 exact.
- `UserDisplay{Primary=1, Secondary=2}`, `ListAccessRequestsRequest{Filter=1 types.AccessRequestFilter, Sort=2, Descending=3, Limit=4 int32, StartKey=5}` (`authservice.proto:3011`), `ListAccessRequestsResponse{AccessRequests=1 rep types.AccessRequestV3, NextKey=2, UserDisplays=3 map<string,UserDisplay>}` (`:3043`) — exact.
- `RequestStateSetter` (`authservice.proto:442`): `ID=1, State=2 types.RequestState, Delegator=3, Reason=4, Roles=6 rep string, AssumeStartTime=7 Timestamp` — exact; omitted Annotations=5 (customtype).

### `types` (`api/proto/teleport/legacy/types/{metadata,resources,types}.proto`)
- `Metadata` (`metadata.proto:28`): `Name=1`, `Namespace=2`, `Description=3`, `Labels=5 map<string,string>`, `Expires=6 Timestamp`, `Revision=8` — exact; reserved 7 omitted.
- `ResourceID` (`resources.proto:28`): `ClusterName=1`, `Kind=2`, `Name=3`, `SubResourceName=4` — exact.
- `CommandLabelV2` (`types.proto:1319`): `Period=1 int64`, `Command=2 rep string`, `Result=3 string` — exact.
- `SortBy` (`types.proto:7381`): `IsDesc=1 bool`, `Field=2 string` — exact.
- `ServerV2` (`types.proto:932`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=6` — exact. `ServerSpecV2` (`:957`): `Addr=1`, `Hostname=3`, `CmdLabels=4 map<string,CommandLabelV2>`, `UseTunnel=6 bool`, `Version=7`, `public_addrs=13 rep string` — exact; omitted Rotation=5, PeerAddr=11, ProxyIDs=12, CloudMetadata=14, GitHub=15, relay_group/relay_ids=16/17, component_features=18, immutable_labels=19 (reserved 2/8/9/10).
- `KubernetesClusterV3` (`types.proto:5552`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=7` — exact; omitted status=6. `KubernetesClusterSpecV3` (`:5579`): `DynamicLabels=1 map<string,CommandLabelV2>` — exact; omitted fields 2-5.
- `KubernetesServerV3` (`:5674`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=7` — exact; omitted status=6. `KubernetesServerSpecV3` (`:5701`): `Version=1, Hostname=2, HostID=3, Cluster=5 KubernetesClusterV3, ProxyIDs=6, relay_group=7, relay_ids=8` — exact; omitted Rotation=4.
- `DatabaseV3` (`:248`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5` — exact; omitted status=6. `DatabaseSpecV3` (`:277`): `Protocol=1, URI=2` — exact; omitted other fields.
- `DatabaseServerV3` (`:165`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=7` — exact; omitted status=6. `DatabaseServerSpecV3` (`:196`): `Version=6, Hostname=7, HostID=8, Database=12 DatabaseV3, ProxyIDs=13, relay_group=14, relay_ids=15` — exact (reserved 1-5,9,11).
- `AppV3` (`:1105`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=6` — exact. `AppSpecV3` (`:1171`): `URI=1, PublicAddr=2` — exact; omitted fields 3-17.
- `AppServerV3` (`:1047`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5, scope=6` — exact. `AppServerSpecV3` (`:1072`): `Version=1, Hostname=2, HostID=3, App=5 AppV3, ProxyIDs=6, relay_group=7, relay_ids=8` — exact; omitted Rotation=4, component_features=9.
- `RequestState` enum (`:3456`): NONE=0, PENDING=1, APPROVED=2, DENIED=3, PROMOTED=4 — exact.
- `AccessRequestScope` enum (`:3653`): DEFAULT=0, MY_REQUESTS=1, NEEDS_REVIEW=2, REVIEWED=3 — exact.
- `AccessRequestV3` (`:3314`): `Kind=1, SubKind=2, Version=3, Metadata=4, Spec=5` — exact.
- `AccessReview` (`:3391`): `Author=1, Roles=2, ProposedState=3 RequestState, Reason=4, Created=5 Timestamp, AssumeStartTime=10 Timestamp, SubmittedBy=11, submitted_on_behalf_of_author=12 bool` — exact; omitted 6/7/8/9.
- `AccessRequestSpecV3` (`:3491`): `User=1, Roles=2, State=3, Created=4, Expires=5, RequestReason=6, ResolveReason=7, Reviews=12 rep AccessReview, SuggestedReviewers=13 rep string, RequestedResourceIDs=14 rep ResourceID, LoginHint=15, DryRun=16, MaxDuration=17, SessionTTL=18, AssumeStartTime=21, ResourceExpiry=22` — exact; omitted custom/map/enum fields 8-11, old 19 reserved, 20 PromotedAccessList, 23-26; field 21/22 nullable timestamps wire-identical.
- `AccessRequestFilter` (`:3668`): `ID=1, User=2, State=3 RequestState, SearchKeywords=4 rep string, Scope=5 AccessRequestScope, Requester=6` — exact.

### `webauthn` (`api/proto/teleport/legacy/types/webauthn/webauthn.proto`)
- Assertion/login subset only: `CredentialAssertion{public_key=1}` (`:51`); `PublicKeyCredentialRequestOptions{challenge=1 bytes, timeout_ms=2 int64, rp_id=3, allow_credentials=4 rep CredentialDescriptor, extensions=5, user_verification=6 string}` (`:58`); `CredentialAssertionResponse{type=1, raw_id=2 bytes, response=3 AuthenticatorAssertionResponse, extensions=4}` (`:75`); `AuthenticatorAssertionResponse{client_data_json=1, authenticator_data=2, signature=3, user_handle=4}` (`:91`); `AuthenticationExtensionsClientInputs{app_id=1, cred_props=2}` (`:177`); `AuthenticationExtensionsClientOutputs{app_id=1, cred_props=2}` (`:191`); `CredentialPropertiesOutput{rk=1}` (`:203`); `CredentialDescriptor{type=1, id=2 bytes}` (`:225`) — field numbers/types/names exact; comments/options removed, gogoproto options omitted. Omitted creation/registration messages (`CredentialCreation*`, `PublicKeyCredentialCreationOptions`, `AuthenticatorAttestationResponse`, `AuthenticatorSelection`, `CredentialParameter`, `RelyingPartyEntity`, `UserEntity`) and `google.protobuf` imports; no `gogoproto/gogo.proto` import.

### `teleport.mfa.v1` (`api/proto/teleport/mfa/v1/mfa.proto`)
- `ChallengeExtensions{scope=1 ChallengeScope, allow_reuse=2 ChallengeAllowReuse, user_verification_requirement=3 string}` — exact.
- `ChallengeScope` enum values 0-9 exact; `ChallengeAllowReuse` values 0-2 exact.

### `teleport.transport.v1` (`api/proto/teleport/transport/v1/transport_service.proto`)
- `Service TransportService`: `GetClusterDetails` and `ProxySSH` signatures exact; omitted `ProxyCluster` and `ProxyWindowsDesktopSession`.
- `ProxySSHRequest`: `dial_target=1 TargetHost`; oneof `frame`: `ssh=2 Frame`, `agent=3 Frame` — exact.
- `ProxySSHResponse`: `details=1 ClusterDetails`; oneof `frame`: `ssh=2 Frame`, `agent=3 Frame` — exact.
- `Frame{payload=1 bytes}`, `TargetHost{host_port=1, cluster=2}`, `GetClusterDetailsRequest{}`, `GetClusterDetailsResponse{details=1}`, `ClusterDetails{fips_enabled=1}` — exact.

## Omitted canonical surface (intentional pruning)
- All other `proto.AuthService` RPCs (inventory, presence, sessions, recording, user/role CRUD, CA rotation, OIDC/SAML/GitHub admin, WebAuthn/MFA registration, web sessions/tokens, etc.), `proto.AuthService.WatchEvents`, `GetClusterNetworkingConfig`, `GetCurrentUser`, `GetAccessCapabilities`, `GenerateOpenSSHCert`, `GenerateUserSingleUseCerts` (streaming variant; normal `GenerateUserCerts` with `Purpose=SINGLE_USE_CERTS` is included), `Ping`, audit/event RPCs.
- All other resource kinds/messages in `types.proto` (roles, users, tokens, cert authorities, locks, sessions, Windows/Linux desktops, cloud integrations, scopes, etc.) and all other canonical files in `api/proto/teleport/`.
- WebAuthn registration/creation messages, SSO MFA messages (`SSOChallenge`, `SSOResponse`) and `mfa/v1` `MFAService` RPCs (`CompleteBrowserMFAChallenge` is called by the Web UI/proxy, not by CLI clients in the captured browser MFA flow), `mfa/v2` messages/services, and `webauthn/v2`.
- `transport_service.proto` Windows desktop and ProxyCluster RPCs; U2F messages.
