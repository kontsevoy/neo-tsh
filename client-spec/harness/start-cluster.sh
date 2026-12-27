#!/usr/bin/env bash
# Start a real local Teleport test cluster: Auth + Proxy (multiplex TLS routing) + SSH node,
# seeded with a TOTP local user and access-request roles. Requires a Community/OSS teleport
# and tctl binary (Enterprise binaries require a license). Outputs the env file to stdout path.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="${HARNESS_RUN_DIR:-${TMPDIR:-/tmp}/teleport-client-spec-harness}"
WEB_PORT="${HARNESS_WEB_PORT:-3080}"
AUTH_PORT="${HARNESS_AUTH_PORT:-3025}"
SSH_PORT="${HARNESS_SSH_PORT:-3022}"
CLUSTER_NAME="${HARNESS_CLUSTER_NAME:-local.teleport.test}"
NODE_NAME="${HARNESS_NODE_NAME:-harness-node}"
USER_NAME="${HARNESS_USER:-alice}"
PASSWORD="${HARNESS_PASSWORD:-Harness-Test-Pass-123!}"
SECOND_FACTOR="${HARNESS_SECOND_FACTOR:-otp}"
DB_TARGET_PORT="${HARNESS_DB_TARGET_PORT:-15432}"
DB_NAME="${HARNESS_DB_NAME:-harness-db}"
DB_DATABASE="${HARNESS_DB_DATABASE:-postgres}"
DB_USER="${HARNESS_DB_USER:-$USER_NAME}"
OS_LOGIN="$(id -un)"

if [[ -n "${TELEPORT_BIN:-}" ]]; then
  TELEPORT="$TELEPORT_BIN"
else
  TELEPORT="$(command -v teleport || true)"
fi
if [[ -z "$TELEPORT" || ! -x "$TELEPORT" ]]; then
  echo "teleport binary not found; set TELEPORT_BIN to a Community/OSS teleport binary (e.g. teleport-v18.11.16-linux-amd64-bin.tar.gz)" >&2
  exit 2
fi
if [[ -n "${TCTL_BIN:-}" ]]; then
  TCTL="$TCTL_BIN"
elif [[ -x "$(dirname "$TELEPORT")/tctl" ]]; then
  TCTL="$(dirname "$TELEPORT")/tctl"
else
  TCTL="$(command -v tctl || true)"
fi
if [[ -z "$TCTL" || ! -x "$TCTL" ]]; then
  echo "tctl binary not found; set TCTL_BIN" >&2
  exit 2
fi
command -v python3 >/dev/null || { echo "python3 required" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl required" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl required" >&2; exit 2; }
if [[ "$SECOND_FACTOR" == "otp" ]]; then
  command -v zbarimg >/dev/null || { echo "zbarimg required for TOTP seeding (apt-get install zbar-tools), or set HARNESS_SECOND_FACTOR=off" >&2; exit 2; }
fi

# Stop any previous instance started by this script in the same run dir.
for pf in teleport.pid db.pid fakepg.pid; do
  if [[ -f "$RUN_DIR/$pf" ]]; then kill "$(cat "$RUN_DIR/$pf")" 2>/dev/null || true; fi
done
sleep 1
rm -rf "$RUN_DIR"
mkdir -p "$RUN_DIR/data" "$RUN_DIR/state" "$RUN_DIR/roles" "$RUN_DIR/dbcerts"
chmod 700 "$RUN_DIR" "$RUN_DIR/state"

cat > "$RUN_DIR/teleport.yaml" <<EOF
version: v3
teleport:
  nodename: $NODE_NAME
  data_dir: $RUN_DIR/data
  log:
    output: stderr
    severity: INFO
auth_service:
  enabled: true
  cluster_name: $CLUSTER_NAME
  listen_addr: 127.0.0.1:$AUTH_PORT
  proxy_listener_mode: multiplex
  authentication:
    type: local
    second_factor: $SECOND_FACTOR
ssh_service:
  enabled: true
  listen_addr: 127.0.0.1:$SSH_PORT
  labels:
    env: test
    harness: "true"
proxy_service:
  enabled: true
  web_listen_addr: 127.0.0.1:$WEB_PORT
  public_addr: localhost:$WEB_PORT
  acme:
    enabled: false
EOF

# Seed roles: dev-ssh (direct SSH), requestable-ssh (only via access request), requester (allowed to request it).
cat > "$RUN_DIR/roles/dev-ssh.yaml" <<EOF
kind: role
version: v6
metadata:
  name: dev-ssh
spec:
  allow:
    logins: ['{{internal.logins}}']
    node_labels:
      env: test
    rules:
      - resources: [node]
        verbs: [list, read]
EOF
cat > "$RUN_DIR/roles/requestable-ssh.yaml" <<EOF
kind: role
version: v6
metadata:
  name: requestable-ssh
spec:
  allow:
    logins: ['{{internal.logins}}']
    node_labels:
      env: test
    rules:
      - resources: [node]
        verbs: [list, read]
EOF
cat > "$RUN_DIR/roles/requester.yaml" <<EOF
kind: role
version: v6
metadata:
  name: requester
spec:
  allow:
    request:
      roles: [requestable-ssh]
      max_duration: 1h
EOF
cat > "$RUN_DIR/roles/dev-db.yaml" <<EOF
kind: role
version: v6
metadata:
  name: dev-db
spec:
  allow:
    logins: ['{{internal.logins}}']
    node_labels:
      env: test
    db_labels:
      '*': '*'
    db_users: [$DB_USER]
    db_names: [$DB_DATABASE]
    rules:
      - resources: [node]
        verbs: [list, read]
EOF

export TELEPORT_ALLOW_NO_SECOND_FACTOR=1
"$TELEPORT" start -c "$RUN_DIR/teleport.yaml" >"$RUN_DIR/teleport.log" 2>&1 &
TPID=$!
echo "$TPID" > "$RUN_DIR/teleport.pid"

for _ in $(seq 1 60); do
  if curl -sk --max-time 2 "https://localhost:$WEB_PORT/webapi/ping" >"$RUN_DIR/ping.raw" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$TPID" 2>/dev/null; then
    echo "teleport exited during startup; last log lines:" >&2
    tail -20 "$RUN_DIR/teleport.log" >&2
    exit 3
  fi
  sleep 0.5
done
if [[ ! -s "$RUN_DIR/ping.raw" ]]; then
  echo "cluster did not become ready on https://localhost:$WEB_PORT" >&2
  tail -20 "$RUN_DIR/teleport.log" >&2
  exit 3
fi
python3 - "$RUN_DIR/ping.raw" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
if not p.get("proxy", {}).get("tls_routing_enabled"):
    print("cluster ping reports tls_routing_enabled=false", file=sys.stderr); sys.exit(1)
PY

for r in "$RUN_DIR/roles/"*.yaml; do
  "$TCTL" -c "$RUN_DIR/teleport.yaml" create -f "$r" >/dev/null
done

# Local-tunnel DB fixture: fake TLS PostgreSQL target + Teleport database service.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$RUN_DIR/dbcerts/ca.key" -out "$RUN_DIR/dbcerts/ca.crt" -subj "/CN=HarnessDB-CA" -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$RUN_DIR/dbcerts/server.key" -out "$RUN_DIR/dbcerts/server.csr" -subj "/CN=127.0.0.1" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\n' > "$RUN_DIR/dbcerts/ext.cnf"
openssl x509 -req -in "$RUN_DIR/dbcerts/server.csr" -CA "$RUN_DIR/dbcerts/ca.crt" -CAkey "$RUN_DIR/dbcerts/ca.key" -CAcreateserial -out "$RUN_DIR/dbcerts/server.crt" -days 2 -extfile "$RUN_DIR/dbcerts/ext.cnf" >/dev/null 2>&1
python3 "$HERE/fake_postgres.py" "$DB_TARGET_PORT" "$RUN_DIR/dbcerts/server.crt" "$RUN_DIR/dbcerts/server.key" >"$RUN_DIR/fakepg.log" 2>&1 &
FPID=$!
echo "$FPID" > "$RUN_DIR/fakepg.pid"
sleep 0.5
if ! kill -0 "$FPID" 2>/dev/null; then
  echo "fake PostgreSQL target exited (port $DB_TARGET_PORT in use?)" >&2
  cat "$RUN_DIR/fakepg.log" >&2
  exit 3
fi
DB_TOKEN_OUT="$("$TCTL" -c "$RUN_DIR/teleport.yaml" tokens add --type=db 2>&1)"
DB_TOKEN="$(printf '%s\n' "$DB_TOKEN_OUT" | sed -n 's/.*invite token: //p' | head -1 | tr -d '\r')"
if [[ -z "$DB_TOKEN" ]]; then
  echo "failed to create db join token: $DB_TOKEN_OUT" >&2
  exit 4
fi
cat > "$RUN_DIR/db.yaml" <<EOF
version: v3
teleport:
  data_dir: $RUN_DIR/dbdata
  auth_token: $DB_TOKEN
  proxy_server: localhost:$WEB_PORT
  log:
    output: stderr
    severity: INFO
auth_service:
  enabled: no
ssh_service:
  enabled: no
proxy_service:
  enabled: no
db_service:
  enabled: yes
  databases:
    - name: $DB_NAME
      protocol: postgres
      uri: 127.0.0.1:$DB_TARGET_PORT
      ca_cert_file: $RUN_DIR/dbcerts/ca.crt
      static_labels:
        env: test
EOF
"$TELEPORT" db start -c "$RUN_DIR/db.yaml" --insecure >"$RUN_DIR/db.log" 2>&1 &
DPID=$!
echo "$DPID" > "$RUN_DIR/db.pid"
for _ in $(seq 1 60); do
  if grep -q 'Database service has successfully started' "$RUN_DIR/db.log" 2>/dev/null; then break; fi
  if ! kill -0 "$DPID" 2>/dev/null; then
    echo "database service exited during startup; last log lines:" >&2
    tail -20 "$RUN_DIR/db.log" >&2
    exit 3
  fi
  sleep 0.5
done
if ! grep -q 'Database service has successfully started' "$RUN_DIR/db.log" 2>/dev/null; then
  echo "database service did not become ready" >&2
  tail -20 "$RUN_DIR/db.log" >&2
  exit 3
fi

INVITE_OUT="$("$TCTL" -c "$RUN_DIR/teleport.yaml" users add "$USER_NAME" --roles=requester,dev-ssh,dev-db --logins="$OS_LOGIN,root" 2>&1)"
TOKEN="$(printf '%s\n' "$INVITE_OUT" | sed -n 's#.*/web/invite/\([a-zA-Z0-9]*\).*#\1#p' | head -1)"
if [[ -z "$TOKEN" ]]; then
  echo "failed to parse invite token from: $INVITE_OUT" >&2
  exit 4
fi
python3 "$HERE/seed_user.py" --url "https://localhost:$WEB_PORT" --token "$TOKEN" --password "$PASSWORD" --second-factor "$SECOND_FACTOR" --out-secret "$RUN_DIR/totp.secret" --out-uri "$RUN_DIR/totp.uri" >/dev/null

cat > "$RUN_DIR/cluster.env" <<EOF
HARNESS_RUN_DIR=$RUN_DIR
HARNESS_PROXY_ADDR=localhost:$WEB_PORT
HARNESS_PROXY_URL=https://localhost:$WEB_PORT
HARNESS_CLUSTER_NAME=$CLUSTER_NAME
HARNESS_NODE_NAME=$NODE_NAME
HARNESS_USER=$USER_NAME
HARNESS_PASSWORD=$PASSWORD
HARNESS_SECOND_FACTOR=$SECOND_FACTOR
HARNESS_TOTP_SECRET=$([[ -f "$RUN_DIR/totp.secret" ]] && cat "$RUN_DIR/totp.secret" || true)
HARNESS_LOGIN=$OS_LOGIN
HARNESS_REQUESTABLE_ROLE=requestable-ssh
HARNESS_DEV_ROLE=dev-ssh
HARNESS_DB_NAME=$DB_NAME
HARNESS_DB_DATABASE=$DB_DATABASE
HARNESS_DB_USER=$DB_USER
HARNESS_DB_PROTOCOL=postgres
HARNESS_DB_TARGET_PORT=$DB_TARGET_PORT
HARNESS_DB_SERVICE_PID=$DPID
HARNESS_FAKE_PG_PID=$FPID
HARNESS_TCTL=$TCTL
HARNESS_TELEPORT=$TELEPORT
HARNESS_TELEPORT_PID=$TPID
EOF
chmod 600 "$RUN_DIR/cluster.env" "$RUN_DIR/totp.secret" 2>/dev/null || true
echo "$RUN_DIR/cluster.env"
