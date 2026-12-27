#!/usr/bin/env python3
"""Baseline adapter: official tsh CLI. Used to validate harness and capture baseline metrics.

Adapter protocol (see harness/README.md): subcommands login, list-nodes, ssh-exec <login> <node> <cmd>,
ssh-pty <login> <node> <cmd>, port-forward <login> <node> <local_port> <target_host> <target_port>,
request-list, request-create <role> <reason>, request-show <id>, invalid-cert-check,
expired-cert-check, local-tunnel db <local_port>, binary-path, version.
Credentials come from HARNESS_ENV_FILE/cluster.env; state lives in ADAPTER_STATE_DIR.
"""
import base64, hashlib, hmac, os, pty, select, shutil, struct, subprocess, sys, tempfile, time

def load_env():
    p = os.environ.get("HARNESS_ENV_FILE") or os.path.join(os.environ.get("HARNESS_RUN_DIR", "/tmp/teleport-client-spec-harness"), "cluster.env")
    out = {}
    if os.path.exists(p):
        for line in open(p):
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1); out[k] = v
    for k in list(out):
        os.environ.setdefault(k, out[k])
    return out

def totp(secret):
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 0xf
    return str((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000).zfill(6)

def tsh_bin():
    return os.environ.get("TSH_BIN") or shutil.which("tsh") or "tsh"

def run_tsh(args, state=None, check=False):
    state = state or os.environ.get("ADAPTER_STATE_DIR", "/tmp/tsh-adapter-state")
    env = os.environ.copy(); env["TELEPORT_HOME"] = state
    p = subprocess.run([tsh_bin()] + args, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and p.returncode != 0:
        sys.stderr.write(p.stderr); sys.exit(p.returncode)
    return p

def pty_login(state, proxy, user, password, secret, timeout=45):
    os.makedirs(state, exist_ok=True)
    master, slave = pty.openpty()
    env = os.environ.copy(); env["TELEPORT_HOME"] = state; env["TERM"] = "xterm"
    cmd = [tsh_bin(), "login", f"--proxy={proxy}", "--insecure", f"--user={user}", "--auth=local"]
    p = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    buf = b""; sent_pw = False; sent_code = False; started = time.time()
    try:
        while time.time() - started < timeout:
            r, _, _ = select.select([master], [], [], 0.25)
            if r:
                try: data = os.read(master, 8192)
                except OSError: break
                if not data: break
                buf += data
                if not sent_pw and b"Enter password" in buf:
                    os.write(master, (password + "\n").encode()); sent_pw = True
                if not sent_code and b"OTP" in buf:
                    time.sleep(0.15)
                    os.write(master, (totp(secret) + "\n").encode()); sent_code = True
            if p.poll() is not None:
                break
        else:
            p.kill()
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    rc = p.wait()
    return rc, buf.decode(errors="replace")

def login_into(env, state):
    proxy = env.get("HARNESS_PROXY_ADDR", "localhost:3080")
    user = env.get("HARNESS_USER", "alice")
    pw = env.get("HARNESS_PASSWORD", "")
    secret = env.get("HARNESS_TOTP_SECRET", "")
    out = ""
    for attempt in range(2):
        rc, out = pty_login(state, proxy, user, pw, secret)
        if rc == 0:
            return 0, out
        if attempt == 0:
            # TOTP replay window from signup: wait for the next 30-second step and retry.
            time.sleep(31 - (time.time() % 30))
    return 1, out

def cmd_login(env, state):
    rc, out = login_into(env, state)
    if rc == 0:
        print(out)
    else:
        sys.stderr.write(out)
    return rc

def main():
    env = load_env()
    state = os.environ.get("ADAPTER_STATE_DIR", "/tmp/tsh-adapter-state")
    if len(sys.argv) < 2:
        print("usage: tsh_baseline.py <command> [args]", file=sys.stderr); return 2
    cmd = sys.argv[1]; args = sys.argv[2:]
    if cmd == "binary-path":
        print(tsh_bin()); return 0
    if cmd == "version":
        p = subprocess.run([tsh_bin(), "version"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(p.stdout); return p.returncode
    if cmd == "login":
        return cmd_login(env, state)
    if cmd == "list-nodes":
        p = run_tsh(["ls", "--format=json", "--insecure"], state); sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); return p.returncode
    if cmd == "ssh-exec":
        if len(args) < 3: print("usage: ssh-exec <login> <node> <command>", file=sys.stderr); return 2
        p = run_tsh(["ssh", "--insecure", f"{args[0]}@{args[1]}", args[2]], state); sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); return p.returncode
    if cmd == "ssh-pty":
        if len(args) < 3: print("usage: ssh-pty <login> <node> <command>", file=sys.stderr); return 2
        p = run_tsh(["ssh", "--insecure", "-t", f"{args[0]}@{args[1]}", args[2]], state); sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); return p.returncode
    if cmd == "port-forward":
        if len(args) < 5: print("usage: port-forward <login> <node> <local_port> <target_host> <target_port>", file=sys.stderr); return 2
        login, node, local_port, target_host, target_port = args[:5]
        env2 = os.environ.copy(); env2["TELEPORT_HOME"] = state
        argv = [tsh_bin(), "ssh", "--insecure", "-N", "-L", f"127.0.0.1:{local_port}:{target_host}:{target_port}", f"{login}@{node}"]
        os.execvpe(argv[0], argv, env2)
    if cmd == "request-list":
        p = run_tsh(["request", "ls", "--my-requests", "--insecure"], state); sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); return p.returncode
    if cmd == "request-create":
        if len(args) < 2: print("usage: request-create <role> <reason>", file=sys.stderr); return 2
        p = run_tsh(["request", "create", f"--roles={args[0]}", f"--reason={args[1]}", "--nowait", "--insecure"], state)
        out = p.stdout + "\n" + p.stderr
        rid = ""
        for line in out.splitlines():
            if line.strip().startswith("Request ID:"):
                rid = line.split(":", 1)[1].strip().split()[0]
        if rid: print(rid)
        else: sys.stderr.write(out)
        return 0 if rid else 1
    if cmd == "request-show":
        if len(args) < 1: print("usage: request-show <id>", file=sys.stderr); return 2
        p = run_tsh(["request", "show", args[0], "--insecure"], state); sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); return p.returncode
    if cmd == "invalid-cert-check":
        tmp = tempfile.mkdtemp(prefix="tsh-badcert-")
        try:
            shutil.copytree(state, tmp, dirs_exist_ok=True)
            proxy = env.get("HARNESS_PROXY_ADDR", "localhost:3080").split(":")[0]
            pdir = os.path.join(tmp, "keys", proxy)
            changed = 0
            for root, _, files in os.walk(pdir):
                for fn in files:
                    if fn.endswith(".crt"):
                        fpath = os.path.join(root, fn)
                        open(fpath, "w").write("-----BEGIN CORRUPTED CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                        changed += 1
            if not changed:
                print("no TLS cert found to corrupt", file=sys.stderr); return 2
            p = run_tsh(["ls", "--insecure"], tmp)
            if p.returncode != 0:
                print("invalid cert rejected:", (p.stderr or p.stdout).splitlines()[-1] if (p.stderr or p.stdout) else "error"); return 0
            print("ERROR: tsh accepted a corrupted certificate", file=sys.stderr); return 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if cmd == "expired-cert-check":
        tmp = tempfile.mkdtemp(prefix="tsh-expired-")
        try:
            shutil.copytree(state, tmp, dirs_exist_ok=True)
            proxy = env.get("HARNESS_PROXY_ADDR", "localhost:3080").split(":")[0]
            user = env.get("HARNESS_USER", "alice")
            node = env.get("HARNESS_NODE_NAME", "harness-node")
            pdir = os.path.join(tmp, "keys", proxy)
            changed = 0
            for fn in os.listdir(pdir):
                if fn.endswith(".crt"):
                    cert = os.path.join(pdir, fn)
                    key = os.path.join(pdir, fn[:-4] + ".key")
                    if not os.path.exists(key):
                        continue
                    csr = os.path.join(tmp, "exp.csr"); exp = os.path.join(tmp, "exp.crt")
                    subprocess.run(["openssl", "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={user}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                    subprocess.run(["openssl", "x509", "-req", "-in", csr, "-signkey", key, "-out", exp, "-not_before", "20200101000000Z", "-not_after", "20200102000000Z"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                    shutil.copyfile(exp, cert)
                    changed += 1
            if not changed:
                print("no TLS cert/key found to expire", file=sys.stderr); return 2
            p = run_tsh(["ls", "--insecure"], tmp)
            combined = p.stdout + p.stderr
            if p.returncode == 0:
                print("ERROR: tsh accepted an expired certificate", file=sys.stderr); return 1
            if "expired" not in combined.lower():
                print("ERROR: rejected expired cert but error did not mention expiry: " + combined[:200], file=sys.stderr); return 1
            print("expired certificate rejected:", combined.strip().splitlines()[-1][:160])
            reauth = tempfile.mkdtemp(prefix="tsh-reauth-")
            try:
                rc, out = login_into(env, reauth)
                if rc != 0:
                    print("ERROR: re-authentication failed after expiry: " + out[-300:], file=sys.stderr); return 1
                p2 = run_tsh(["ls", "--insecure"], reauth)
                if p2.returncode != 0 or node not in p2.stdout:
                    print("ERROR: post-reauth list failed: " + (p2.stderr or p2.stdout)[:200], file=sys.stderr); return 1
                shutil.rmtree(state, ignore_errors=True)
                shutil.copytree(reauth, state, dirs_exist_ok=True)
            finally:
                shutil.rmtree(reauth, ignore_errors=True)
            print("re-authenticated successfully after expiry")
            return 0
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if cmd == "local-tunnel":
        if len(args) < 2: print("usage: local-tunnel db <local_port>", file=sys.stderr); return 2
        kind, local_port = args[0], args[1]
        if kind != "db":
            print(f"tsh baseline local-tunnel supports only db in harness (got {kind})", file=sys.stderr); return 2
        db_name = env.get("HARNESS_DB_NAME", "harness-db")
        db_user = env.get("HARNESS_DB_USER", env.get("HARNESS_USER", "alice"))
        db_database = env.get("HARNESS_DB_DATABASE", "postgres")
        p = run_tsh(["db", "login", db_name, "--db-user", db_user, "--db-name", db_database, "--insecure"], state)
        if p.returncode != 0:
            sys.stderr.write(p.stderr or p.stdout); return p.returncode
        env2 = os.environ.copy(); env2["TELEPORT_HOME"] = state
        argv = [tsh_bin(), "proxy", "db", "--tunnel", "--port", str(local_port), "--insecure", "--db-user", db_user, "--db-name", db_database, db_name]
        os.execvpe(argv[0], argv, env2)
    print(f"unknown command: {cmd}", file=sys.stderr); return 2

if __name__ == "__main__":
    sys.exit(main())
