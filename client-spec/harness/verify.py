#!/usr/bin/env python3
"""Language-agnostic conformance & benchmark runner for Teleport clients.

Usage: verify.py --adapter <executable> [--env-file cluster.env] [--binary <path>] [--out report.json]
The adapter executable implements the interface documented in harness/README.md.
"""
import argparse, json, os, re, shutil, signal, socket, statistics, struct, subprocess, sys, tempfile, threading, time

REQUIRED_TESTS = ["login", "list_nodes", "ssh_exec", "ssh_pty", "port_forward", "rbac_deny",
                  "access_request", "invalid_cert", "expired_cert", "local_tunnel"]

def load_env(path):
    env = os.environ.copy()
    for line in open(path):
        line = line.strip()
        if line and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1); env[k] = v
    return env

def run_adapter(adapter, args, env, timeout=90):
    t0 = time.time()
    try:
        p = subprocess.run([adapter] + args, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, time.time() - t0
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return 124, out, f"timeout after {timeout}s: {err}", time.time() - t0

def start_bg_adapter(adapter, args, env):
    return subprocess.Popen([adapter] + args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)

def stop_bg_adapter(p):
    if p is None:
        return ""
    try:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL); p.wait(timeout=2)
    except Exception:
        try: p.kill()
        except Exception: pass
    try:
        out, err = p.communicate(timeout=1)
    except Exception:
        out, err = "", ""
    return (out or "") + (err or "")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); return port

def wait_port(port, timeout=12):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3); s.close(); return True
        except OSError:
            time.sleep(0.15)
    return False

def find_request_id(text):
    for line in text.splitlines():
        if line.strip().startswith("Request ID:"):
            return line.split(":", 1)[1].strip().split()[0]
    for tok in reversed(text.split()):
        tok = tok.strip().strip('",')
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{9,}", tok) and any(c.isdigit() for c in tok):
            return tok
    return ""

def measure_binary(path):
    out = {"path": path, "exists": False, "original_bytes": None, "stripped_bytes": None,
           "original_mb": None, "stripped_mb": None, "stripped_with": None}
    if not path or not os.path.isfile(path):
        return out
    out["exists"] = True
    out["original_bytes"] = os.path.getsize(path)
    out["original_mb"] = round(out["original_bytes"] / (1024 * 1024), 2)
    strip = shutil.which("strip")
    if strip:
        tmpdir = tempfile.mkdtemp(prefix="verify-strip-")
        try:
            dst = os.path.join(tmpdir, "binary"); shutil.copy2(path, dst)
            p = subprocess.run([strip, "--strip-debug", dst], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if p.returncode == 0:
                out["stripped_bytes"] = os.path.getsize(dst)
                out["stripped_mb"] = round(out["stripped_bytes"] / (1024 * 1024), 2)
                out["stripped_with"] = "strip --strip-debug"
            else:
                out["strip_error"] = p.stderr.decode(errors="replace")[:200]
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    else:
        out["strip_error"] = "strip not available"
    return out

def test_port_forward(adapter, env, login, node):
    # Harness-owned loopback TCP echo target; adapter forwards local_port -> target via SSH direct-tcpip.
    target = socket.socket(); target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0)); target.listen(8); target_port = target.getsockname()[1]
    stop = threading.Event()
    def handle(c):
        try:
            c.settimeout(3); data = c.recv(4096)
            if data: c.sendall(b"PORTFORWARD-OK:" + data)
        except Exception: pass
        finally:
            try: c.close()
            except Exception: pass
    def serve():
        target.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = target.accept()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            except socket.timeout: continue
            except OSError: break
    t = threading.Thread(target=serve, daemon=True); t.start()
    local_port = free_port(); marker = f"pf-{int(time.time())}"
    p = start_bg_adapter(adapter, ["port-forward", login, node, str(local_port), "127.0.0.1", str(target_port)], env)
    try:
        if not wait_port(local_port, 12):
            detail = stop_bg_adapter(p)
            return False, f"local port {local_port} not listening; child={detail[-200:]!r}"
        s = socket.create_connection(("127.0.0.1", local_port), timeout=4); s.settimeout(4)
        s.sendall(marker.encode())
        data = s.recv(4096); s.close()
        ok = data == b"PORTFORWARD-OK:" + marker.encode()
        child = stop_bg_adapter(p)
        return ok, f"local_port={local_port} target_port={target_port} response={data[:80]!r} child={child[-120:]!r}"
    finally:
        stop.set(); stop_bg_adapter(p); target.close()

def test_local_tunnel_db(adapter, env):
    # Starts candidate loopback DB tunnel and speaks minimal PostgreSQL over it to fake TLS target.
    local_port = free_port()
    p = start_bg_adapter(adapter, ["local-tunnel", "db", str(local_port)], env)
    try:
        if not wait_port(local_port, 15):
            return False, f"local tunnel port {local_port} not listening; child={stop_bg_adapter(p)[-200:]!r}"
        s = socket.create_connection(("127.0.0.1", local_port), timeout=5); s.settimeout(5)
        # PostgreSQL SSLRequest -> local proxy answers 'N' (plaintext tunnel)
        s.sendall(struct.pack(">II", 8, 80877103)); ssl_resp = s.recv(1)
        if ssl_resp != b"N":
            s.close(); return False, f"unexpected SSLRequest response {ssl_resp!r}"
        db_user = env.get("HARNESS_DB_USER", "alice"); db_name = env.get("HARNESS_DB_DATABASE", "postgres")
        params = b"user\x00" + db_user.encode() + b"\x00database\x00" + db_name.encode() + b"\x00\x00"
        s.sendall(struct.pack(">II", 8 + len(params), 196608) + params)
        startup = b""
        while b"Z" not in startup and len(startup) < 4096:
            d = s.recv(4096)
            if not d: break
            startup += d
        q = b"SELECT 1\x00"; s.sendall(b"Q" + struct.pack(">I", 4 + len(q)) + q)
        resp = b""
        while len(resp) < 4096:
            d = s.recv(4096)
            if not d: break
            resp += d
            if b"ECHO:SELECT 1" in resp: break
        s.close()
        ok = b"R" in startup and b"Z" in startup and b"ECHO:SELECT 1" in resp
        child = stop_bg_adapter(p)
        return ok, f"port={local_port} startup_len={len(startup)} response={resp[:80]!r} child={child[-80:]!r}"
    except Exception as e:
        stop_bg_adapter(p)
        return False, f"local tunnel error: {type(e).__name__}: {e}"
    finally:
        stop_bg_adapter(p)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", required=True, help="path to adapter executable/script")
    ap.add_argument("--env-file", default=os.environ.get("HARNESS_ENV_FILE", os.path.join(os.environ.get("HARNESS_RUN_DIR", "/tmp/teleport-client-spec-harness"), "cluster.env")))
    ap.add_argument("--binary", default="", help="candidate binary to measure (default: adapter binary-path command)")
    ap.add_argument("--state-dir", default="", help="adapter state dir (default: <run-dir>/adapter-state)")
    ap.add_argument("--out", default="", help="write JSON report to this path")
    ap.add_argument("--keep-state", action="store_true")
    args = ap.parse_args()
    adapter = os.path.abspath(args.adapter)
    if not os.path.exists(args.env_file):
        print(f"cluster env file not found: {args.env_file}; run harness/start-cluster.sh first", file=sys.stderr); return 2
    env = load_env(args.env_file)
    run_dir = env.get("HARNESS_RUN_DIR", "/tmp/teleport-client-spec-harness")
    state = args.state_dir or os.path.join(run_dir, "adapter-state")
    if os.path.isdir(state) and not args.keep_state:
        shutil.rmtree(state)
    os.makedirs(state, exist_ok=True); os.chmod(state, 0o700)
    env["ADAPTER_STATE_DIR"] = state
    env["HARNESS_ENV_FILE"] = os.path.abspath(args.env_file)
    results = {}
    def record(name, ok, detail):
        results[name] = {"pass": bool(ok), "detail": detail}
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    # 1. login
    rc, out, err, dt = run_adapter(adapter, ["login"], env, 120)
    record("login", rc == 0, f"rc={rc} time={dt:.2f}s")

    # 2. list nodes
    node_name = env.get("HARNESS_NODE_NAME", "harness-node")
    rc, out, err, dt = run_adapter(adapter, ["list-nodes"], env)
    ok = rc == 0 and node_name in out and ("env" in out or "test" in out)
    record("list_nodes", ok, f"rc={rc} time={dt:.3f}s node_present={node_name in out}")

    # 3. ssh exec
    login = env.get("HARNESS_LOGIN", "root")
    marker = f"harness-ok-{int(time.time())}"
    rc, out, err, dt = run_adapter(adapter, ["ssh-exec", login, node_name, f"echo {marker}"], env)
    ok = rc == 0 and marker in out
    record("ssh_exec", ok, f"rc={rc} time={dt:.3f}s output={out.strip()[:120]!r}")

    # 4. interactive PTY
    pty_marker = f"pty-ok-{int(time.time())}"
    pty_cmd = f"sh -c 'if [ -t 0 ] && [ -t 1 ]; then echo {pty_marker}; else echo pty-missing; fi'"
    rc, out, err, dt = run_adapter(adapter, ["ssh-pty", login, node_name, pty_cmd], env, 60)
    ok = rc == 0 and pty_marker in out and "pty-missing" not in out
    record("ssh_pty", ok, f"rc={rc} time={dt:.3f}s pty_marker={'yes' if pty_marker in out else 'no'}")

    # 5. port forwarding / direct-tcpip
    ok, detail = test_port_forward(adapter, env, login, node_name)
    record("port_forward", ok, detail)

    # 6. RBAC denial
    rc, out, err, dt = run_adapter(adapter, ["ssh-exec", "definitely-not-allowed-login", node_name, "echo must-not-run"], env)
    ok = "must-not-run" not in out and not (rc == 0 and "must-not-run" in (out + err))
    record("rbac_deny", ok, f"rc={rc} denied_output={('must-not-run' not in (out + err))}")

    # 7. access requests
    role = env.get("HARNESS_REQUESTABLE_ROLE", "requestable-ssh")
    reason = f"harness conformance {int(time.time())}"
    rc, out, err, dt = run_adapter(adapter, ["request-create", role, reason], env)
    rid = find_request_id(out); ar_ok = rc == 0 and bool(rid); show_detail = ""
    if ar_ok:
        rc2, out2, err2, dt2 = run_adapter(adapter, ["request-show", rid], env)
        list_ok = False; rc3 = 1; out3 = ""
        for _ in range(10):
            rc3, out3, err3, dt3 = run_adapter(adapter, ["request-list"], env)
            if rc3 == 0 and rid in out3:
                list_ok = True; break
            time.sleep(0.5)
        ar_ok = rc2 == 0 and rid in out2 and ("PENDING" in out2.upper() or "APPROVED" in out2.upper() or "DENIED" in out2.upper()) and list_ok
        show_detail = f" id={rid} show_rc={rc2} list_rc={rc3} list_visible={list_ok}"
    record("access_request", ar_ok, f"create_rc={rc}{show_detail}")

    # 8. corrupted cert rejection
    rc, out, err, dt = run_adapter(adapter, ["invalid-cert-check"], env, 90)
    if rc == 2 and "not supported" in (err.lower() + out.lower()):
        record("invalid_cert", False, f"adapter does not implement invalid-cert-check: {err.strip()[:120]}")
    else:
        record("invalid_cert", rc == 0, f"rc={rc} detail={(out or err).strip()[:160]}")

    # 9. expired cert rejection + re-auth
    rc, out, err, dt = run_adapter(adapter, ["expired-cert-check"], env, 180)
    exp_text = (out + err).lower()
    ok = rc == 0 and "expired" in exp_text
    if ok:
        rc2, out2, err2, _ = run_adapter(adapter, ["list-nodes"], env, 60)
        ok = rc2 == 0 and node_name in out2
        detail = f"rc={rc} reauth_list_rc={rc2} detail={((out or err).strip()[:140])}"
    else:
        detail = f"rc={rc} output={(out or err).strip()[:160]}"
    record("expired_cert", ok, detail)

    # 10. local TLS/ALPN tunnel (DB/PostgreSQL path)
    ok, detail = test_local_tunnel_db(adapter, env)
    record("local_tunnel", ok, detail)

    # metrics
    binary = args.binary
    if not binary:
        rc, out, err, _ = run_adapter(adapter, ["binary-path"], env, 15)
        if rc == 0 and out.strip(): binary = out.strip().splitlines()[-1]
    size_info = measure_binary(binary)
    latencies = []
    for _ in range(3):
        _, _, _, t = run_adapter(adapter, ["list-nodes"], env, 60); latencies.append(round(t * 1000, 1))
    version_lat = []
    for _ in range(3):
        _, _, _, t = run_adapter(adapter, ["version"], env, 30); version_lat.append(round(t * 1000, 1))
    metrics = {"binary": size_info, "list_nodes_latency_ms": latencies,
               "list_nodes_cold_start_median_ms": statistics.median(latencies),
               "version_latency_ms": version_lat, "version_median_ms": statistics.median(version_lat)}
    passed = sum(1 for v in results.values() if v["pass"])
    report = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "adapter": adapter,
              "cluster_name": env.get("HARNESS_CLUSTER_NAME"), "tests": results,
              "summary": {"passed": passed, "total": len(results), "all_pass": passed == len(results)},
              "metrics": metrics}
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        json.dump(report, open(args.out, "w"), indent=2)
    print(json.dumps({"summary": report["summary"], "metrics": metrics}, indent=2))
    return 0 if report["summary"]["all_pass"] else 1

if __name__ == "__main__":
    sys.exit(main())
