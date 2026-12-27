#!/usr/bin/env python3
"""Finish Teleport invite signup (password + TOTP) via WebAPI; print TOTP secret."""
import argparse, base64, hashlib, hmac, json, ssl, struct, subprocess, sys, tempfile, time, urllib.request, urllib.error

def req(method, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def totp(secret):
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 0xf
    return str((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000).zfill(6)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--second-factor", choices=["otp", "off"], default="otp")
    ap.add_argument("--out-secret", default="")
    ap.add_argument("--out-uri", default="")
    a = ap.parse_args()
    base = a.url.rstrip("/")
    code, body = req("GET", f"{base}/webapi/users/password/token/{a.token}")
    if code != 200:
        print(f"cannot fetch invite token: HTTP {code}: {body}", file=sys.stderr)
        return 1
    secret = ""
    payload = {"token": a.token, "password": base64.b64encode(a.password.encode()).decode(), "deviceName": "harness-totp"}
    if a.second_factor == "otp":
        qr = body.get("qrCode", "")
        if not qr:
            print("no QR code in invite response", file=sys.stderr)
            return 1
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(base64.b64decode(qr))
            png = f.name
        try:
            out = subprocess.check_output(["zbarimg", "-q", "--raw", png], text=True).strip()
        except FileNotFoundError:
            print("zbarimg not found: install zbar-tools (apt-get install zbar-tools) or run with --second-factor off", file=sys.stderr)
            return 2
        except subprocess.CalledProcessError as e:
            print(f"zbarimg failed to decode QR: {e}", file=sys.stderr)
            return 2
        uri = out.splitlines()[0]
        secret = ""
        for kv in uri.split("?")[-1].split("&"):
            if kv.startswith("secret="):
                secret = kv.split("=", 1)[1]
        if not secret:
            print(f"could not find TOTP secret in URI: {uri}", file=sys.stderr)
            return 2
        payload["second_factor_token"] = totp(secret)
    code, body = req("PUT", f"{base}/webapi/users/password/token", payload)
    if code != 200:
        print(f"signup failed: HTTP {code}: {body}", file=sys.stderr)
        return 1
    if a.out_secret:
        open(a.out_secret, "w").write(secret)
    if a.out_uri and secret:
        open(a.out_uri, "w").write(uri + "\n")
    print(secret)
    return 0

if __name__ == "__main__":
    sys.exit(main())
