#!/usr/bin/env python3
"""Tiny TLS PostgreSQL-like target for harness local-tunnel tests.

Handles just enough protocol for Teleport's database service:
- SSLRequest -> 'S' then TLS handshake (supplied server cert/key)
- StartupMessage -> AuthenticationOk + ParameterStatus + ReadyForQuery
- Simple Query 'Q' -> CommandComplete('ECHO:<query>') + ReadyForQuery
Not a real database. Loopback test use only.
"""
import socket, ssl, struct, sys, threading

def recvn(c, n):
    buf = b""
    while len(buf) < n:
        data = c.recv(n - len(buf))
        if not data:
            raise EOFError
        buf += data
    return buf

def handle(c, cert, key):
    tls = False
    try:
        while True:
            hdr = recvn(c, 4)
            ln = struct.unpack(">I", hdr)[0]
            body = recvn(c, ln - 4)
            if ln == 8 and body == struct.pack(">I", 80877103) and not tls:
                c.sendall(b"S")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                c = ctx.wrap_socket(c, server_side=True)
                tls = True
                hdr = recvn(c, 4); ln = struct.unpack(">I", hdr)[0]; body = recvn(c, ln - 4)
            if ln == 8 and body == struct.pack(">I", 80877104):
                return
            # StartupMessage (or first post-TLS message): send auth OK + ready
            c.sendall(b"R" + struct.pack(">I", 8) + struct.pack(">I", 0))
            status = b"server_version\x0018.0\x00"
            c.sendall(b"S" + struct.pack(">I", 4 + len(status)) + status)
            c.sendall(b"Z" + struct.pack(">I", 5) + b"I")
            while True:
                t = recvn(c, 1)
                l = struct.unpack(">I", recvn(c, 4))[0]
                payload = recvn(c, l - 4)
                if t == b"Q":
                    msg = b"ECHO:" + payload.rstrip(b"\x00")
                    c.sendall(b"C" + struct.pack(">I", 4 + len(msg) + 1) + msg + b"\x00")
                    c.sendall(b"Z" + struct.pack(">I", 5) + b"I")
                elif t == b"X":
                    return
    except Exception:
        pass
    finally:
        try:
            c.close()
        except Exception:
            pass

def main():
    port = int(sys.argv[1]); cert = sys.argv[2]; key = sys.argv[3]
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    print("ready", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, cert, key), daemon=True).start()

if __name__ == "__main__":
    main()
