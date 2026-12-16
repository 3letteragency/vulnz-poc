#!/usr/bin/env python3
"""Minimal PostgreSQL wire-protocol probe (standard library only).

Sends a StartupMessage, follows the server authentication exchange (md5,
cleartext password or trust), and when the session is authenticated runs one
simple Query and returns its rows as JSON.

Exit status: 0 when the session was authenticated (and the query, if any,
completed), 1 otherwise, 2 when the server could not be reached.
"""
import argparse
import hashlib
import json
import socket
import struct
import sys

AUTH_REQ_NAMES = {
    0: "ok",
    2: "kerberos",
    3: "cleartext",
    5: "md5",
    7: "gss",
    9: "sspi",
    10: "sasl",
    11: "sasl-cont",
    12: "sasl-fin",
}


def read_msg(f):
    head = f.read(5)
    if len(head) < 5:
        return None, b""
    return head[0:1], f.read(struct.unpack("!i", head[1:5])[0] - 4)


def error_fields(body):
    out = {}
    for part in body.split(b"\x00"):
        if part:
            out[part[0:1].decode("latin1")] = part[1:].decode("utf-8", "replace")
    return out


def md5_response(user, password, salt):
    """'md5' + md5(md5(password + user) + salt), as PgBouncer/PostgreSQL."""
    inner = hashlib.md5(password.encode() + user.encode()).hexdigest()
    outer = hashlib.md5(inner.encode() + salt).hexdigest()
    return "md5" + outer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=6432)
    ap.add_argument("--user", required=True)
    ap.add_argument("--db", default="postgres")
    ap.add_argument("--password", default=None)
    ap.add_argument("--query", default=None)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    res = {
        "target": "%s:%s" % (args.host, args.port),
        "user": args.user,
        "db": args.db,
        "password": args.password,
        "auth_request": None,
        "auth_requests": [],
        "auth_ok": False,
        "error": None,
        "query": args.query,
        "rows": [],
        "outcome": "unknown",
    }

    try:
        s = socket.create_connection((args.host, args.port), timeout=args.timeout)
    except OSError as exc:
        res["error"] = "connect: %s" % exc
        res["outcome"] = "unreachable"
        print(json.dumps(res, sort_keys=True))
        return 2

    s.settimeout(args.timeout)
    f = s.makefile("rwb")

    body = struct.pack("!i", 196608)
    for key, value in (("user", args.user), ("database", args.db),
                       ("application_name", "vulnz-7983-probe")):
        body += key.encode() + b"\x00" + value.encode() + b"\x00"
    body += b"\x00"
    f.write(struct.pack("!i", len(body) + 4) + body)
    f.flush()

    query = args.query
    try:
        while True:
            typ, body = read_msg(f)
            if typ is None:
                res["error"] = res["error"] or "server closed connection"
                res["outcome"] = "auth_failed" if not res["auth_ok"] else "closed"
                break
            if typ == b"E":
                fields = error_fields(body)
                res["error"] = "%s: %s" % (fields.get("S", ""), fields.get("M", ""))
                res["error_fields"] = fields
                res["outcome"] = "query_failed" if res["auth_ok"] else "auth_failed"
                break
            if typ == b"R":
                (code,) = struct.unpack("!i", body[0:4])
                name = AUTH_REQ_NAMES.get(code, str(code))
                res["auth_requests"].append(name)
                if res["auth_request"] is None:
                    res["auth_request"] = name
                if code == 0:
                    res["auth_ok"] = True
                elif code == 5:
                    if args.password is None:
                        res["outcome"] = "password_requested"
                        break
                    salt = body[4:8]
                    pw = md5_response(args.user, args.password, salt).encode() + b"\x00"
                    f.write(b"p" + struct.pack("!i", len(pw) + 4) + pw)
                    f.flush()
                elif code == 3:
                    if args.password is None:
                        res["outcome"] = "password_requested"
                        break
                    pw = args.password.encode() + b"\x00"
                    f.write(b"p" + struct.pack("!i", len(pw) + 4) + pw)
                    f.flush()
                else:
                    # SASL / GSS / SSPI: not needed for this PoC.
                    res["outcome"] = "unsupported_auth_request"
                    break
            elif typ == b"Z" and res["auth_ok"]:
                if not query:
                    res["outcome"] = "authenticated"
                    break
                data = query.encode() + b"\x00"
                f.write(b"Q" + struct.pack("!i", len(data) + 4) + data)
                f.flush()
                query = None
            elif typ == b"D":
                (ncols,) = struct.unpack("!h", body[0:2])
                off = 2
                row = []
                for _ in range(ncols):
                    (ln,) = struct.unpack("!i", body[off:off + 4])
                    off += 4
                    if ln < 0:
                        row.append(None)
                    else:
                        row.append(body[off:off + ln].decode("utf-8", "replace"))
                        off += ln
                res["rows"].append(row)
            elif typ == b"C" and res["rows"]:
                res["outcome"] = "query_ok"
                break
    except socket.timeout:
        res["error"] = res["error"] or "timeout"
        res["outcome"] = "timeout"
    finally:
        try:
            f.close()
            s.close()
        except OSError:
            pass

    print(json.dumps(res, sort_keys=True))
    return 0 if res["outcome"] in ("authenticated", "query_ok") else 1


if __name__ == "__main__":
    sys.exit(main())
