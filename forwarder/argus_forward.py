#!/usr/bin/env python3
"""
argus_forward.py, a small log forwarder for the Argus SIEM (Linux and macOS).

It follows a log file and posts new lines to your Argus server's ingest
endpoint. It only reads the file and sends. It never changes the host. Standard
library only, no packages to install.

Example, forward the SSH/auth log:

    python3 argus_forward.py \\
        --server http://argus.internal:8080 \\
        --key PASTE-YOUR-INGEST-KEY \\
        --file /var/log/auth.log

Get the server address and the key from Argus under Settings, SIEM and log
collection. Leave it running, or start it from systemd or cron @reboot.
"""
import argparse
import json
import os
import socket
import sys
import time
import urllib.request


def post(url, key, lines, timeout=15):
    data = ("\n".join(lines)).encode("utf-8", "replace")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("X-Argus-Key", key)
    req.add_header("Content-Type", "text/plain")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def follow(path, from_start=False):
    """Yield new lines as they are written, surviving log rotation."""
    while not os.path.exists(path):
        time.sleep(1)
    f = open(path, "r", errors="replace")
    if not from_start:
        f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    buf = []
    while True:
        line = f.readline()
        if line:
            buf.append(line.rstrip("\n"))
            if len(buf) >= 200:
                yield buf
                buf = []
            continue
        if buf:
            yield buf
            buf = []
        time.sleep(1.0)
        try:   # handle rotation: file replaced under us
            if os.stat(path).st_ino != inode:
                f.close()
                f = open(path, "r", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            pass


def main():
    ap = argparse.ArgumentParser(description="Forward a log file to Argus.")
    ap.add_argument("--server", required=True, help="e.g. http://argus.internal:8080")
    ap.add_argument("--key", required=True, help="the ingest key from Argus settings")
    ap.add_argument("--file", default="/var/log/auth.log", help="log file to follow")
    ap.add_argument("--from-start", action="store_true", help="send the whole file first")
    args = ap.parse_args()

    url = args.server.rstrip("/") + "/api/ingest"
    host = socket.gethostname()
    print(f"Argus forwarder started on {host}: {args.file} -> {url}")
    print("Press Ctrl+C to stop.")
    try:
        for batch in follow(args.file, from_start=args.from_start):
            # prefix the hostname so events are attributed even for bare lines
            lines = [f"{host} {ln}" if host not in ln else ln for ln in batch]
            try:
                r = post(url, args.key, lines)
                print(f"{time.strftime('%H:%M:%S')}  sent {len(lines)}, "
                      f"stored {r.get('events')}, alerts {r.get('alerts')}")
            except Exception as e:
                print(f"send failed: {e}", file=sys.stderr)
                time.sleep(5)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
