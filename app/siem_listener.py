"""
siem_listener.py, a small syslog receiver for the Argus SIEM.

It listens on UDP and TCP for syslog lines and hands each batch to a store
callback. It is deliberately simple and receive-only: it never replies to a
sender and never reaches back out to a host. Standard syslog port 514 needs
root, so the default here is 5514, which any user can bind.

The listener runs in daemon threads inside the single Argus process, like the
scan scheduler and the send worker. It is off until an admin turns it on in
Settings. Call start() to (re)configure it and stop() to shut it down.
"""
import socket
import threading

DEFAULT_PORT = 5514
_MAX_DATAGRAM = 65535
_MAX_LINE = 16384


class _Listener:
    def __init__(self):
        self._lock = threading.Lock()
        self._store = None
        self._host = "0.0.0.0"
        self._port = None
        self._udp = None
        self._tcp = None
        self._running = False

    def status(self):
        with self._lock:
            return {"running": self._running, "host": self._host, "port": self._port}

    def start(self, store, host="0.0.0.0", port=DEFAULT_PORT):
        """Start, or restart on a new port. store(lines, peer_ip) is called with
        a list of raw strings for each datagram or TCP line batch. Returns
        (ok, message)."""
        with self._lock:
            if self._running and self._port == port and self._host == host:
                return True, f"Syslog listener already running on {host}:{port}."
            self._stop_locked()
            self._store = store
            self._host = host
            self._port = port
            try:
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp.bind((host, port))
                tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind((host, port))
                tcp.listen(16)
            except OSError as e:
                hint = " (ports below 1024 need root; try 5514)" if port < 1024 else ""
                return False, f"Could not bind syslog port {port}: {e}{hint}"
            self._udp, self._tcp, self._running = udp, tcp, True
            threading.Thread(target=self._udp_loop, args=(udp,), daemon=True).start()
            threading.Thread(target=self._tcp_loop, args=(tcp,), daemon=True).start()
            return True, f"Syslog listener started on {host}:{port} (UDP and TCP)."

    def stop(self):
        with self._lock:
            self._stop_locked()

    def _stop_locked(self):
        self._running = False
        for s in (self._udp, self._tcp):
            try:
                if s:
                    s.close()
            except OSError:
                pass
        self._udp = self._tcp = None

    def _deliver(self, payload, peer_ip):
        lines = [ln for ln in payload.replace("\r", "\n").split("\n") if ln.strip()]
        if lines and self._store:
            try:
                self._store(lines, peer_ip)
            except Exception:
                pass  # one bad batch must never kill the loop

    def _udp_loop(self, udp):
        while self._running:
            try:
                data, addr = udp.recvfrom(_MAX_DATAGRAM)
            except OSError:
                break
            self._deliver(data.decode("utf-8", "replace"), addr[0] if addr else "")

    def _tcp_loop(self, tcp):
        while self._running:
            try:
                conn, addr = tcp.accept()
            except OSError:
                break
            threading.Thread(target=self._tcp_conn, args=(conn, addr),
                             daemon=True).start()

    def _tcp_conn(self, conn, addr):
        peer = addr[0] if addr else ""
        buf = b""
        conn.settimeout(120)
        try:
            while self._running:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self._deliver(line.decode("utf-8", "replace"), peer)
                if len(buf) > _MAX_LINE:
                    buf = buf[-_MAX_LINE:]
            if buf.strip():
                self._deliver(buf.decode("utf-8", "replace"), peer)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


# module-level singleton the app drives
listener = _Listener()


if __name__ == "__main__":
    # tiny smoke test: start, send one datagram to ourselves, confirm it lands.
    import time
    got = []
    ok, msg = listener.start(lambda lines, ip: got.extend(lines),
                             host="127.0.0.1", port=5599)
    assert ok, msg
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"<34>Oct 11 22:14:15 host sshd[1]: Failed password for admin\n",
             ("127.0.0.1", 5599))
    time.sleep(0.3)
    listener.stop()
    assert got and "Failed password" in got[0], got
    print("siem_listener self-test passed")
