"""Runs a scan stage: Nmap by subprocess when available, otherwise Argus's
built-in stdlib scanner for the early TCP stages.

This is the side-effecting layer (it runs commands and touches the network), so
the pure logic stays in scanflow.py. Everything here is offline: it never calls
out to the internet, only to the targets the caller passes.
"""
import os
import shutil
import subprocess
import tempfile

import scanflow
import scanner


def nmap_path():
    return shutil.which("nmap")


def can_run_privileged():
    """Whether this host is allowed to run the privileged stages (UDP, scripts)
    from the app. Off by default; an operator opts in with ARGUS_ALLOW_PRIV_SCAN
    on a box where the service account may run `sudo nmap`. When off, those
    stages are surfaced as a command to run by hand and import."""
    return str(os.environ.get("ARGUS_ALLOW_PRIV_SCAN", "")).lower() in ("1", "true", "yes", "on")


class StageNeedsImport(Exception):
    """Raised when a stage cannot be run here and must be imported instead."""
    def __init__(self, command, reason):
        super().__init__(reason)
        self.command = command
        self.reason = reason


def run_stage(stage_n, target, open_ports=None, timing=None, nmap_timeout=1800):
    """Run one stage against one target.

    Returns a dict: {engine, command, xml, text, parsed, summary}. `xml` and
    `text` are bytes (possibly empty for the built-in engine). `parsed` is the
    structured scanflow shape.

    Raises StageNeedsImport when the stage is privileged and this host is not
    allowed to run it, so the caller can show the command and accept an import.
    Raises RuntimeError on an nmap execution error.
    """
    s = scanflow.stage(stage_n)
    if not s:
        raise ValueError(f"unknown stage {stage_n}")
    if s.get("manual"):
        raise ValueError(f"stage {stage_n} is recorded manually, not run")

    argv = scanflow.build_command(stage_n, target, open_ports=open_ports, timing=timing)
    privileged = s.get("privileged")

    # Privileged stages need nmap and permission; otherwise hand back the command.
    if privileged and not can_run_privileged():
        raise StageNeedsImport(scanflow.command_string(argv),
                               "This stage is not run from Argus on this host. Run the command "
                               "shown and import the XML.")

    if nmap_path() and argv:
        return _run_nmap(argv, stage_n)

    # No nmap: fall back to the built-in scanner for the TCP stages it can do.
    if privileged:
        raise StageNeedsImport(scanflow.command_string(argv),
                               "Nmap is not installed, and the built-in scanner cannot do UDP or "
                               "script scans. Run the command shown and import the XML.")
    return _run_builtin(stage_n, target, open_ports)


def _run_nmap(argv, stage_n):
    with tempfile.TemporaryDirectory() as td:
        xml_path = os.path.join(td, "out.xml")
        txt_path = os.path.join(td, "out.txt")
        full = list(argv) + ["-oX", xml_path, "-oN", txt_path]
        try:
            proc = subprocess.run(full, capture_output=True, timeout=1800)
        except subprocess.TimeoutExpired:
            raise RuntimeError("nmap timed out")
        except FileNotFoundError:
            raise RuntimeError("nmap not found")
        xml = b""
        text = b""
        try:
            with open(xml_path, "rb") as fh:
                xml = fh.read()
        except OSError:
            pass
        try:
            with open(txt_path, "rb") as fh:
                text = fh.read()
        except OSError:
            pass
        if not xml:
            err = (proc.stderr or b"").decode("utf-8", "ignore")[:400]
            raise RuntimeError(f"nmap produced no XML output. {err}")
        parsed = scanflow.parse_nmap_xml(xml)
        return {"engine": "nmap", "command": scanflow.command_string(full),
                "xml": xml, "text": text, "parsed": parsed,
                "summary": _summarise(parsed)}


# Built-in fallback: map the stdlib scanner onto the stage shape. The built-in
# engine is TCP-connect only, so it covers stages 1 to 4. Its service names are
# always guesses (no real version probing beyond a light banner grab), so they
# are labelled that way.
def _run_builtin(stage_n, target, open_ports):
    host = {"address": target, "hostname": "", "up": False, "ports": []}
    if stage_n == 1:
        host["up"] = scanner.host_is_up(target)
        parsed = {"up": host["up"], "hosts": [host]}
        return _builtin_result(stage_n, target, parsed)

    host["up"] = True
    if stage_n in (2, 3):
        ports = scanner.profile_ports("standard" if stage_n == 2 else "full")
        found = scanner.scan_ports(target, ports=ports)
        for p in found:
            host["ports"].append({
                "protocol": "tcp", "port": p, "state": "open",
                "service": scanner.PORT_SERVICE.get(p, ""), "product": "", "version": "",
                "banner": "", "is_guess": True, "uncertain": False, "scripts": [],
            })
    elif stage_n == 4:
        for p in (open_ports or []):
            banner = scanner.grab_banner(target, p)
            product, version = scanner.parse_service_version(banner, p)
            host["ports"].append({
                "protocol": "tcp", "port": p,
                "state": "open" if (banner or product) else "open",
                "service": scanner.PORT_SERVICE.get(p, ""), "product": product,
                "version": version, "banner": banner,
                "is_guess": not bool(product), "uncertain": False, "scripts": [],
            })
    parsed = {"up": True, "hosts": [host]}
    return _builtin_result(stage_n, target, parsed)


def _builtin_result(stage_n, target, parsed):
    note = ""
    if stage_n == 3:
        note = " (built-in scanner uses an extended port set, not all 65535; install nmap for a true full scan)"
    return {"engine": "builtin",
            "command": f"built-in scanner, stage {stage_n} on {target}{note}",
            "xml": b"", "text": _builtin_text(parsed).encode("utf-8"),
            "parsed": parsed, "summary": _summarise(parsed)}


def _builtin_text(parsed):
    lines = []
    for h in parsed.get("hosts", []):
        lines.append(f"Host {h['address']} up={h['up']}")
        for p in h["ports"]:
            lines.append(f"  {p['port']}/{p['protocol']} {p['state']} "
                         f"{p['service']} {p.get('banner', '')}".rstrip())
    return "\n".join(lines) + "\n"


def _summarise(parsed):
    if not parsed.get("up"):
        return "Host appears down."
    opens = sum(1 for h in parsed.get("hosts", []) for p in h["ports"] if p["state"] == "open")
    total = sum(len(h["ports"]) for h in parsed.get("hosts", []))
    return f"{opens} open of {total} ports recorded."


if __name__ == "__main__":
    # Logic-only checks (no network): privileged gating and import hand-off.
    import scanflow as sf
    assert sf.stage(6)["privileged"] and sf.stage(7)["privileged"]
    os.environ.pop("ARGUS_ALLOW_PRIV_SCAN", None)
    assert can_run_privileged() is False
    try:
        run_stage(6, "10.0.0.5", open_ports=[53])
        raise AssertionError("UDP should need import when not permitted")
    except StageNeedsImport as e:
        assert "sudo" in e.command and "-sU" in e.command
    os.environ["ARGUS_ALLOW_PRIV_SCAN"] = "1"
    assert can_run_privileged() is True
    os.environ.pop("ARGUS_ALLOW_PRIV_SCAN", None)
    print("scanrunner self-tests passed")
