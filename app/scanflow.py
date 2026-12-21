"""Guided network scanning workflow for Argus.

Pure logic with no Flask or database dependency so it can be unit tested on its
own. It defines the fixed stage order, the pre-scan checks that keep a scan
inside the Rules of Engagement, a structured Nmap XML parser, the exact command
each stage runs, and the baseline / version comparisons. The app layer stores
results and runs the scanner; everything here is offline and deterministic.
"""
import datetime
import re
import xml.etree.ElementTree as ET

import engagement as engagement_mod

# ---------------------------------------------------------------------------
# Stages, in the one fixed order. Each unlocks only when the previous one is
# completed or skipped with a reason.
# ---------------------------------------------------------------------------
# technique: the RoE gate a stage needs, if any ("udp" or "scripts").
# privileged: needs root/sudo, so it defaults to show-command-and-import.
# manual: recorded by hand or by import, not run by Argus (banner check).
STAGES = [
    {"n": 1, "key": "discovery", "name": "Host discovery",
     "desc": "Confirm the target is up."},
    {"n": 2, "key": "tcp_default", "name": "Default TCP scan",
     "desc": "Top 1000 TCP ports."},
    {"n": 3, "key": "tcp_full", "name": "Full TCP scan",
     "desc": "All 65535 TCP ports."},
    {"n": 4, "key": "version", "name": "Service and version",
     "desc": "Version detection on the open ports from the full scan."},
    {"n": 5, "key": "banner", "name": "Banner check", "manual": True,
     "desc": "Record banners where version detection was unclear."},
    {"n": 6, "key": "udp", "name": "UDP scan", "technique": "udp", "privileged": True,
     "desc": "UDP scan on agreed or top ports. Only if allowed by the RoE."},
    {"n": 7, "key": "scripts", "name": "Safe default scripts", "technique": "scripts",
     "privileged": True,
     "desc": "Default (-sC) scripts on open ports. Only if allowed; never intrusive or DoS categories."},
    {"n": 8, "key": "review", "name": "Review", "manual": True,
     "desc": "Compare with the baseline and create findings."},
]
STAGE_BY_N = {s["n"]: s for s in STAGES}
FIRST_STAGE = STAGES[0]["n"]
LAST_STAGE = STAGES[-1]["n"]

# Polite defaults so scans do not disrupt production. -T2 is deliberately gentle;
# the rate cap is conservative. Both are configurable by the caller.
DEFAULT_TIMING = {"template": "-T2", "max_rate": 100, "host_timeout": "30m"}

# NSE script categories that must never run: intrusive or denial-of-service.
BANNED_SCRIPT_CATEGORIES = ("intrusive", "dos", "exploit", "brute", "malware")


def stage(n):
    return STAGE_BY_N.get(n)


# ---------------------------------------------------------------------------
# Stage ordering
# ---------------------------------------------------------------------------
def stage_unlocked(n, resolved_stages):
    """A stage is unlocked when every earlier stage is resolved (completed or
    skipped). Stage 1 is always unlocked. resolved_stages is a set/dict of the
    stage numbers that are done or skipped.
    """
    if n == FIRST_STAGE:
        return True
    return all(prev in resolved_stages for prev in range(FIRST_STAGE, n))


def next_stage(resolved_stages):
    """The lowest stage number not yet resolved, or None when all are done."""
    for s in STAGES:
        if s["n"] not in resolved_stages:
            return s["n"]
    return None


# ---------------------------------------------------------------------------
# Pre-scan checks. Every one that fails is a reason the scan is blocked.
# ---------------------------------------------------------------------------
def _parse_dt(value):
    """Parse a datetime-local string (YYYY-MM-DDTHH:MM) loosely."""
    if not value:
        return None
    value = value.strip().replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _parse_hm(value):
    if not value:
        return None
    m = re.match(r"^(\d{1,2}):(\d{2})$", value.strip())
    if not m:
        return None
    h, mi = int(m.group(1)), int(m.group(2))
    if 0 <= h <= 23 and 0 <= mi <= 59:
        return h * 60 + mi
    return None


def within_window(engagement, now):
    start = _parse_dt(engagement.get("window_start") if hasattr(engagement, "get") else engagement["window_start"])
    end = _parse_dt(engagement.get("window_end") if hasattr(engagement, "get") else engagement["window_end"])
    if start and now < start:
        return False
    if end and now > end:
        return False
    return True


def within_hours(engagement, now):
    """Check the structured testing hours and days. Empty fields mean no limit.
    Hours may wrap past midnight (e.g. 20:00 to 06:00)."""
    g = engagement.get if hasattr(engagement, "get") else engagement.__getitem__
    days = (g("test_days") or "").strip()
    if days:
        allowed = {int(d) for d in re.findall(r"\d+", days)}
        if allowed and now.weekday() not in allowed:
            return False
    start = _parse_hm(g("test_hours_start"))
    end = _parse_hm(g("test_hours_end"))
    if start is None or end is None:
        return True  # no structured hours set
    cur = now.hour * 60 + now.minute
    if start <= end:
        return start <= cur <= end
    # wraps past midnight
    return cur >= start or cur <= end


def prescan_checks(engagement, contacts, scope_rows, target, technique=None,
                   now=None):
    """Return the list of blocking reasons for scanning `target`. Empty means
    the scan may proceed.

    technique: None for an ordinary TCP stage, or "udp" / "scripts" for the
    gated techniques.
    """
    now = now or datetime.datetime.now()
    g = engagement.get if hasattr(engagement, "get") else engagement.__getitem__
    reasons = []

    # 1. The engagement must have a complete, approved RoE.
    in_count = sum(1 for r in scope_rows if (r.get("kind") if hasattr(r, "get") else r["kind"]) == "in")
    gaps = engagement_mod.roe_gaps(engagement, contacts, in_count)
    if gaps:
        reasons.append("Rules of Engagement incomplete: " + "; ".join(gaps))
    if g("status") == "Closed":
        reasons.append("Engagement is closed.")

    # 2. Target must be in scope and not out of scope.
    status = engagement_mod.scope_host_status(target, [dict(r) if hasattr(r, "keys") else r for r in scope_rows])
    if status == "out":
        reasons.append(f"{target} is on the out-of-scope list.")
    elif status != "in":
        reasons.append(f"{target} is not in the in-scope list.")

    # 3. Time must be inside the test window and allowed hours.
    if not within_window(engagement, now):
        reasons.append("Current time is outside the test window.")
    if not within_hours(engagement, now):
        reasons.append("Current time is outside the allowed testing hours.")

    # 4. The technique must be allowed by the RoE.
    if technique == "udp" and not g("allow_udp"):
        reasons.append("UDP scanning is not allowed by the Rules of Engagement.")
    if technique == "scripts" and not g("allow_scripts"):
        reasons.append("Script scanning is not allowed by the Rules of Engagement.")

    return reasons


# ---------------------------------------------------------------------------
# Command building. Exact commands, saved with each run as evidence.
# ---------------------------------------------------------------------------
def _timing_args(timing=None):
    t = dict(DEFAULT_TIMING)
    if timing:
        t.update(timing)
    args = []
    if t.get("template"):
        args.append(t["template"])
    if t.get("max_rate"):
        args += ["--max-rate", str(t["max_rate"])]
    if t.get("host_timeout"):
        args += ["--host-timeout", str(t["host_timeout"])]
    return args


def build_command(stage_n, target, open_ports=None, timing=None):
    """Return the nmap command (as an argv list) for a stage, or None for the
    manual stages. open_ports is required for the version and script stages.
    """
    s = STAGE_BY_N.get(stage_n)
    if not s or s.get("manual"):
        return None
    timing_args = _timing_args(timing)
    base = ["nmap"] + timing_args
    if stage_n == 1:
        return base + ["-sn", target]
    if stage_n == 2:
        return base + ["-Pn", target]
    if stage_n == 3:
        return base + ["-Pn", "-p-", target]
    if stage_n == 4:
        ports = ",".join(str(p) for p in (open_ports or []))
        if not ports:
            return None  # version detection needs the open ports from stage 3
        return base + ["-Pn", "-sV", "-p", ports, target]
    if stage_n == 6:
        ports = ",".join(str(p) for p in (open_ports or [])) or "--top-ports 50"
        cmd = base + ["-sU"]
        if open_ports:
            cmd += ["-p", ports]
        else:
            cmd += ["--top-ports", "50"]
        return ["sudo"] + cmd + [target]
    if stage_n == 7:
        ports = ",".join(str(p) for p in (open_ports or []))
        # -sC is the default (safe) category; we never add intrusive/dos.
        cmd = base + ["-Pn", "-sC"]
        if ports:
            cmd += ["-p", ports]
        return cmd + [target]
    return None


def command_string(argv):
    return " ".join(argv) if argv else ""


# ---------------------------------------------------------------------------
# Structured Nmap XML parsing. Unlike parsers/nmap.py (which yields finding
# dicts for import), this keeps every port with its real state, so filtered and
# closed ports and UDP open|filtered are preserved for baseline and drift.
# ---------------------------------------------------------------------------
def parse_nmap_xml(raw_bytes):
    """Parse -oX output into a structured dict:
      {"up": bool, "hosts": [{"address","hostname","ports": [
          {"protocol","port","state","service","product","version",
           "banner","is_guess","uncertain","scripts":[{"id","output"}]}]}]}
    is_guess is True when the service name came without version detection
    (no -sV / product), matching Nmap's own "guessed" service naming.
    """
    if isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8")
    root = ET.fromstring(raw_bytes)
    hosts = []
    any_up = False
    for host in root.findall("host"):
        st = host.find("status")
        up = (st is not None and st.get("state") == "up")
        any_up = any_up or up
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "")
                if addr.get("addrtype") == "ipv4":
                    break
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name", "") if hn is not None else ""
        ports_out = []
        ports = host.find("ports")
        if ports is not None:
            for port in ports.findall("port"):
                state_el = port.find("state")
                state = state_el.get("state") if state_el is not None else "unknown"
                svc = port.find("service")
                svc_name = svc.get("name", "") if svc is not None else ""
                product = svc.get("product", "") if svc is not None else ""
                version = svc.get("version", "") if svc is not None else ""
                method = svc.get("method", "") if svc is not None else ""
                proto = port.get("protocol", "tcp")
                banner = " ".join(filter(None, [product, version]))
                scripts = [{"id": sc.get("id", ""), "output": sc.get("output", "")}
                           for sc in port.findall("script")]
                ports_out.append({
                    "protocol": proto,
                    "port": int(port.get("portid", "0") or 0),
                    "state": state,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                    "banner": banner,
                    # a "table" method or no product means the name is a guess
                    "is_guess": (method != "probed matched") and not product,
                    "uncertain": "|" in state or (proto == "udp" and state == "open|filtered"),
                    "scripts": scripts,
                })
        hosts.append({"address": ip, "hostname": hostname, "up": up, "ports": ports_out})
    return {"up": any_up, "hosts": hosts}


def open_tcp_ports(parsed):
    """TCP ports in an 'open' state across all hosts in a parsed result."""
    out = []
    for h in parsed.get("hosts", []):
        for p in h["ports"]:
            if p["protocol"] == "tcp" and p["state"] == "open":
                out.append(p["port"])
    return sorted(set(out))


def ports_only_in_full(default_ports, full_ports):
    """Ports present in the full scan but not the default scan. The spec asks to
    flag filtered ports that appear only in the full scan as possibly
    firewall-gated services worth review. default_ports / full_ports are lists
    of (port, state) tuples; returns the (port, state) rows unique to full."""
    d = {(p, s) for p, s in default_ports}
    return [(p, s) for p, s in full_ports if (p, s) not in d]


# ---------------------------------------------------------------------------
# Version comparison and baseline / drift
# ---------------------------------------------------------------------------
def _ver_tuple(v):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums) if nums else ()


def version_older_than(found, minimum):
    """True when `found` is a lower version than `minimum`. Missing or
    unparseable versions are treated as not-older (we do not guess)."""
    fv, mv = _ver_tuple(found), _ver_tuple(minimum)
    if not fv or not mv:
        return False
    # pad to equal length
    n = max(len(fv), len(mv))
    fv = fv + (0,) * (n - len(fv))
    mv = mv + (0,) * (n - len(mv))
    return fv < mv


def compare_baseline(expected, observed):
    """Compare a baseline against observed ports.

    expected: list of {"protocol","port","service","min_version"}.
    observed: list of {"protocol","port","state","service","version"}.
    Returns dict with new_open, should_be_closed_but_open, changed_versions,
    missing_expected, outdated.
    """
    def key(r):
        return (r.get("protocol", "tcp"), int(r.get("port") or 0))

    exp_by = {key(e): e for e in expected}
    obs_open = {key(o): o for o in observed if o.get("state") in ("open", "open|filtered")}

    new_open = [o for k, o in obs_open.items() if k not in exp_by]
    missing_expected = [e for k, e in exp_by.items() if k not in obs_open]
    # expected entries explicitly flagged as should-be-closed are not modelled
    # here; "should be closed but open" is any open port not in the baseline,
    # which overlaps new_open. We keep the stricter meaning: baseline lists what
    # SHOULD be open, so anything open and not listed is unexpected/open.
    should_be_closed_but_open = new_open

    changed_versions = []
    outdated = []
    for k, o in obs_open.items():
        e = exp_by.get(k)
        if not e:
            continue
        minv = e.get("min_version") or ""
        found = o.get("version") or ""
        if minv and found and _ver_tuple(found) != _ver_tuple(minv) and version_older_than(found, minv):
            outdated.append({"port": o["port"], "protocol": o.get("protocol", "tcp"),
                             "service": o.get("service", ""), "found": found, "minimum": minv})
        if minv and found and _ver_tuple(found) != _ver_tuple(minv):
            changed_versions.append({"port": o["port"], "protocol": o.get("protocol", "tcp"),
                                     "service": o.get("service", ""), "found": found,
                                     "expected": minv})
    return {
        "new_open": new_open,
        "should_be_closed_but_open": should_be_closed_but_open,
        "changed_versions": changed_versions,
        "missing_expected": missing_expected,
        "outdated": outdated,
    }


if __name__ == "__main__":
    # ---- stage ordering ----
    assert stage_unlocked(1, set())
    assert not stage_unlocked(2, set())
    assert stage_unlocked(2, {1})
    assert stage_unlocked(4, {1, 2, 3})
    assert not stage_unlocked(4, {1, 3})
    assert next_stage(set()) == 1
    assert next_stage({1, 2, 3}) == 4
    assert next_stage(set(range(1, 9))) is None

    # ---- commands ----
    assert build_command(1, "10.0.0.5")[-2:] == ["-sn", "10.0.0.5"]
    assert "-p-" in build_command(3, "10.0.0.5")
    assert build_command(4, "10.0.0.5", open_ports=[22, 80]) is None or "-sV" in build_command(4, "10.0.0.5", open_ports=[22, 80])
    assert build_command(4, "10.0.0.5", open_ports=[]) is None  # needs stage-3 ports
    c4 = build_command(4, "10.0.0.5", open_ports=[22, 80])
    assert "22,80" in c4 and "-sV" in c4
    assert build_command(6, "10.0.0.5", open_ports=[53])[0] == "sudo" and "-sU" in build_command(6, "10.0.0.5", open_ports=[53])
    assert "-sC" in build_command(7, "10.0.0.5", open_ports=[80])
    assert build_command(5, "10.0.0.5") is None  # manual

    # ---- pre-scan checks ----
    eng = {"approved_by": "CISO", "approval_date": "2026-12-20", "goal": "g",
           "window_start": "2026-12-22T09:00", "window_end": "2026-12-24T17:00",
           "stop_condition": "stop", "status": "In progress",
           "allow_udp": 0, "allow_scripts": 0,
           "test_hours_start": "", "test_hours_end": "", "test_days": ""}
    scope = [{"kind": "in", "label": "10.0.0.5", "asset_ip": "10.0.0.5", "asset_hostname": "web01"},
             {"kind": "out", "label": "10.0.0.9", "asset_ip": "10.0.0.9", "asset_hostname": "dc01"}]
    contacts = [{"name": "Ava"}]
    inside = datetime.datetime(2026, 12, 23, 10, 0)
    assert prescan_checks(eng, contacts, scope, "10.0.0.5", now=inside) == []
    # out of scope
    r = prescan_checks(eng, contacts, scope, "10.0.0.9", now=inside)
    assert any("out-of-scope" in x for x in r), r
    # unknown host
    r = prescan_checks(eng, contacts, scope, "10.0.0.250", now=inside)
    assert any("not in the in-scope" in x for x in r), r
    # outside window
    outside = datetime.datetime(2026, 12, 30, 10, 0)
    assert any("test window" in x for x in prescan_checks(eng, contacts, scope, "10.0.0.5", now=outside))
    # UDP blocked unless allowed
    assert any("UDP" in x for x in prescan_checks(eng, contacts, scope, "10.0.0.5", technique="udp", now=inside))
    eng2 = dict(eng); eng2["allow_udp"] = 1
    assert prescan_checks(eng2, contacts, scope, "10.0.0.5", technique="udp", now=inside) == []
    # scripts blocked unless allowed
    assert any("Script" in x for x in prescan_checks(eng, contacts, scope, "10.0.0.5", technique="scripts", now=inside))
    # incomplete RoE blocks
    bad = dict(eng); bad["goal"] = ""
    assert any("incomplete" in x for x in prescan_checks(bad, contacts, scope, "10.0.0.5", now=inside))
    # allowed hours (20:00-06:00 wrap), 10:00 is outside
    hrs = dict(eng); hrs["test_hours_start"] = "20:00"; hrs["test_hours_end"] = "06:00"
    assert any("allowed testing hours" in x for x in prescan_checks(hrs, contacts, scope, "10.0.0.5", now=inside))
    assert prescan_checks(hrs, contacts, scope, "10.0.0.5", now=datetime.datetime(2026, 12, 23, 22, 0)) == []

    # ---- XML parsing ----
    sample = b"""<?xml version="1.0"?><nmaprun>
      <host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
        <hostnames><hostname name="web01"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" product="OpenSSH" version="8.2p1" method="probed matched"/></port>
          <port protocol="tcp" portid="80"><state state="open"/>
            <service name="http" method="table"/></port>
          <port protocol="tcp" portid="445"><state state="filtered"/>
            <service name="microsoft-ds" method="table"/></port>
        </ports></host></nmaprun>"""
    parsed = parse_nmap_xml(sample)
    assert parsed["up"] is True
    h = parsed["hosts"][0]
    assert h["address"] == "10.0.0.5" and h["hostname"] == "web01"
    byport = {p["port"]: p for p in h["ports"]}
    assert byport[22]["service"] == "ssh" and byport[22]["version"] == "8.2p1"
    assert byport[22]["is_guess"] is False  # probed matched
    assert byport[80]["is_guess"] is True   # no -sV / product
    assert byport[445]["state"] == "filtered"
    assert open_tcp_ports(parsed) == [22, 80]

    # filtered-only-in-full
    uniq = ports_only_in_full([(22, "open"), (80, "open")],
                              [(22, "open"), (80, "open"), (445, "filtered")])
    assert uniq == [(445, "filtered")]

    # ---- version compare ----
    assert version_older_than("1.2.3", "1.2.10")
    assert version_older_than("8.2p1", "9.0") is True
    assert not version_older_than("9.1", "9.0")
    assert not version_older_than("", "9.0")

    # ---- baseline ----
    expected = [{"protocol": "tcp", "port": 22, "service": "ssh", "min_version": "9.0"},
                {"protocol": "tcp", "port": 443, "service": "https", "min_version": ""}]
    observed = [{"protocol": "tcp", "port": 22, "state": "open", "service": "ssh", "version": "8.2p1"},
                {"protocol": "tcp", "port": 3389, "state": "open", "service": "rdp", "version": ""}]
    diff = compare_baseline(expected, observed)
    assert any(o["port"] == 3389 for o in diff["new_open"])
    assert any(e["port"] == 443 for e in diff["missing_expected"])
    assert any(o["port"] == 22 for o in diff["outdated"])

    print("scanflow self-tests passed")
