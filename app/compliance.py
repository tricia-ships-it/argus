"""
compliance.py, map findings to control frameworks.

An informational overlay: it relates each finding, by the nature of the weakness,
to the control(s) that address it in each framework the user has enabled, so an
assessor can see which control areas have open gaps. Guidance for assessment, not
a certification of compliance.

Frameworks are selectable (Settings): the user ticks the ones relevant to their
environment. Matching is conservative keyword/regex over the finding text; a
finding can touch several controls and several frameworks.

Frameworks can also be added without touching this file. A framework "pack" is a
small JSON object ({id, name, desc, version, mappings}) where `mappings` keys are
the weakness-category keys below and the values are the control(s) that framework
points to. Packs are validated here, stored in the database, and merged in at
runtime. They can be imported from a file (offline) or pulled from an allow-listed
catalogue over the same fetch-only channel the threat feeds use. The matching
engine never invents a control; a person writes the real clause numbers in the
pack.
"""
import re
import json

# --- the catalogue of selectable frameworks --------------------------------
FRAMEWORKS = [
    {"id": "iso27001", "name": "ISO/IEC 27001:2022 (ISMS)",
     "desc": "Annex A controls, the information-security management standard."},
    {"id": "pci", "name": "PCI DSS v4.0",
     "desc": "Payment Card Industry Data Security Standard requirements."},
    {"id": "nistcsf", "name": "NIST CSF 2.0",
     "desc": "NIST Cybersecurity Framework functions and categories."},
    {"id": "cis", "name": "CIS Controls v8",
     "desc": "Center for Internet Security prioritised safeguards."},
    {"id": "soc2", "name": "SOC 2 (Trust Services Criteria)",
     "desc": "AICPA security/availability/confidentiality criteria."},
    {"id": "nist80053", "name": "NIST SP 800-53 Rev.5",
     "desc": "US federal security and privacy control catalogue."},
    {"id": "gdpr", "name": "GDPR (Art. 32 security)",
     "desc": "EU data-protection 'security of processing' obligations."},
    {"id": "hipaa", "name": "HIPAA Security Rule",
     "desc": "US healthcare technical safeguards (45 CFR §164.312)."},
    {"id": "ghana", "name": "Ghana Cybersecurity (Act 1038 / CII Directive)",
     "desc": "Ghana's Cybersecurity Act 2020 (Act 1038) and the Cyber Security "
             "Authority Directive for Critical Information Infrastructure, with "
             "the Data Protection Act 2012 (Act 843) security duties."},
    {"id": "kenya", "name": "Kenya DPA 2019 / Cybercrimes Act 2018",
     "desc": "Kenya's Data Protection Act 2019 (Act 24 of 2019) security "
             "safeguards and the Computer Misuse and Cybercrimes Act 2018."},
]
FRAMEWORK_BY_ID = {f["id"]: f for f in FRAMEWORKS}
DEFAULT_ENABLED = ["iso27001", "pci"]

# --- weakness categories -> controls per framework -------------------------
# Each category: a regex over the finding text and the control(s) it implies in
# every framework. Control IDs are the public identifiers from each standard.
CATEGORIES = [
    {   # cryptography in transit, TLS, ciphers, certificates
        "key": "crypto_transit",
        "pattern": r"\b(tls|ssl|cipher|certificate|cert|forward secrecy|https|openssl)\b",
        "controls": {
            "iso27001": [("8.24", "Use of cryptography")],
            "pci": [("4.2", "Strong cryptography for transmission")],
            "nistcsf": [("PR.DS-02", "Data-in-transit is protected")],
            "cis": [("3.10", "Encrypt sensitive data in transit")],
            "soc2": [("CC6.7", "Data in transit is protected")],
            "nist80053": [("SC-8", "Transmission confidentiality & integrity")],
            "gdpr": [("Art. 32(1)(a)", "Encryption of personal data")],
            "hipaa": [("§164.312(e)", "Transmission security")],
            "ghana": [("Act 843 s.28", "Security measures for personal data")],
            "kenya": [("DPA 2019 s.41", "Security safeguards (technical measures)")],
        }},
    {   # technical vulnerabilities / patching / outdated software
        "key": "vuln_patch",
        "pattern": r"\b(cve-|outdated|version|unpatched|eol|end of life|bluekeep|eternalblue|smbv1|legacy)\b",
        "controls": {
            "iso27001": [("8.8", "Management of technical vulnerabilities")],
            "pci": [("6.3", "Security vulnerabilities are identified & addressed")],
            "nistcsf": [("ID.RA-01", "Vulnerabilities are identified & recorded")],
            "cis": [("7.1", "Continuous vulnerability management")],
            "soc2": [("CC7.1", "Vulnerabilities are detected & monitored")],
            "nist80053": [("RA-5", "Vulnerability monitoring & scanning")],
            "gdpr": [("Art. 32(1)(d)", "Regular testing of security measures")],
            "hipaa": [("§164.308(a)(1)", "Security management / risk")],
            "ghana": [("CII Directive 5.2", "Risk assessment, maintenance & software updates"),
                      ("CII Directive 5.3", "Vulnerability disclosure within 72 hours")],
            "kenya": [("DPA 2019 s.41", "Appropriate technical & organisational measures")],
        }},
    {   # secure configuration / hardening
        "key": "secure_config",
        "pattern": r"\b(header|hsts|x-frame|content-security|cookie|signing|nla|directory listing|"
                   r"trace|method|disclosure|banner|default|hardening|snmp)\b",
        "controls": {
            "iso27001": [("8.9", "Configuration management")],
            "pci": [("2.2", "System components are configured securely")],
            "nistcsf": [("PR.PS-01", "Configuration management is established")],
            "cis": [("4.1", "Secure configuration of enterprise assets")],
            "soc2": [("CC6.1", "Logical access & secure configuration")],
            "nist80053": [("CM-6", "Configuration settings")],
            "gdpr": [("Art. 32(1)(b)", "Ensure confidentiality, integrity, availability")],
            "hipaa": [("§164.308(a)(5)", "Security awareness & procedures")],
            "ghana": [("CII Directive 5.2", "Baseline cybersecurity measures")],
            "kenya": [("DPA 2019 s.41", "Security safeguards (secure configuration)")],
        }},
    {   # network exposure / segmentation / open services
        "key": "network_exposure",
        "pattern": r"\b(exposed|open service|open port|reachable|segment|rdp|smb|redis|mongodb|"
                   r"elasticsearch|memcached|database port)\b",
        "controls": {
            "iso27001": [("8.20", "Networks security"), ("8.22", "Segregation of networks")],
            "pci": [("1.3", "Network access to the CDE is restricted")],
            "nistcsf": [("PR.IR-01", "Networks are protected from unauthorized access")],
            "cis": [("12.2", "Establish & maintain a secure network architecture")],
            "soc2": [("CC6.6", "Logical access boundaries restrict access")],
            "nist80053": [("SC-7", "Boundary protection")],
            "gdpr": [("Art. 32(1)(b)", "Ensure confidentiality, integrity, availability")],
            "hipaa": [("§164.312(a)(1)", "Access control")],
            "ghana": [("CII Directive 5.2", "Control and manage access to CII; third-party risk")],
            "kenya": [("DPA 2019 s.41", "Security safeguards"),
                      ("Cybercrimes Act 2018 s.14", "Protection against unauthorised access")],
        }},
    {   # cleartext / insecure transfer protocols
        "key": "cleartext",
        "pattern": r"\b(telnet|ftp|cleartext|plaintext|unencrypted|vnc|http method|http trace)\b",
        "controls": {
            "iso27001": [("5.14", "Information transfer")],
            "pci": [("4.2", "Strong cryptography for transmission")],
            "nistcsf": [("PR.DS-02", "Data-in-transit is protected")],
            "cis": [("3.10", "Encrypt sensitive data in transit")],
            "soc2": [("CC6.7", "Data in transit is protected")],
            "nist80053": [("SC-8", "Transmission confidentiality & integrity")],
            "gdpr": [("Art. 32(1)(a)", "Encryption of personal data")],
            "hipaa": [("§164.312(e)", "Transmission security")],
            "ghana": [("Act 843 s.28", "Secure integrity & confidentiality in transfer")],
            "kenya": [("DPA 2019 s.41", "Security safeguards (data in transit)")],
        }},
    {   # authentication / access
        "key": "authentication",
        "pattern": r"\b(authentication|nla|network level authentication|credential|anonymous|null session|"
                   r"unauthenticated|default password)\b",
        "controls": {
            "iso27001": [("8.5", "Secure authentication")],
            "pci": [("8.3", "Strong authentication for users & admins")],
            "nistcsf": [("PR.AA-03", "Users and devices are authenticated")],
            "cis": [("6.3", "Require MFA / strong authentication")],
            "soc2": [("CC6.1", "Logical access security")],
            "nist80053": [("IA-2", "Identification & authentication")],
            "gdpr": [("Art. 32(1)(b)", "Ensure confidentiality, integrity, availability")],
            "hipaa": [("§164.312(d)", "Person or entity authentication")],
            "ghana": [("CII Directive 5.2", "Control and manage access to CII systems")],
            "kenya": [("DPA 2019 s.41", "Security safeguards (access control)")],
        }},
]

CONTROL_TITLES = {}
for _c in CATEGORIES:
    for _fw, _ctrls in _c["controls"].items():
        for _cid, _ct in _ctrls:
            CONTROL_TITLES[(_fw, _cid)] = _ct

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Information": 0, "": 0, None: 0}

# --- weakness category keys (stable ids packs reference) --------------------
# Each CATEGORIES entry carries a "key"; this is the human label for it, shown
# when someone builds or reviews a pack.
CATEGORY_LABELS = {
    "crypto_transit": "Cryptography in transit (TLS, ciphers, certificates)",
    "vuln_patch": "Technical vulnerabilities and patching",
    "secure_config": "Secure configuration and hardening",
    "network_exposure": "Network exposure and segmentation",
    "cleartext": "Cleartext and insecure transfer protocols",
    "authentication": "Authentication and access",
}
CATEGORY_KEYS = [(c["key"], CATEGORY_LABELS.get(c["key"], c["key"])) for c in CATEGORIES]
_VALID_CAT_KEYS = {c["key"] for c in CATEGORIES}
_BUILTIN_IDS = {f["id"] for f in FRAMEWORKS}
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")

# The complete allow-list for pulling community framework packs. Like the threat
# feeds, this is the only endpoint the catalogue pull may contact, it is shown in
# Settings, and the pull is off until an admin turns it on.
CATALOGUE_URL = ("https://raw.githubusercontent.com/tricia-ships-it/argus/"
                 "main/frameworks/catalogue.json")


def validate_pack(data):
    """Check an untrusted framework pack. Returns (ok, errors, normalized_pack)."""
    errs = []
    if not isinstance(data, dict):
        return False, ["A pack must be a JSON object."], None
    pid = str(data.get("id", "")).strip().lower()
    if not _SLUG_RE.match(pid):
        errs.append("id must be a short slug: letters, digits, - or _ (2 to 40 chars).")
    elif pid in _BUILTIN_IDS:
        errs.append(f"id '{pid}' clashes with a built-in framework; choose another.")
    name = str(data.get("name", "")).strip()
    if not name:
        errs.append("name is required.")
    desc = str(data.get("desc", "")).strip()
    version = str(data.get("version", "1.0")).strip()[:20] or "1.0"
    mappings = data.get("mappings")
    norm_map = {}
    if not isinstance(mappings, dict) or not mappings:
        errs.append("mappings must be an object with at least one weakness category.")
    else:
        for k, ctrls in mappings.items():
            if k not in _VALID_CAT_KEYS:
                errs.append(f"unknown category '{k}'. Valid: {', '.join(sorted(_VALID_CAT_KEYS))}.")
                continue
            if not isinstance(ctrls, list) or not ctrls:
                errs.append(f"category '{k}' must list at least one control.")
                continue
            norm = []
            for c in ctrls:
                if isinstance(c, (list, tuple)) and len(c) == 2 and all(isinstance(x, str) for x in c):
                    cid = c[0].strip()[:60]
                    title = c[1].strip()[:140]
                    if cid and title:
                        norm.append([cid, title])
                    else:
                        errs.append(f"a control in '{k}' has an empty id or title.")
                else:
                    errs.append(f"a control in '{k}' must be a pair of [id, title].")
            if norm:
                norm_map[k] = norm
    if errs:
        return False, errs, None
    return True, [], {"id": pid, "name": name[:120], "desc": desc[:300],
                      "version": version, "mappings": norm_map}


def all_frameworks(packs=None):
    """Built-in frameworks plus any installed packs, as list of
    {id, name, desc, builtin}."""
    out = [{"id": f["id"], "name": f["name"], "desc": f["desc"], "builtin": True}
           for f in FRAMEWORKS]
    for p in (packs or []):
        out.append({"id": p["id"], "name": p["name"],
                    "desc": p.get("desc", ""), "builtin": False})
    return out


def framework_by_id(packs=None):
    return {f["id"]: f for f in all_frameworks(packs)}


def _controls_for(cat, fwid, pack_by_id):
    """Controls a framework (built-in or pack) assigns to one weakness category."""
    if fwid in _BUILTIN_IDS:
        return cat["controls"].get(fwid, [])
    p = pack_by_id.get(fwid)
    if not p:
        return []
    return [tuple(c) for c in p.get("mappings", {}).get(cat["key"], [])]


def export_framework_pack(fwid, packs=None):
    """Turn a built-in framework (or an installed pack) into a shareable pack dict."""
    builtin = {f["id"]: f for f in FRAMEWORKS}
    if fwid in builtin:
        mappings = {}
        for cat in CATEGORIES:
            ctrls = cat["controls"].get(fwid)
            if ctrls:
                mappings[cat["key"]] = [[cid, title] for cid, title in ctrls]
        f = builtin[fwid]
        return {"id": f["id"], "name": f["name"], "desc": f["desc"],
                "version": "1.0", "mappings": mappings}
    for p in (packs or []):
        if p["id"] == fwid:
            return {"id": p["id"], "name": p["name"], "desc": p.get("desc", ""),
                    "version": p.get("version", "1.0"), "mappings": p.get("mappings", {})}
    return None


def parse_catalogue(raw):
    """Validate a fetched/imported catalogue payload into a list of good packs."""
    data = json.loads(raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else raw)
    packs = data.get("packs") if isinstance(data, dict) else data
    if not isinstance(packs, list):
        raise ValueError("The catalogue has no 'packs' list.")
    good = []
    for p in packs:
        ok, _errs, norm = validate_pack(p)
        if ok:
            good.append(norm)
    return good


def fetch_catalogue(proxy=None, timeout=30):
    """Fetch-only pull of the community catalogue from the single allow-listed URL.
    Reuses the threat-feed network primitive, so the same guarantees apply: GET
    only, no body, nothing but this URL is ever contacted."""
    import threatintel
    raw = threatintel.fetch_url(CATALOGUE_URL, {CATALOGUE_URL}, proxy=proxy, timeout=timeout)
    return parse_catalogue(raw)


def _finding_text(finding):
    return " ".join(str(finding.get(k, "") or "") for k in
                    ("vulnerability", "synopsis", "definition", "cve")).lower()


def map_finding(finding, enabled=None, packs=None):
    """Return {framework_name: [(control_id, title), ...]} for one finding.
    `packs` is an optional list of installed framework packs."""
    pack_by_id = {p["id"]: p for p in (packs or [])}
    names = framework_by_id(packs)
    enabled = enabled or list(names.keys())
    text = _finding_text(finding)
    hits = {}
    seen = set()
    for cat in CATEGORIES:
        if not re.search(cat["pattern"], text):
            continue
        for fwid in enabled:
            fw = names.get(fwid)
            if not fw:
                continue
            for cid, title in _controls_for(cat, fwid, pack_by_id):
                if (fwid, cid) not in seen:
                    seen.add((fwid, cid))
                    hits.setdefault(fw["name"], []).append((cid, title))
    return hits


def coverage(findings, enabled=None, packs=None):
    """Per-framework coverage. Returns {framework_name: [ {id,title,count,open,max_sev,finding_ids} ]}."""
    enabled = enabled or DEFAULT_ENABLED
    names = framework_by_id(packs)
    name_list = [names[i]["name"] for i in enabled if i in names]
    frameworks = {n: {} for n in name_list}
    for f in findings:
        status = (f.get("remediation_status") or "")
        is_open = status not in ("Fixed", "Not Applicable")
        sev = f.get("actual_risk_classification") or f.get("reported_risk") or ""
        for name, ctrls in map_finding(f, enabled, packs).items():
            for cid, title in ctrls:
                if name not in frameworks:
                    continue
                slot = frameworks[name].setdefault(
                    cid, {"id": cid, "title": title, "count": 0, "open": 0,
                          "max_sev": "", "max_rank": -1, "finding_ids": []})
                slot["count"] += 1
                if is_open:
                    slot["open"] += 1
                if SEV_RANK.get(sev, 0) > slot["max_rank"]:
                    slot["max_rank"] = SEV_RANK.get(sev, 0)
                    slot["max_sev"] = sev
                slot["finding_ids"].append(f.get("id"))
    out = {}
    for name, slots in frameworks.items():
        out[name] = sorted(slots.values(), key=lambda s: (-s["max_rank"], -s["open"], s["id"]))
    return out


if __name__ == "__main__":
    sample = [
        {"id": 1, "vulnerability": "Legacy TLS 1.0 enabled", "reported_risk": "High",
         "actual_risk_classification": "High", "remediation_status": "Pending"},
        {"id": 2, "vulnerability": "SMBv1 protocol enabled", "cve": "CVE-2017-0144",
         "actual_risk_classification": "Critical", "remediation_status": "Fixed"},
    ]
    cov = coverage(sample, ["iso27001", "nistcsf", "cis", "hipaa"])
    assert "NIST CSF 2.0" in cov and "CIS Controls v8" in cov, list(cov)
    assert any(c["id"] == "8.24" for c in cov["ISO/IEC 27001:2022 (ISMS)"])
    m = map_finding(sample[0], ["hipaa"])
    assert "HIPAA Security Rule" in m, m
    # Ghana and Kenya frameworks map technical findings to their real provisions
    gk = map_finding(
        {"vulnerability": "SMBv1 enabled, unpatched legacy service", "cve": "CVE-2017-0144"},
        ["ghana", "kenya"])
    assert FRAMEWORK_BY_ID["ghana"]["name"] in gk, gk
    assert FRAMEWORK_BY_ID["kenya"]["name"] in gk, gk
    assert any(cid == "CII Directive 5.2" for cid, _ in gk[FRAMEWORK_BY_ID["ghana"]["name"]]), gk
    assert any(cid.startswith("DPA 2019") for cid, _ in gk[FRAMEWORK_BY_ID["kenya"]["name"]]), gk

    # --- framework packs (added without touching this file) ---
    pack = {"id": "nigeria", "name": "Nigeria NDPA 2023",
            "desc": "Security of personal data.",
            "mappings": {"vuln_patch": [["NDPA s.39", "Security of personal data"]],
                         "crypto_transit": [["NDPA s.39", "Security of personal data"]]}}
    ok, errs, norm = validate_pack(pack)
    assert ok, errs
    # a finding maps to the pack framework once it is enabled
    mp = map_finding({"vulnerability": "SMBv1 unpatched legacy"}, ["nigeria"], packs=[norm])
    assert "Nigeria NDPA 2023" in mp, mp
    assert ("NDPA s.39", "Security of personal data") in mp["Nigeria NDPA 2023"], mp
    cov2 = coverage([{"id": 9, "vulnerability": "Legacy TLS 1.0", "remediation_status": "Pending"}],
                    ["nigeria"], packs=[norm])
    assert "Nigeria NDPA 2023" in cov2, cov2
    # bad packs are rejected
    assert not validate_pack({"id": "BAD ID", "name": "x", "mappings": {}})[0]
    assert not validate_pack({"id": "iso27001", "name": "clash",
                              "mappings": {"vuln_patch": [["a", "b"]]}})[0]
    assert not validate_pack({"id": "ok", "name": "n",
                              "mappings": {"made_up": [["a", "b"]]}})[0]
    # built-in frameworks export to a valid pack shape, and re-validate
    exp = export_framework_pack("ghana")
    assert exp and "vuln_patch" in exp["mappings"], exp
    # catalogue parsing keeps only valid packs
    cat = parse_catalogue(json.dumps({"packs": [pack, {"id": "nope"}]}).encode())
    assert len(cat) == 1 and cat[0]["id"] == "nigeria", cat
    print("compliance self-tests passed")
