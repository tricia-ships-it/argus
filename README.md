# Argus

[![CI](https://github.com/tricia-ships-it/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/tricia-ships-it/argus/actions/workflows/ci.yml)

**Argus** is a self-contained, **offline security posture & assurance platform**
for internal and data-centre environments. It runs entirely on your own
network, no internet required, no telemetry, nothing leaves the machine.

> *Formerly "VAPT Tracker." Argus, the hundred-eyed guardian, reflects what the
> tool now does: give you eyes across your whole estate.*

It brings a security programme's day-to-day work into one place:

- **Assess**, a built-in, assessment-only scanner probes targets locally: host
  discovery, open ports, service/version fingerprinting, TLS/cipher/certificate
  analysis, SSH/SMB/RDP posture, HTTP hardening, exposed-service detection and
  known-CVE matching. It also imports Nessus, OpenVAS/Greenbone and Nmap results.
  It **identifies and reports**, it does not exploit, brute-force or alter
  targets. Penetration testing is done manually, by design.
- **Govern scanning**, an **asset register** (import your Excel/CSV inventory)
  auto-classifies assets by type and criticality. **Operational-technology (OT)
  assets are protected from active scanning** automatically; personal/BYOD assets
  require a recorded authoriser. "Never-assessed" assets are surfaced so nothing
  hides.
- **Track & report**, every finding is classified and tracked through
  remediation with automated Actual Risk, Target Fix Date, Time to Fix and Risk
  Tolerance Objective. Attach evidence, discuss, and follow a full history
  timeline. Exports to Excel (live formulas) and PDF.
- **Compare**, quarter-over-quarter scan diff: new, resolved and recurring
  findings, matched on host + CVE.
- **Map to compliance**, relate findings to the control frameworks you turn on:
  ISO/IEC 27001:2022 (ISMS), PCI DSS v4.0, NIST CSF 2.0, CIS Controls v8, SOC 2,
  NIST SP 800-53, GDPR (Art. 32), HIPAA, Ghana's Cybersecurity Act 2020 and CII
  Directive, and Kenya's Data Protection Act 2019. You can add your own country,
  see [Compliance frameworks](#compliance-frameworks-and-adding-your-country).
- **Threat intelligence**, match public vulnerability feeds (CISA KEV, NVD)
  against your findings and inventory to surface what's **actively exploited** in
  your estate. Matching runs **locally** (see the security model below).
- **Collect and watch logs (SIEM)**, bring logs from across your network into
  one place, raise alerts from them, and work those alerts from a single queue
  (acknowledge, escalate, close, hand to an owner). Logs arrive by syslog, an
  HTTP ingest key, a host forwarder, or a file import. Fully defensive, Argus
  reads and classifies logs, it never acts on a host. See
  [Collecting logs](#collecting-logs-the-siem).
- **Collaborate**, individual accounts with roles (Admin / Editor / Viewer),
  comments, and an activity feed. Hosted on the intranet, reachable by IP.

A visual **Dashboard** summarises risk posture and remediation progress. A
quick-search box (press **Ctrl + K**, or **Cmd + K** on a Mac) jumps you to any
page, and the interface has a full **light and dark** theme. Charts are drawn in
plain SVG with no third-party library, so everything still runs fully offline.

## Security model, the two things that never happen

1. **Your inventory never leaves the machine.** The only network activity Argus
   can perform is *downloading public vulnerability feeds*. The feed fetcher is
   **fetch-only**: it can issue an HTTP **GET** to a URL on a hardcoded,
   user-visible allow-list and nothing else, there is no code path that sends a
   request body, and no parameter through which asset data could be transmitted.
   The allow-list is shown with checkboxes in **Settings**, and online updates are
   **off by default**. Matching runs entirely locally, keyed on product and CVE,
   never on IP.
2. **OT is never actively scanned.** Assets classified (or tagged) as OT are
   marked *do-not-actively-scan*; the scanner inventories them passively and skips
   active probing, logging the omission for audit.

For truly air-gapped sites, `app/feedsync.py` runs on a connected machine, pulls
the same public feeds, and produces a file you import, same fetch-only guarantee,
no connection from the secure box.

## Compliance frameworks, and adding your country

Argus can relate each finding to the control that addresses it in the frameworks
you turn on under **Settings**. This is an informational overlay to help an
assessor see where the gaps are. It is guidance, not a certificate of
compliance.

The frameworks built in today are ISO/IEC 27001:2022, PCI DSS v4.0, NIST CSF 2.0,
CIS Controls v8, SOC 2, NIST SP 800-53, GDPR, HIPAA, and two country ones:

- **Ghana** maps to the Cybersecurity Act 2020 (Act 1038) and the Cyber Security
  Authority's Directive for the Protection of Critical Information Infrastructure
  (the clauses on risk assessment, software updates and 72-hour vulnerability
  disclosure), together with the Data Protection Act 2012 (Act 843, section 28,
  security measures). If you run critical infrastructure like a data centre in
  Ghana, this is the set that applies to you.
- **Kenya** maps to the Data Protection Act 2019 (section 41, security
  safeguards) and the Computer Misuse and Cybercrimes Act 2018.

### Add your own country

There are two ways to add a country or framework. Most people never touch code.

**From inside Argus (no code).** Under Settings, "Add a framework or country", you
can:

- **Pull from the community catalogue.** Turn the setting on and press Pull. Argus
  fetches the shared packs (Nigeria, South Africa and more as people add them)
  over the same fetch-only, allow-listed channel the threat feeds use, off by
  default. Nothing about your estate ever leaves the machine.
- **Import a pack file.** On an air-gapped box, or to add one someone shared with
  you, import a pack `.json` file instead. No internet needed.
- **Export** any framework to a pack file to see the shape or to share it.

A pack is a small JSON file: an `id`, a `name`, a `desc`, and a `mappings` object
that points each kind of weakness to the control or legal clause that addresses
it. Here is the shape:

```json
{
  "id": "nigeria",
  "name": "Nigeria NDPA 2023",
  "desc": "Nigeria Data Protection Act 2023 security of personal data.",
  "version": "1.0",
  "mappings": {
    "vuln_patch": [["NDPA 2023 s.39", "Security of personal data"]],
    "crypto_transit": [["NDPA 2023 s.39", "Security of personal data"]]
  }
}
```

The `mappings` keys are the weakness categories Argus already uses:
`crypto_transit`, `vuln_patch`, `secure_config`, `network_exposure`, `cleartext`
and `authentication`. Use the real section or clause numbers from the law, so the
mapping means something to an assessor.

**To share your country with everyone**, add your pack to `frameworks/catalogue.json`
and open a pull request. Once it is merged, anyone can pull it. The branch and
pull request flow is in [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

**In code (optional).** If you would rather bake a framework in as a built-in,
`app/compliance.py` takes two small edits: add a line to `FRAMEWORKS`, then add
your control under the weakness categories in `CATEGORIES`. Run
`python3 compliance.py` to check it. First add a line to `FRAMEWORKS`:

```python
{"id": "nigeria", "name": "Nigeria NDPA 2023",
 "desc": "Nigeria Data Protection Act 2023 security of personal data."},
```

Then, in each weakness category under `CATEGORIES` you care about, add your
framework's control reference:

```python
"nigeria": [("NDPA 2023 s.39", "Security of personal data")],
```

Either way, built in or as a pack, turn your framework on under **Settings** and
findings start mapping to it.

## Engagements: Rules of Engagement, scope and findings

An **engagement** is one test, with its own Rules of Engagement (RoE), its scope,
and the findings it produces. You manage them under **Engagements**.

Each engagement records:

- **Authorisation.** Who approved the test, the approval date and reference, and
  a slot to upload the signed authorisation document (stored locally).
- **Objective and scope.** The goal (one clear question the test must answer),
  the in-scope and out-of-scope assets (linked to the asset register where
  possible), and the allowed and banned techniques.
- **Conduct.** The test window, allowed hours and blackout windows, the tester
  source IPs and test accounts so the SOC can tell the test apart from a real
  attack, the stop condition and abort procedure, how critical findings are
  handled, how data is handled, and the emergency contacts on both sides.

An engagement **cannot move to In progress** until the authorisation, goal,
in-scope list, test window, stop condition and at least one emergency contact are
filled in. A short RoE summary stays pinned to the top of the engagement page so
the rules are always in view. When a finding is linked to an asset that is not in
scope, or is on the out-of-scope list, the finding page shows a clear warning.

**Prefill from a signed document.** On the new-engagement page you can upload the
signed Rules of Engagement, or paste its text, and Argus reads it and fills in
what it recognises: the authorisation, objective, scope targets, test window,
techniques, tester IPs and contacts. Anything it could not find, or that needs a
second look such as the exact times on the test window, is highlighted so you can
complete it. Nothing is saved until you review and create the engagement, so the
document is a starting point, not the final word. Scope targets that match a host
in your asset register are linked to it automatically. Word (.docx) and text
files and pasted text work with nothing extra to install; PDF reading uses the
optional `pypdf` library, and a scanned or image-only PDF has no text to read, so
for those you paste the text instead.

**Findings have five parts:** the **finding** (the weakness that was shown), the
**evidence** (what was directly observed, with screenshots or scanner output
attached), the **impact** (what could happen if it were misused), the
**recommendation** (a practical fix), and the **limitation** (what the test did
not cover or prove). A finding that is missing any part is marked **incomplete**.
Findings from older versions keep working and simply read as incomplete until the
new parts are filled in.

**Closing an engagement** records a "systems restored and testing stopped"
confirmation with a date and note. The engagement report (**Export report** on
the engagement page) gathers the RoE summary, every finding in the five-part
format, and a limitations section into one printable document.

## Guided scanning

Each engagement has a **Scanning** page that walks a fixed, safe order of Nmap
stages against the engagement's in-scope targets, keeping the raw output as
evidence at every step.

Only use Argus to scan hosts you are authorised to test. Argus enforces this:
before any stage runs it checks that the engagement has a complete, approved
RoE, that the target is in the in-scope list and not out of scope, that the
current time is inside the test window and the allowed testing hours, and that
the technique is permitted. A scan that fails any check is blocked and the
reason is recorded.

The stages run in order, and each unlocks only when the one before it is
completed or skipped with a written reason:

1. Host discovery, confirm the target is up
2. Default TCP scan, the top 1000 ports
3. Full TCP scan, all 65535 ports
4. Service and version detection on the open ports from stage 3
5. Banner check, recorded by hand or by import
6. UDP scan, only if the RoE allows it
7. Safe default scripts (`-sC`), only if the RoE allows it, never intrusive or
   denial-of-service categories
8. Review, compare with the baseline and create findings

Argus runs Nmap itself when it is installed on the host, and otherwise falls
back to its built-in scanner for the TCP stages 1 to 4. You can also run Nmap
anywhere and **import the XML** (`-oX`) for any stage, which is how the
privileged UDP and script stages are handled unless the host is explicitly
allowed to run them (`ARGUS_ALLOW_PRIV_SCAN`). Scans use a polite timing
default so they do not disrupt production.

Results record each port's protocol, state (open, closed, filtered, or the
honest `open|filtered` for UDP), service, product, version and banner. A service
name found without version detection is labelled a guess. Give each asset an
**expected ports and services** baseline (with an optional minimum version) and
Argus highlights new open ports, expected services that are missing, changed or
outdated versions, and filtered ports that appear only in the full scan.

Any result can be turned into a finding in one step, pre-filled in the five-part
format with the scan output attached as evidence and the limitation noting what
was not scanned. The engagement report includes a scan coverage summary of which
stages ran for each target, which were skipped or blocked, and when.

## The overview

The dashboard is the home screen and a live read of where things stand. Four
headline tiles show the open alerts, the critical ones right now, the events seen
in the last 24 hours and the number of assets currently at risk, each with a small
trend line and a change against the previous day. Every tile is a link straight to
the page behind it.

At the centre is the live threat view: a radar that places your assets on two
rings by criticality, lights up and labels the ones under an open alert, and draws
each incoming threat as it arrives, colour-coded by severity, with blocked ones
stopping short at the perimeter. Quiet assets sit as small dim dots you can hover
to name, and an All / Active toggle hides the quiet ones when you want to focus.
Beside it, an event stream scrolls the most recent activity and a priority queue
lists the worst open alerts with their technique tag, confidence and status.

Below that the programme view continues: risk posture, remediation status, what
needs attention first, and a summary of assets, threat intel, phishing and scans.
Everything is read from the live database, there are no outside lookups, and the
whole page works in both the dark and light themes. Motion eases off automatically
for anyone who has reduced motion turned on.

## Collecting logs (the SIEM)

Argus can act as a small SIEM: collect logs from your network, raise alerts from
them, and let an analyst work those alerts from one screen. It is built for a
team's own alerts, a segment of the network, training, and moderate log volumes.
It stores everything in SQLite in a single process, so it is not meant to
swallow a whole data centre's traffic at full line rate the way Wazuh or Elastic
would. Keep it focused and set a retention window.

Turn it on under **Settings, SIEM and log collection**. Logs can arrive four
ways, and they all funnel into one common event store:

- **Syslog**, point switches, firewalls, routers and DNS at Argus. The listener
  is off until you enable it. Port 514 needs admin rights on the host, so the
  default is 5514.
- **HTTP ingest**, hosts and scripts post logs with an ingest key in the
  `X-Argus-Key` header.
- **Host forwarder**, the scripts in [`forwarder/`](forwarder/README.md) send a
  Windows or Linux host's logs to the ingest endpoint.
- **File import**, drop in a log, JSON-lines or CSV file from the Events page.
  Good for an air-gapped box, or for trying the SIEM with real data.

A few built-in rules turn noteworthy events into alerts: high or critical
severity events, malware or known-bad indicators, a service or host that stops
reporting, a connection to a destination not on your approved list, and a burst
of failed logins from one source. Events are also enriched with threat
intelligence: a CVE on the actively-exploited (KEV) list from your threat feeds
raises a critical alert, and you can keep your own list of known-bad indicators
(IPs, domains, hashes) to match against. When a new alert is raised, admins and
editors get an in-app notification, and an email too when a mail server is set
up. Alerts land in the **SIEM alerts** queue, where you acknowledge, escalate or
close each one and hand it to an owner. You can add your own **detection rules**
(pick a field, a match, and a count within a time window for correlation), and a
**SIEM overview** shows event volume over time, events by type and severity, top
sources and destinations, and where the open alerts sit.

Everything here is receive-only. Argus reads and classifies logs. It never
reaches back to a host, which keeps the SIEM inside the same assessment-only
boundary as the rest of the tool.

### How an alert reads

Each alert is built to be understood at a glance. It carries a colour-coded
severity, a plain-language title, a one-line description of what is happening and
why it matters, the source (IP and hostname where known), the affected asset
linked to the inventory, the first and last time it was seen with a count of
related events, a MITRE ATT&CK technique tag where one applies (mapped locally,
no live lookups), a confidence score, a status, and an owner. Repeat events from
the same source and destination fold into one alert with a count, so the queue
stays readable, and the queue is sorted worst-first: highest severity, then
newest. You can filter by severity, status, asset, owner and date range.

The detail view is organised in three steps:

- **Detect**: the alert summary and the raw events that triggered it.
- **Investigate**: what the source attempted, grouped by target, with the most
  recent one flagged and a count of what succeeded versus failed, plus your
  notes.
- **Respond**: the response actions you record (block the source, rate-limit,
  update a protection rule, reset credentials, isolate the asset, and so on),
  each with who did it, when, and a short note. Argus only records these; it
  never makes a network change itself.

A timeline shows every status change, assignment and action. An alert moves
through New, Investigating, Contained, Resolved and False positive. Resolving an
alert requires a resolution note, and marking one a false positive requires a
reason. In one click an alert becomes a finding, pre-filled in the five-part
format with the alert's evidence attached, and an alert can be linked to an
engagement.

## Sending phishing-awareness emails

Sending real emails takes two things: a mail server to send through, and the
right steps in the app.

**1. Point Argus at a mail server.** The simplest way is in the app: go to
**Settings, delivery**, enter your mail server (host, port, username, password,
from address), and click **Send test email** to confirm it works. The password
is stored encrypted, so it is never readable in the database or a backup. You
need a mail relay to send through: your company's, or an email account's SMTP
with an app password.

If you would rather not store it in the app at all, set `ARGUS_SMTP_*`
environment variables instead; those take precedence. On Windows you can copy
`windows/argus.env.example` to `windows/argus.env`, fill it in, and the desktop
icon loads it on startup (that file is git-ignored). On Mac or Linux, export the
same variables before starting Argus.

**2. Launch, authorise, then send.** Launching a campaign does not send anything
on its own. On the campaign page:

1. **Launch** the campaign (marks it Active).
2. **Record your authorisation** (you confirm these are people you are allowed
   to test).
3. Optionally **send a test to yourself** first.
4. **Queue send**. Argus then delivers the emails in the background, paced, and
   clicks show up on the campaign page as they happen.

The send button stays disabled until a mail server is configured, so if it is
greyed out, finish step 1 above first.

## Repository layout

| Path | What it is |
|---|---|
| `app/` | The Flask application (the whole platform). See `app/README.md` for setup, roles and deployment. |
| `app/feedsync.py` | Standalone, fetch-only threat-feed downloader for air-gapped import. |
| `windows/` | Windows launcher and the one-click icon helper. `argus.env.example` is the template for local settings like the mail server (copy to `argus.env`). |
| `frameworks/` | `catalogue.json`, the shared compliance framework packs people can pull into Argus or contribute their own country to. |
| `app/siem.py`, `app/siem_listener.py` | Log normalisation and detection, and the syslog receiver, for the SIEM. |
| `forwarder/` | Small host log forwarders (Windows PowerShell and Linux/macOS Python) that send logs to the SIEM, with their own README. |
| `template/` | `build_template.py` generates the standalone Excel report template (same columns and automation as the app). |
| `preview/` | `argus_preview.html`, a single-file interactive preview of the UI for walkthroughs and demos (no backend; data resets on refresh). |

## Get Argus running on your computer

You do not need to be a developer to run Argus. It runs on your own machine,
in your own browser, and nothing leaves your computer. The steps below take
about five minutes the first time.

### What you need first

1. **Python 3.10 or newer.** Get it from [python.org/downloads](https://www.python.org/downloads/).
   On the first screen of the installer, tick **"Add Python to PATH"**, then
   finish the install.
2. **Git** (used to download Argus). Get it from
   [git-scm.com/downloads](https://git-scm.com/downloads). The default options
   are fine.

### Windows, the easy way

1. Pick a folder where you want to keep Argus, for example your Documents
   folder. Open that folder, click in the address bar, type `cmd`, and press
   Enter. A black command window opens in that folder.
2. Download Argus by pasting this line and pressing Enter:

   ```
   git clone https://github.com/tricia-ships-it/argus.git
   ```
3. Open the new `argus` folder, then open the `windows` folder inside it.
4. Double-click **`Add Argus icon.cmd`**. This puts an **Argus** icon on your
   Desktop and in your Start menu. It also tells you how to pin Argus to your
   taskbar if you want it there.
5. Double-click the **Argus** icon on your Desktop. The first time, it sets
   itself up, which takes a minute or two, then your browser opens at
   **http://127.0.0.1:8080**. Every time after that it starts in a few seconds.

A small black window stays open while Argus is running. That window is Argus.
Keep it open while you work, and close it when you are done to stop Argus.

### Windows, step by step in PowerShell

If you would rather run each step yourself and understand what it does, use
PowerShell. Open the Start menu, type **PowerShell**, and open it. Then run
these one at a time.

1. Go to your home folder:

   ```powershell
   cd $env:USERPROFILE
   ```

   `$env:USERPROFILE` is the full path to your own user folder, the one that
   holds Desktop, Documents and Downloads. Starting here means you always know
   where Argus ends up, no matter which folder PowerShell opened in.
2. Download Argus:

   ```powershell
   git clone https://github.com/tricia-ships-it/argus.git
   ```

   This copies the whole project from GitHub into a new folder called
   `argus` inside your home folder.
3. Go into the app folder:

   ```powershell
   cd argus\app
   ```

   The app itself lives in the `app` folder. Everything below is run from here.
4. Create a private workspace for Argus, called a virtual environment:

   ```powershell
   python -m venv venv
   ```

   This makes a `venv` folder that holds its own copy of Python and the parts
   Argus needs. It keeps Argus separate from the rest of your system, so nothing
   you install here can affect your other Python projects, or the other way
   round.
5. Install the parts Argus needs:

   ```powershell
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

   `.\venv\Scripts\python.exe` is the copy of Python inside the workspace you
   just made. Calling it by its full path means you do not have to "activate"
   anything, and you never meet the "running scripts is disabled on this system"
   error that Windows shows for the activate command. You only run this install
   step the first time, and again after an update that adds something new.
6. Start Argus:

   ```powershell
   .\venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8080
   ```

   `--host 127.0.0.1` means Argus listens only on your own machine, so no one
   else on the network can reach it. `--port 8080` is the door number it uses.
   Now open **http://127.0.0.1:8080** in your browser.

Run each line on its own and press Enter. They are separate steps, not one long
command.

To stop Argus, click in the PowerShell window and press **Ctrl + C**, or just
close the window.

To start it again another day, you do not repeat all of that. Open PowerShell
and run only these two lines:

```powershell
cd $env:USERPROFILE\argus\app
.\venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8080
```

If your Argus folder is somewhere other than your home folder (say inside a
`projects` folder), change the first line to match, for example
`cd $env:USERPROFILE\projects\argus\app`.

### Mac or Linux

Open a terminal and run these lines one at a time:

```bash
git clone https://github.com/tricia-ships-it/argus.git
cd argus/app
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python app.py --host 127.0.0.1 --port 8080
```

Then open **http://127.0.0.1:8080** in your browser. Calling `venv/bin/python`
directly means you do not have to activate anything.

To start it again later, run only these two lines from the `argus/app` folder:

```bash
cd ~/argus/app
venv/bin/python app.py --host 127.0.0.1 --port 8080
```

### Setting up your account

The first time you open Argus it walks you through creating your own admin
account. After that you sign in, create accounts for your teammates under
**Users** (they are asked to set their own password the first time they log
in), and import your asset list under **Asset register**. More detail on roles,
running it for a team, and putting it behind HTTPS is in
[`app/README.md`](app/README.md).

### Forgotten passwords

There is no self-service password reset on the login page, on purpose. Argus
runs offline and its mail server is optional, so there is no reliable way to
prove who is asking, and a reset link anyone could trigger would be a weakness
in a security tool.

If a teammate forgets their password, an admin resets it from the **Users**
page (and can reset their MFA there too). If you are the admin and no one can
reset you, recover your own account on the server, from the `app` folder, with:

```
python reset_admin.py            # pick an account and set a new password
python reset_admin.py --list     # just show the accounts
```

The new password is typed at a hidden prompt, so it never lands in your shell
history, and the reset clears that account's MFA so you set up your
authenticator again at next sign-in. If every admin account is lost, run it with
a new name and it offers to create a fresh admin.

### Just the Excel template

If all you want is the standalone Excel report template:

```bash
cd template
pip install openpyxl
python build_template.py
```

## For developers

If you want to work on Argus itself:

```bash
# Download and enter the repo
git clone https://github.com/tricia-ships-it/argus.git
cd argus/app

# Install dependencies and run the dev server
pip install -r requirements.txt
python app.py --host 127.0.0.1 --port 8080

# Run the module self-tests
for m in phishing delivery sending scanner_checks asset_classify compliance engagement; do
  echo "== $m =="; python3 $m.py; done

# Run the engagement / RoE migration self-test
python3 test_migration.py
```

The project map, coding conventions and the **security invariants** that must
not regress are in [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md). The phishing and
delivery architecture and roadmap are in
[`docs/phishing-delivery.md`](docs/phishing-delivery.md).

## Security & data

- `app/vapt.db` (findings, users, comments, activity, assets, feed) and
  `app/.secret_key` (session signing) are created at runtime and are
  **git-ignored**, they never leave the host.
- Passwords are hashed with PBKDF2 (via Werkzeug). CSRF protection, strict
  security headers, login throttling and bounded file uploads are built in. Serve
  behind HTTPS on anything wider than a trusted internal segment.

See [`SECURITY.md`](SECURITY.md) for the full control list and operational
hardening.

## Responsible use

This is an **assessment** tool. **Only scan systems you own or are explicitly
authorised to assess.** Scanning networks, or personal/BYOD devices, without
authorisation may be illegal in your jurisdiction; Argus records an authoriser per
asset to help you keep that straight. The software is provided as-is, with no
warranty (see `LICENSE`).

## Licence

Released under the [MIT License](LICENSE), free to use, modify and deploy in your
own network. Attribution is welcome. If it's useful to you, a star or a note back
is appreciated.
