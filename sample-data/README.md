# Argus demo dataset

A ready-made set of sample data so anyone can install Argus, load it in a few
minutes, and see the whole system work: the asset register and how it classifies
assets, real-looking vulnerabilities with severities and fixes, and live security
monitoring with alerts on the dashboard.

Everything here is made up. The company, the hosts, the IP addresses and the
events are all fictional and safe to share. Nothing in these files touches a real
system or the internet. It is only for testing and demonstrations.

The data describes a small fictional data-centre operator with a mix of network
gear, servers, facility equipment (OT), cameras and door controllers (IoT), and a
few staff laptops.

## The files

- `1-assets.csv` - the asset register: 31 assets across network, servers, OT,
  IoT and laptops.
- `2-vulnerabilities.csv` - a vulnerability scan in Nessus CSV format: 30
  findings from Critical down to informational, with real CVE references.
- `3-siem-events.csv` - 42 security log events for the built-in SIEM, including a
  couple of password-guessing bursts, a malware detection and a log source going
  quiet.

## How to load it

Sign in to Argus as an administrator or editor, then import the three files in
order. Each step fills in more of the system.

### 1. Assets

In the sidebar open **Asset register**, click **Import assets**, and choose
`1-assets.csv`.

After import you will have 31 assets. Argus classifies each one and sets a scan
policy from its type. The four OT items (the building management, UPS, cooling and
generator controllers) are automatically marked do-not-scan, so a scan can never
touch them. You can see the breakdown on the asset register and on the dashboard.

### 2. Vulnerabilities

Go to **Import results** in the sidebar and choose `2-vulnerabilities.csv`. Leave
the date and owner fields as they are, or set them if you want.

After import you will have 30 findings. The dashboard risk posture, the findings
list and the hosts-at-risk view all fill in. The findings line up with the assets
you imported, so you can open an asset and see what was found on it. Seven of the
findings are Critical, including a firewall command injection, Log4Shell on the
web server and Zerologon on a domain controller.

### 3. Security events (SIEM)

Go to **Events** in the sidebar (under Monitoring). Under **Import a log or CSV
file**, choose `3-siem-events.csv` and click **Import events**.

After import you will have 42 events and a set of alerts raised from them: two
bursts of failed logins (one of them followed by a successful login, which is the
classic sign of a guessed password), a malware detection, a log source that
stopped reporting, and several high-severity events. Open the **Overview** and the
live threat view lights up: the affected assets glow on the radar, the event
stream scrolls, and the priority queue lists the worst alerts first. Open **SIEM
alerts** to work them through the Detect, Investigate and Respond steps.

## Notes

- The log events do not carry their own timestamps, so Argus records them as
  arriving now. That is deliberate, so the dashboard looks live right after you
  import, which is what you want for a demonstration.
- Everything runs offline. There are no outside lookups anywhere in this.
- To reset and start again, use a fresh Argus database (or a fresh install) and
  import the three files once more.
