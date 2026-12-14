# Argus log forwarders

These small scripts send a host's logs to the Argus SIEM. They only read logs
and send them. They never change anything on the host.

Before you start, open Argus, go to **Settings, SIEM and log collection**, and
make sure there is an **ingest key**. You will need two things from that page:

- the **server address**, for example `http://argus.internal:8080`
- the **ingest key**

Keep the key secret. Anyone with it can send logs to your Argus. If it leaks,
rotate it on that same settings page and update your forwarders.

## Windows

`argus_forward.ps1` reads recent Windows event logs (Security and System by
default) and posts them to Argus.

```powershell
powershell -ExecutionPolicy Bypass -File argus_forward.ps1 `
    -Server "http://argus.internal:8080" -Key "PASTE-YOUR-INGEST-KEY"
```

Leave the window open while it runs. To have it start on its own, add it as a
Scheduled Task that runs at startup with the same command.

Options: `-IntervalSeconds` (default 60), `-Logs` (default `Security, System`),
`-MaxPerPoll` (default 200).

## Linux and macOS

`argus_forward.py` follows a log file and posts new lines. It uses only the
Python standard library, so there is nothing to install.

```bash
python3 argus_forward.py \
    --server http://argus.internal:8080 \
    --key PASTE-YOUR-INGEST-KEY \
    --file /var/log/auth.log
```

To start it at boot, call it from a systemd service or a `@reboot` cron entry.

Options: `--file` (default `/var/log/auth.log`), `--from-start` (send the whole
file once before following).

## Sending logs from your own scripts

The forwarders are just convenience wrappers. Any tool can post to the same
endpoint. Send either JSON or plain log lines.

JSON, one event or a list:

```bash
curl -X POST http://argus.internal:8080/api/ingest \
  -H "X-Argus-Key: PASTE-YOUR-INGEST-KEY" \
  -H "Content-Type: application/json" \
  --data '[{"host":"app01","severity":"High","user":"svc","action":"denied",
            "dest":"10.0.0.5","message":"login failed"}]'
```

Plain lines (syslog or anything), one per line:

```bash
curl -X POST http://argus.internal:8080/api/ingest \
  -H "X-Argus-Key: PASTE-YOUR-INGEST-KEY" \
  -H "Content-Type: text/plain" \
  --data 'app01 sshd: Failed password for invalid user root from 203.0.113.9'
```

Argus works out the fields it can (host, IP, user, destination, action,
severity, type) and keeps the original line underneath. Fields you set
explicitly in JSON are used as-is.

## What Argus does with the logs

Every event is normalised into one common shape and stored. A few built-in
rules turn the noteworthy ones into alerts: high or critical severity events,
malware or known-bad indicators, a service or host that stops reporting, a
connection to a destination not on your approved list, and a burst of failed
logins from one source. You work those alerts from the **SIEM alerts** screen.
