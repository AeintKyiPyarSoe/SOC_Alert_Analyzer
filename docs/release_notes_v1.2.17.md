# Release Notes — SOC Alert Analyzer v1.2.17

**Release Tag:** [v1.2.17](https://github.com/AeintKyiPyarSoe/SOC_Alert_Analyzer/releases/tag/v1.2.17)  
**Release Date:** December 25, 2026  
**Authoritative Binary SHA-256 (GitHub Actions Runner):** `488dfc9696e5c40b24992f170f5a79f52cc9f1b6ad115d44362db988d35c9d5a`  
**Standalone EXE Size (Runner):** 56,781,155 bytes  
**Test Suite Status:** 464 passed, 0 skipped, 0 failed (Windows 11 / Python 3.13, 89% coverage)  
**Executable Tests:** lifecycle tests A-G and WebSocket/security tests A-N passed  

This release makes the program do what its documentation says. More log formats import completely, attacks get the priority they deserve, ordinary traffic no longer raises alerts, and investigation status is saved.

**Upgrading:** replace the executable. Your data in `%LOCALAPPDATA%\SOC_Alert_Analyzer` is kept, and the database is updated at the first start. Scores of existing alerts are not recalculated.

**Good to know:** Windows lets only administrators read the Security event log. Start the program as administrator to include failed logons in host scans; otherwise the scan result says that this log was skipped.

## Fixed
- **Log import**
  - A JSON file with records of several tools was read by one parser and lost the others. Every record now goes to its own parser.
  - `.jsonl`/`.ndjson` files, UTF-16 files and files with a byte order mark were rejected.
  - One Wazuh record with an empty `rule`, `agent` or `data` section rejected the whole file.
  - Broken JSON could be read as CSV and stored as nonsense alerts. It is now rejected.
  - Allowed firewall traffic (`UFW ALLOW`, `ALLOW` in `pfirewall.log`) was reported as blocked attacks.
  - SQL injection written with `+`, comments or double encoding was missed, while ordinary addresses such as `/my--page` were reported.
  - Event IDs of any Windows provider were treated as Sysmon events; failed logons named the computer instead of the attacked account.
  - OpenSSH 9.8 (`sshd-session`) and rsyslog `message repeated N times` lines were ignored.
- **Incidents and scores**
  - 30 identical failed logins stayed at the risk of a single alert, because deduplicated events were counted once.
  - One mistyped password before a login was called a compromise. It now takes at least 3 failures (`BRUTE_FORCE_MIN_FAILURES`).
  - Demo and drill alerts could join incidents of genuine telemetry.
  - Deleting an alert left its incident with old totals; loading a sample dataset twice duplicated it.
  - Page, API and live stream reported different totals.
- **Host sensor**
  - Firewall state and rules were read from translated `netsh` text and failed on non-English Windows. They now come from the registry.
  - A port opened by a firewall rule was reported as protected.
  - Only the System event log was read, although the documentation also promised failed logons. The Security and Defender logs are now read as well, and the scan result says when Windows denies access to the Security log.
  - Findings of a cancelled scan were never reported again.
- **Interface**
  - The live stream was refused when the program ran on a port outside 8000-8099, for example `--port 9000`.
  - "Mark reviewed" existed only in the browser tab. Status changes are now saved on the server and shown only after they succeeded.
  - Event times were shown in local time but labelled UTC. Counts covered only the loaded alerts.
  - Dialogs could not be opened a second time, and signing in or out did not refresh the data.
  - Reconnecting could leave several stream connections open. Pages were wider than a phone screen.
  - `/docs` was blank because the content security policy blocked its scripts.
- **Security**
  - Guests could receive security drill and imported alerts through the live stream, and see incidents without alerts.
  - WebSocket tickets and API key headers outside of URLs were not redacted from logs.
- **Setup**
  - `.env` was documented but never read.
  - `alembic upgrade head` failed on an empty database and on one created by the program.
  - `--host ::1` produced an invalid browser address.

## Added
- Stored score breakdown for every alert (`risk_factors`, `score_explanation`).
- Status buttons (start investigation, false positive, resolved, reopen) for alerts and incidents, pagination, and server-side search beyond the loaded alerts.
- IIS W3C, pfSense/OPNsense filterlog, evtx_dump and Winlogbeat formats.
- Playbooks for compromised accounts and for deleted recovery points.
- `/api/v1/alerts` accepts several statuses and `sort=newest|priority`.

## Changed
- Importing 5,000 distinct events takes about 4 seconds instead of 12.
- The database gets one new column, `alerts.risk_factors`, automatically at startup.

## Verify the download

```powershell
Get-FileHash .\SOC_Alert_Analyzer.exe -Algorithm SHA256
```

Compare the result with `SHA256SUMS.txt` of this release.

**Full Changelog**: https://github.com/AeintKyiPyarSoe/SOC_Alert_Analyzer/compare/v1.2.16...v1.2.17
