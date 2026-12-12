# SysInsight Extreme — Privacy

**No telemetry. No accounts. No data leaves your computer.** The application contains no code that uploads anything.

## What is stored, and where
Everything is stored locally in `~/.local/share/sysinsight/usage.db` (SQLite, owned by you):
- Sensor/telemetry samples (temperatures, load, memory, battery), threshold events.
- Benchmark and stress-test results.
- App usage: the **process name** of the focused application and idle time (no window titles, no keystrokes, no screen contents).
- Devices seen on USB / LAN (only if the LAN scan is enabled).

Delete it at any time: remove that file, or the retention setting prunes old rows automatically. Reports are written to `~/SysInsight-Reports/` and only shared if you share them.

## Background history (opt-in)
By default nothing runs at login. If you tick "Record history in the background" in Settings, a small local logger starts at login and writes the same local database. Untick it to stop and remove the login entry.

## Network
Off by default: internet checks and LAN scanning (see SECURITY.md). With them off, SysInsight contacts nobody.

## Sharing a report
Use **Customer mode** to redact serials, MAC/IP addresses, host and user names. Always read a report before sending it; automated redaction can miss things.

## Privileged helper
When you click Unlock, the helper reads hardware details (e.g. serial numbers of DIMMs and drives) that stay on your machine and appear only in your own reports.
