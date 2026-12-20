# Suspicious Login Activity Analyzer

A Python command-line tool that reads a local CSV of login attempts and reports patterns worth investigating.

## Setup

Install Python 3.12 or newer. The tool uses the Python standard library and needs no additional packages.

Keep `slaa.py` and your CSV file in the same folder, then open a terminal in that folder.

## Run

```bash
python3 slaa.py suspicious_login_test_data.csv
```

On Windows, use `python` instead of `python3` if needed.

To change the window duration and count threshold

```bash
python3 slaa.py suspicious_login_test_data.csv --time 10 --attempt 4
```

`--time` (or `-t`) is the window length in minutes. `--attempt` (or `-a`) sets the shared count threshold. Both default to 5.

## CSV format

Use these columns and UTC timestamps in `YYYY-MM-DDTHH:MM:SSZ` format.

```csv
timestamp,username,ip_address,status
2026-01-01T10:00:00Z,alice,192.0.2.10,failure
2026-01-01T10:04:30Z,alice,192.0.2.10,success
```

`status` must be `success` or `failure`. Usernames must be nonempty and IP addresses must be valid IPv4 or IPv6 addresses. Invalid rows are reported and skipped. Valid rows are sorted by timestamp.

## Detection rules

- **Repeated failures against one account** checks for at least the configured number of failures for one username and IP within the rolling window.
- **Failures across multiple accounts** checks for failures against at least the configured number of distinct usernames from one IP within the window.
- **Success after repeated failures** checks for a successful login preceded by at least the configured number of failures for the same username and IP within the window.

The start of the window is included. For the success rule, only failures before the successful login count.

## Output

The terminal shows valid, successful, failed and skipped row counts. Each alert includes its rule, IP, usernames, failure count, time range, trigger time and matching events. Overlapping alerts can appear at different trigger times.

With the included synthetic test CSV and default settings, the summary is 99 valid attempts, 8 successes, 91 failures and 13 skipped rows.

## Limitations

Alerts highlight patterns for investigation. Shared networks and ordinary login mistakes can also trigger alerts. Activity below the thresholds may still be suspicious. The tool analyzes saved files and does not monitor logins live or block accounts or IP addresses.

