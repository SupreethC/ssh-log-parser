# SSH log parser

A small command-line tool that reads SSH server logs and shows who is trying to get in.

It reports failed and successful logins, invalid usernames and the busiest source IPs,
and flags a successful login that follows repeated failures from the same address.

## Requirements

Python 3.8 or newer. No extra packages.

## Quick start

```bash
sudo python3 logparse.py /var/log/auth.log     # Debian, Ubuntu
sudo python3 logparse.py /var/log/secure       # RHEL, Fedora, CentOS
journalctl -u ssh -u sshd | python3 logparse.py -
```

Rotated and gzipped files work too. List the oldest file first:

```bash
sudo python3 logparse.py /var/log/auth.log.2.gz /var/log/auth.log.1 /var/log/auth.log
```

## Options

| Option | What it does |
| --- | --- |
| `-o summary\|json\|csv` | Output format (default: `summary`) |
| `--event NAME` | Keep one event type; can be repeated |
| `--ip ADDRESS` | Keep one source address |
| `--user NAME` | Keep one username |
| `--top N` | Rows in the "top" lists (default: 10) |
| `--threshold N` | Failures before a later success is flagged (default: 5) |

Event names: `accepted`, `failed`, `invalid_user`, `max_attempts`, `preauth_close`.

Filters apply before the summary. For example, `--event accepted` hides the failures,
so nothing can be flagged.

## Examples

```bash
# Export everything to a spreadsheet
python3 logparse.py auth.log -o csv > ssh.csv

# All failed logins from one address, as JSON lines
python3 logparse.py auth.log --event failed --ip 203.0.113.5 -o json
```

## Limitations

- "message repeated N times" lines and PAM messages are skipped, so counts can be low.
- One bad attempt can log both `invalid_user` and `failed`, so totals count log events,
  not attempts.
- A flagged login is a lead to investigate, not proof of a break-in. No flag does not
  prove the server is safe.
