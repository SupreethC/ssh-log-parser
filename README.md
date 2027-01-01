# SSH Log Parser

Find out who is trying to get into your server. A single-file command-line tool that turns
SSH authentication logs into a readable security summary.

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

## Features

- Reports successful logins, failed logins and invalid usernames
- Ranks source IPs and targeted usernames
- Flags a successful login that follows repeated failures from the same address
- Reads `auth.log`, `secure`, `journalctl` output and `.gz` archives
- Exports to JSON Lines or CSV
- Resists usernames crafted to fake a source IP

## Quick start

```bash
git clone https://github.com/SupreethC/ssh-log-parser.git
cd ssh-log-parser
python3 logparse.py examples/sample_auth.txt
```

## Example output

```text
SSH events: 9

By type:
        5  failed
        2  accepted
        1  invalid_user
        1  preauth_close

Top IPs by failed logins:
        5  203.0.113.5  (1 usernames)

Top usernames in failed logins:
        5  'root'

Successful logins:
        1  'root' from 203.0.113.5 via password
        1  'deploy' from 192.0.2.10 via publickey

CHECK THESE: success after 5+ failures from the same IP:
  Jan  1 11:00:06  'root' from 203.0.113.5 via password after 5 failures
```

## Usage on a server

```bash
sudo python3 logparse.py /var/log/auth.log     # Debian, Ubuntu
sudo python3 logparse.py /var/log/secure       # RHEL, Fedora, CentOS
journalctl -u ssh -u sshd | python3 logparse.py -
```

For rotated logs, list the oldest file first:

```bash
sudo python3 logparse.py /var/log/auth.log.2.gz /var/log/auth.log.1 /var/log/auth.log
```

## Options

| Option | Description | Default |
| --- | --- | --- |
| `-o summary\|json\|csv` | Output format | `summary` |
| `--event NAME` | Keep one event type (repeatable) | all |
| `--ip ADDRESS` | Keep one source address | all |
| `--user NAME` | Keep one username | all |
| `--top N` | Rows in the "top" lists | 10 |
| `--threshold N` | Failures before a later success is flagged | 5 |

Event names: `accepted`, `failed`, `invalid_user`, `max_attempts`, `preauth_close`.

Filters apply before the summary. For example, `--event accepted` hides the failures,
so nothing can be flagged.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- "message repeated N times" lines and PAM messages are skipped, so counts can be low.
- One bad attempt can log both `invalid_user` and `failed`, so totals count log events,
  not attempts.
- A flagged login is a lead to investigate, not proof of a break-in. No flag does not
  prove the server is safe.

## Privacy

Real logs contain usernames and IP addresses. Do not commit them.
