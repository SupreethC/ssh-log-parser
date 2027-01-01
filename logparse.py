#!/usr/bin/env python3
"""Parse SSH authentication logs (auth.log, secure, or journalctl output).

Examples:
  logparse.py /var/log/auth.log                 # summary
  logparse.py auth.log auth.log.2.gz -o csv > ssh.csv
  logparse.py auth.log --event failed --ip 203.0.113.5 -o json
  journalctl -u ssh -u sshd | logparse.py -
"""
import argparse
import csv
import gzip
import json
import re
import sys
from collections import Counter, defaultdict

# Traditional syslog or ISO 8601 timestamp, then host and sshd process
PREFIX = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) '
    r'(?P<host>\S+) sshd(?:-session|-auth)?(?:\[(?P<pid>\d+)\])?: (?P<message>.*)'
)

# Anchored at both ends: usernames are attacker-controlled and may contain
# text such as " from 1.2.3.4", so the real address is the last one.
FROM = r' from (?P<ip>\S+) port (?P<port>\d+)'
EVENTS = [
    ("accepted", re.compile(
        r'Accepted (?P<method>\S+) for (?P<user>.*)' + FROM + r' ssh2(?::.*)?$')),
    ("failed", re.compile(
        r'Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*)' + FROM + r' ssh2(?::.*)?$')),
    ("invalid_user", re.compile(
        r'Invalid user (?P<user>.*)' + FROM + r'$')),
    ("max_attempts", re.compile(
        r'(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?'
        r'(?P<user>.*)' + FROM + r' ssh2(?: \[preauth\])?$')),
    ("preauth_close", re.compile(
        r'(?:Connection closed by|Disconnected from) (?:(?:authenticating|(?P<invalid>invalid)) user (?P<user>.*) )?'
        r'(?P<ip>\S+) port (?P<port>\d+) \[preauth\]$')),
]

FIELDS = ["timestamp", "host", "pid", "event", "user", "invalid", "ip", "port", "method", "line"]


def parse(lines):
    """Yield one record per recognized sshd event."""
    for number, line in enumerate(lines, 1):
        prefix = PREFIX.match(line.rstrip("\r\n"))
        if not prefix:
            continue
        for event, pattern in EVENTS:
            match = pattern.match(prefix["message"])
            if match:
                record = dict.fromkeys(FIELDS)
                record.update(timestamp=prefix["timestamp"], host=prefix["host"],
                              pid=prefix["pid"], event=event, line=number)
                record.update(match.groupdict())
                record["invalid"] = event == "invalid_user" or bool(match.groupdict().get("invalid"))
                yield record
                break


def open_log(path):
    if path == "-":
        return sys.stdin
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def summarize(records, top, threshold):
    events, fail_ips, fail_users = Counter(), Counter(), Counter()
    users_by_ip = defaultdict(set)
    logins, suspicious = Counter(), []

    for r in records:
        events[r["event"]] += 1
        if r["event"] == "failed":
            fail_ips[r["ip"]] += 1
            fail_users[r["user"]] += 1
            users_by_ip[r["ip"]].add(r["user"])
        elif r["event"] == "accepted":
            logins[(r["user"], r["ip"], r["method"])] += 1
            if fail_ips[r["ip"]] >= threshold:
                suspicious.append((r, fail_ips[r["ip"]]))

    def section(title, rows):
        if rows:
            print(f"\n{title}:")
            for row in rows:
                print("  " + row)

    print(f"SSH events: {sum(events.values())}")
    section("By type", [f"{n:>7}  {e}" for e, n in events.most_common()])
    section("Top IPs by failed logins",
            [f"{n:>7}  {ip}  ({len(users_by_ip[ip])} usernames)" for ip, n in fail_ips.most_common(top)])
    section("Top usernames in failed logins",
            [f"{n:>7}  {u!r}" for u, n in fail_users.most_common(top)])
    section("Successful logins",
            [f"{n:>7}  {u!r} from {ip} via {m}" for (u, ip, m), n in logins.most_common()])
    section(f"CHECK THESE: success after {threshold}+ failures from the same IP",
            [f"{r['timestamp']}  {r['user']!r} from {r['ip']} via {r['method']} after {n} failures"
             for r, n in suspicious])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help="log files, oldest first (.gz ok), or - for stdin")
    ap.add_argument("--event", action="append", choices=[name for name, _ in EVENTS])
    ap.add_argument("--ip", help="only this source address")
    ap.add_argument("--user", help="only this username")
    ap.add_argument("-o", "--output", choices=["summary", "json", "csv"], default="summary")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--threshold", type=int, default=5,
                    help="failures before a success is flagged (default 5)")
    args = ap.parse_args()

    def records():
        for path in args.files:
            f = open_log(path)
            try:
                for r in parse(f):
                    if args.event and r["event"] not in args.event:
                        continue
                    if args.ip and r["ip"] != args.ip:
                        continue
                    if args.user and r["user"] != args.user:
                        continue
                    yield r
            finally:
                if f is not sys.stdin:
                    f.close()

    if args.output == "json":
        for r in records():
            print(json.dumps(r))
    elif args.output == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
        writer.writeheader()
        for r in records():
            # stop spreadsheets from running attacker-chosen usernames as formulas
            if r["user"] and r["user"].startswith(("=", "+", "-", "@")):
                r["user"] = "'" + r["user"]
            writer.writerow(r)
    else:
        summarize(records(), args.top, args.threshold)


if __name__ == "__main__":
    main()
