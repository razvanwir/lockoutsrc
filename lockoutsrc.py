#!/usr/bin/env python3
"""lockoutsrc - find where an Active Directory account lockout comes from.

Reads an export of Windows Security events (CSV, JSON or XML) containing
event 4740 (account locked out, with the caller computer) and event 4625
(failed logon, with workstation name / source IP), then groups them by
user and source so you can see which machine, service or IP is hammering
the account.

Standard library only. Works on Windows and Linux.

Typical workflow:
  1. On a domain controller, export the events (see README for the exact
     wevtutil / Get-WinEvent commands).
  2. Run:  lockoutsrc events.xml --user jdoe
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

__version__ = "0.4.0"

LOCKOUT_ID = 4740
FAILED_LOGON_ID = 4625
SUPPORTED_IDS = (LOCKOUT_ID, FAILED_LOGON_ID)

# Positional order of <Data> elements / Get-WinEvent .Properties when the
# export has no field names. Matches the event schemas on a DC.
POSITIONAL_FIELDS = {
    LOCKOUT_ID: [
        "TargetUserName", "TargetDomainName", "TargetSid",
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
        "SubjectLogonId", "CallerComputerName",
    ],
    FAILED_LOGON_ID: [
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
        "SubjectLogonId", "TargetUserSid", "TargetUserName",
        "TargetDomainName", "Status", "FailureReason", "SubStatus",
        "LogonType", "LogonProcessName", "AuthenticationPackageName",
        "WorkstationName", "TransmittedServices", "LmPackageName",
        "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort",
    ],
}

LOGON_TYPES = {
    "2": "interactive (console)",
    "3": "network (SMB / mapped drive / service auth)",
    "4": "batch (scheduled task)",
    "5": "service",
    "7": "unlock",
    "8": "network cleartext",
    "9": "new credentials (runas /netonly)",
    "10": "RemoteInteractive (RDP)",
    "11": "cached interactive",
}

# 4625 SubStatus codes worth naming in a report.
SUBSTATUS = {
    "0xc0000064": "user name does not exist",
    "0xc000006a": "wrong password",
    "0xc000006d": "bad user name or password",
    "0xc000006e": "account restriction",
    "0xc000006f": "logon outside allowed hours",
    "0xc0000070": "workstation restriction",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc0000193": "account expired",
    "0xc0000224": "password must be changed",
    "0xc0000234": "account already locked out",
}


@dataclass
class Event:
    time: datetime | None
    event_id: int
    user: str
    source: str = ""          # caller computer / workstation / IP (display)
    ip: str = ""
    workstation: str = ""
    caller: str = ""
    computer: str = ""        # DC that logged the event
    logon_type: str = ""
    substatus: str = ""
    domain: str = ""

    @property
    def is_lockout(self) -> bool:
        return self.event_id == LOCKOUT_ID

    @property
    def source_key(self) -> str:
        return normalize_source(self.source)


def normalize_source(value: str) -> str:
    """Grouping key for a source: hostnames case-insensitively, IPs as-is."""
    v = (value or "").strip().rstrip(".")
    if not v or v == "-" or v.lower() in ("unknown", "(unknown)"):
        return "(unknown)"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v) or ":" in v:
        return v.lower()
    # WS-1042.example.com and WS-1042 are the same machine.
    return v.split(".")[0].upper()


def clean_user(value: str) -> str:
    """'EXAMPLE\\jdoe' / 'jdoe@example.com' -> 'jdoe' (display keeps input)."""
    v = (value or "").strip()
    if "\\" in v:
        v = v.rsplit("\\", 1)[1]
    if "@" in v:
        v = v.split("@", 1)[0]
    return v


def parse_time(value) -> datetime | None:
    """Parse the timestamp shapes Windows exports actually produce."""
    if value is None:
        return None
    if isinstance(value, (int, float)):  # epoch seconds or ms
        ts = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    s = str(value).strip()
    if not s:
        return None
    m = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", s)  # PS 5.1 JSON
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
    iso = s.replace("Z", "+00:00")
    # wevtutil SystemTime can carry 7 fractional digits; fromisoformat wants <=6
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        dt = None
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S",
                    "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S",
                    "%d.%m.%Y %H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return None
    if dt.tzinfo is None:
        # Naive timestamps come from local-time exports (Event Viewer
        # CSV, Get-WinEvent TimeCreated): they are wall-clock time on
        # the exporting machine, not UTC. Interpret them in this
        # machine's local timezone and convert, instead of silently
        # shifting the whole report by the UTC offset.
        dt = dt.astimezone(timezone.utc)
    return dt


def _parse_when(value: str, flag: str, now: datetime | None = None,
                date_only_end: bool = False) -> datetime:
    """Shared --since/--until parsing: ISO date/datetime or a relative
    span ago (30m, 24h, 7d), so `--since 7d --until 24h` is the window
    from a week ago up to a day ago. A date-only --until means the whole
    of that day, not midnight at its start."""
    m = re.fullmatch(r"(\d+)\s*([mhdw])", value.strip().lower())
    if m:
        amount, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=amount), "h": timedelta(hours=amount),
                 "d": timedelta(days=amount), "w": timedelta(weeks=amount)}[unit]
        return (now or datetime.now(timezone.utc)) - delta
    dt = parse_time(value)
    if dt is None:
        raise ValueError(
            f"cannot parse {flag} value {value!r} "
            "(use e.g. 2026-12-22, 2026-12-22T09:00, 24h, 7d)")
    if date_only_end and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        dt += timedelta(days=1) - timedelta(microseconds=1)
    return dt


def parse_since(value: str, now: datetime | None = None) -> datetime:
    """--since accepts an ISO date/datetime or a relative span: 30m, 24h, 7d."""
    return _parse_when(value, "--since", now)


def parse_until(value: str, now: datetime | None = None) -> datetime:
    """--until is the inclusive upper bound matching --since; a bare date
    covers that whole day."""
    return _parse_when(value, "--until", now, date_only_end=True)


# --------------------------------------------------------------------------
# Field extraction shared by all three formats
# --------------------------------------------------------------------------

ALIASES = {
    "event_id": ["eventid", "event_id", "id", "event id"],
    "time": ["timecreated", "time", "timestamp", "date and time", "datetime",
             "date", "systemtime"],
    "user": ["targetusername", "user", "username", "accountname",
             "account name", "targetuser", "samaccountname"],
    "domain": ["targetdomainname", "domain"],
    "caller": ["callercomputername", "callercomputer", "caller",
               "caller computer name", "caller computer"],
    "workstation": ["workstationname", "workstation", "workstation name"],
    "ip": ["ipaddress", "ip", "sourceip", "source ip", "source network address"],
    "computer": ["computer", "machinename", "dc", "domaincontroller"],
    "logon_type": ["logontype", "logon type"],
    "substatus": ["substatus", "sub status"],
    "message": ["message", "description"],
}


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


# Alias spellings normalized once at import, not once per field lookup.
_ALIASES_NORM = {name: tuple(_norm_key(a) for a in aliases)
                 for name, aliases in ALIASES.items()}


def _lookup(fields: dict) -> dict:
    """Raw fields keyed by normalized name, built once per event."""
    return {_norm_key(k): v for k, v in fields.items()}


def _pick(lookup: dict, name: str) -> str:
    for alias in _ALIASES_NORM[name]:
        value = lookup.get(alias)
        if value is not None and str(value).strip() not in ("", "-"):
            return str(value).strip()
    return ""


def pick(fields: dict, name: str) -> str:
    """Look up a logical field in a raw dict, alias- and case-insensitive."""
    return _pick(_lookup(fields), name)


MESSAGE_PATTERNS = {
    "user": r"Account Name:\s*(\S+)",
    "caller": r"Caller Computer Name:\s*(\S+)",
    "workstation": r"Workstation Name:\s*(\S+)",
    "ip": r"Source Network Address:\s*(\S+)",
    "logon_type": r"Logon Type:\s*(\d+)",
    "substatus": r"Sub Status:\s*(0x[0-9A-Fa-f]+)",
}


def fields_from_message(message: str) -> dict:
    """Event Viewer CSV / plain Get-WinEvent JSON only carry the rendered
    message; pull the fields we need out of it."""
    out = {}
    # 4740 message has two "Account Name:" lines (subject = the DC machine
    # account first, then the locked account). Take the last one.
    names = re.findall(MESSAGE_PATTERNS["user"], message)
    if names:
        out["user"] = names[-1]
    for name, pattern in MESSAGE_PATTERNS.items():
        if name == "user":
            continue
        m = re.search(pattern, message)
        if m:
            out[name] = m.group(1)
    return out


def event_from_fields(fields: dict) -> Event | None:
    # One normalized lookup for every field of this event; rebuilding it
    # per pick() was the hot spot on large exports.
    lookup = _lookup(fields)
    raw_id = _pick(lookup, "event_id")
    m = re.search(r"\d+", raw_id or "")
    if not m:
        return None
    event_id = int(m.group())
    if event_id not in SUPPORTED_IDS:
        return None

    message = _pick(lookup, "message")
    from_msg = fields_from_message(message) if message else {}

    def get(name: str) -> str:
        return _pick(lookup, name) or from_msg.get(name, "")

    user = clean_user(get("user"))
    logon_type = get("logon_type")
    if re.fullmatch(r"\d+\.0", logon_type):
        logon_type = logon_type[:-2]
    substatus = get("substatus").lower()
    if re.fullmatch(r"-?\d+", substatus):
        # Get-WinEvent Properties carry SubStatus as a signed integer.
        substatus = f"0x{int(substatus) & 0xFFFFFFFF:08x}"
    caller = get("caller")
    workstation = get("workstation")
    ip = get("ip")
    if ip in ("-", "::1", "127.0.0.1"):
        ip = "" if ip == "-" else ip
    # Source priority: 4740 caller computer, then 4625 workstation, then IP.
    source = caller or workstation or ip or "(unknown)"
    return Event(
        time=parse_time(_pick(lookup, "time")),
        event_id=event_id,
        user=user or "(unknown)",
        source=source,
        ip=ip,
        workstation=workstation,
        caller=caller,
        computer=get("computer"),
        logon_type=logon_type,
        substatus=substatus,
        domain=get("domain"),
    )


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

def decode_bytes(raw: bytes) -> str:
    """PowerShell redirection on Windows often writes UTF-16."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-16", errors="replace")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_xml(text: str) -> list[Event]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        # Bare sequence of <Event> elements without an <Events> wrapper.
        root = ET.fromstring(f"<Events>{text}</Events>")
    events = []
    for node in root.iter():
        if _local(node.tag) != "Event":
            continue
        fields: dict = {}
        data_items = []
        for child in node.iter():
            name = _local(child.tag)
            if name == "EventID" and child.text:
                fields["EventID"] = child.text.strip()
            elif name == "TimeCreated":
                fields["TimeCreated"] = child.get("SystemTime", "")
            elif name == "Computer" and child.text:
                fields["Computer"] = child.text.strip()
            elif name == "Data":
                data_items.append((child.get("Name"), (child.text or "").strip()))
        event_id = int(fields["EventID"]) if fields.get("EventID", "").isdigit() else None
        positional = POSITIONAL_FIELDS.get(event_id, [])
        for i, (attr, value) in enumerate(data_items):
            key = attr or (positional[i] if i < len(positional) else f"Field{i}")
            fields[key] = value
        event = event_from_fields(fields)
        if event:
            events.append(event)
    return events


def _json_event(obj) -> Event | None:
    if not isinstance(obj, dict):
        return None
    fields = dict(obj)
    props = obj.get("Properties") or obj.get("properties")
    raw_id = pick(fields, "event_id")
    event_id = int(raw_id) if str(raw_id).strip().isdigit() else None
    if isinstance(props, list) and event_id in POSITIONAL_FIELDS:
        for name, prop in zip(POSITIONAL_FIELDS[event_id], props):
            value = prop.get("Value") if isinstance(prop, dict) else prop
            if value is not None and name not in fields:
                fields[name] = value
    return event_from_fields(fields)


def parse_json(text: str) -> list[Event]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # JSON Lines: one object per line.
        events = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                event = _json_event(json.loads(line))
                if event:
                    events.append(event)
        return events
    if isinstance(data, dict):
        for key in ("Events", "events", "value"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    return [e for e in (_json_event(o) for o in data) if e]


def parse_csv(text: str) -> list[Event]:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    events = []
    for row in reader:
        if not row or all(v is None or str(v).strip() == "" for v in row.values()):
            continue
        event = event_from_fields({k: v for k, v in row.items() if k})
        if event:
            events.append(event)
    return events


def detect_format(text: str, filename: str = "") -> str:
    ext = Path(filename).suffix.lower()
    if ext in (".xml", ".json", ".csv"):
        return ext[1:]
    head = text.lstrip()[:512]
    if head.startswith("<"):
        return "xml"
    if head.startswith(("{", "[")):
        return "json"
    return "csv"


def parse_text(text: str, filename: str = "") -> list[Event]:
    fmt = detect_format(text, filename)
    return {"xml": parse_xml, "json": parse_json, "csv": parse_csv}[fmt](text)


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def _event_key(event: Event) -> tuple:
    """Identity of an event for de-duplication across overlapping exports.

    Normalized the same way the report groups events (user and source
    case-insensitively, hostname without its domain suffix). The DC that
    logged the event is not part of the identity: the same event can
    show up in exports from two DCs. The timestamp is used as exported,
    so distinct events a fraction of a second apart stay distinct.
    """
    return (event.time, event.event_id, event.user.lower(),
            event.source_key, event.ip.strip().lower(),
            event.logon_type, event.substatus.lower())


def merge_event_exports(exports: list[list[Event]]) -> tuple[list[Event], int]:
    """Merge several exports without double-counting their overlap.

    Identical events inside one export can be legitimate (a burst of
    failed logons within the same second), so they are never collapsed
    within a file. Instead each export counts its copies of every
    event, and the merged result keeps the largest count seen in any
    single export, not the sum: overlapping exports describe the same
    reality. Returns the merged events and how many duplicate copies
    were removed.
    """
    max_counts: Counter = Counter()
    total = 0
    for export in exports:
        total += len(export)
        for key, count in Counter(_event_key(e) for e in export).items():
            if count > max_counts[key]:
                max_counts[key] = count
    merged: list[Event] = []
    kept: Counter = Counter()
    for export in exports:
        for event in export:
            key = _event_key(event)
            if kept[key] < max_counts[key]:
                merged.append(event)
                kept[key] += 1
    return merged, total - len(merged)


@dataclass
class SourceStats:
    source: str
    lockouts: int = 0
    failed: int = 0
    ips: Counter = field(default_factory=Counter)
    first: datetime | None = None
    last: datetime | None = None

    @property
    def total(self) -> int:
        return self.lockouts + self.failed


@dataclass
class UserStats:
    user: str
    lockouts: int = 0
    failed: int = 0
    sources: dict = field(default_factory=dict)  # source_key -> SourceStats
    first: datetime | None = None
    last: datetime | None = None

    def top_sources(self, limit: int) -> list[SourceStats]:
        return sorted(self.sources.values(),
                      key=lambda s: (s.lockouts, s.failed), reverse=True)[:limit]

    @property
    def likely_source(self) -> SourceStats | None:
        tops = self.top_sources(1)
        return tops[0] if tops else None


def _touch(obj, when: datetime | None) -> None:
    if when is None:
        return
    if obj.first is None or when < obj.first:
        obj.first = when
    if obj.last is None or when > obj.last:
        obj.last = when


def analyze(events: list[Event]) -> dict:
    """Group events by user/source, collecting every counter in one pass."""
    users: dict[str, UserStats] = {}
    timeline: Counter = Counter()
    logon_types: Counter = Counter()
    substatuses: Counter = Counter()
    computers: Counter = Counter()
    for event in sorted(events, key=lambda e: e.time or datetime.min.replace(tzinfo=timezone.utc)):
        key = event.user.lower()
        stats = users.setdefault(key, UserStats(user=event.user))
        _touch(stats, event.time)
        src = stats.sources.get(event.source_key)
        if src is None:
            src = stats.sources[event.source_key] = SourceStats(source=event.source)
        _touch(src, event.time)
        if event.ip and normalize_source(event.ip) != event.source_key:
            src.ips[event.ip] += 1
        if event.is_lockout:
            stats.lockouts += 1
            src.lockouts += 1
        else:
            stats.failed += 1
            src.failed += 1
            if event.logon_type:
                logon_types[event.logon_type] += 1
            if event.substatus:
                substatuses[event.substatus] += 1
        if event.time:
            bucket = event.time.replace(minute=0, second=0, microsecond=0)
            timeline[(bucket, event.event_id)] += 1
        if event.computer:
            computers[event.computer] += 1
    return {
        "users": users,
        "timeline": timeline,
        "logon_types": logon_types,
        "substatuses": substatuses,
        "computers": computers,
    }

def _source_key_wanted(value: str) -> str:
    if value.strip().lower() in ("unknown", "(unknown)", "-"):
        return "(unknown)"
    return normalize_source(value)


def _matches_source(event: Event, wanted: set[str]) -> bool:
    # Match the displayed source, but also the raw fields behind it: a
    # 4625 grouped under its workstation is still findable by its IP,
    # and a 4740 by its caller computer.
    candidates = {event.source_key}
    for value in (event.ip, event.caller, event.workstation):
        if value:
            candidates.add(normalize_source(value))
    return bool(candidates & wanted)


def filter_events(events: list[Event], user: str | None,
                  since: datetime | None, *,
                  until: datetime | None = None,
                  source: str | list[str] | None = None) -> list[Event]:
    out = events
    if user:
        wanted = clean_user(user).lower()
        out = [e for e in out if e.user.lower() == wanted]
    if since:
        out = [e for e in out if e.time is not None and e.time >= since]
    if until:
        out = [e for e in out if e.time is not None and e.time <= until]
    if source:
        values = [source] if isinstance(source, str) else list(source)
        wanted_keys = {_source_key_wanted(v) for v in values if v.strip()}
        if wanted_keys:
            out = [e for e in out if _matches_source(e, wanted_keys)]
    return out


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def fmt_time(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M") if dt else "-"


def render_text(events: list[Event], analysis: dict, top: int,
                duplicates_removed: int = 0) -> str:
    lines = []
    lockouts = sum(1 for e in events if e.is_lockout)
    failed = len(events) - lockouts
    times = [e.time for e in events if e.time]
    lines.append("lockoutsrc report")
    lines.append("=================")
    lines.append(f"Events analyzed : {len(events)} "
                 f"({lockouts} lockouts / 4740, {failed} failed logons / 4625)")
    if duplicates_removed:
        lines.append(f"{'Duplicates':<16}: {duplicates_removed} removed "
                     "(overlapping exports)")
    if times:
        lines.append(f"Time range      : {fmt_time(min(times))} .. "
                     f"{fmt_time(max(times))} UTC")
    if analysis["computers"]:
        dcs = ", ".join(f"{name} ({n})" for name, n in
                        analysis["computers"].most_common())
        lines.append(f"Logged by       : {dcs}")
    if not events:
        lines.append("")
        lines.append("No 4740/4625 events matched. Check the export covers the "
                     "lockout window and that auditing is on (see README).")
        return "\n".join(lines)

    users = sorted(analysis["users"].values(),
                   key=lambda u: (u.lockouts, u.failed), reverse=True)
    for stats in users:
        lines.append("")
        lines.append(f"User: {stats.user}  -  {stats.lockouts} lockout(s), "
                     f"{stats.failed} failed logon(s), "
                     f"{fmt_time(stats.first)} .. {fmt_time(stats.last)}")
        likely = stats.likely_source
        if likely:
            basis = (f"{likely.lockouts} lockout(s) from it"
                     if likely.lockouts else
                     f"{likely.failed} failed logon(s), no lockout event seen")
            lines.append(f"  Likely source: {likely.source} ({basis})")
        lines.append(f"  {'source':<28} {'lockouts':>8} {'failed':>7}  "
                     f"{'first':<16} {'last':<16} IPs seen")
        for src in stats.top_sources(top):
            ips = ", ".join(ip for ip, _ in src.ips.most_common(3)) or "-"
            lines.append(f"  {src.source[:28]:<28} {src.lockouts:>8} "
                         f"{src.failed:>7}  {fmt_time(src.first):<16} "
                         f"{fmt_time(src.last):<16} {ips}")

    if analysis["logon_types"]:
        lines.append("")
        lines.append("Failed logons by type:")
        for code, n in analysis["logon_types"].most_common():
            lines.append(f"  type {code:<3} {n:>5}  {LOGON_TYPES.get(code, '')}")
    if analysis["substatuses"]:
        lines.append("")
        lines.append("Failed logons by reason (SubStatus):")
        for code, n in analysis["substatuses"].most_common():
            lines.append(f"  {code:<12} {n:>5}  {SUBSTATUS.get(code, '')}")

    if analysis["timeline"]:
        lines.append("")
        lines.append("Timeline (per hour, UTC):")
        lines.append(f"  {'hour':<16} {'lockouts':>8} {'failed':>7}")
        hours = sorted({bucket for bucket, _ in analysis["timeline"]})
        for hour in hours:
            lines.append(
                f"  {fmt_time(hour):<16} "
                f"{analysis['timeline'].get((hour, LOCKOUT_ID), 0):>8} "
                f"{analysis['timeline'].get((hour, FAILED_LOGON_ID), 0):>7}")
    return "\n".join(lines)


def render_quiet(events: list[Event], analysis: dict,
                 duplicates_removed: int = 0) -> str:
    """Summary only: one header line, then one line per user."""
    lockouts = sum(1 for e in events if e.is_lockout)
    users = sorted(analysis["users"].values(),
                   key=lambda u: (u.lockouts, u.failed), reverse=True)
    header = (f"events={len(events)} lockouts={lockouts} "
              f"failed={len(events) - lockouts} users={len(users)}")
    if duplicates_removed:
        header += f" duplicates_removed={duplicates_removed}"
    lines = [header]
    for stats in users:
        likely = stats.likely_source
        lines.append(
            f"{stats.user} lockouts={stats.lockouts} failed={stats.failed} "
            f"likely_source={likely.source if likely else '-'}")
    return "\n".join(lines)


def render_json(events: list[Event], analysis: dict, top: int,
                duplicates_removed: int = 0) -> str:
    users = []
    for stats in sorted(analysis["users"].values(),
                        key=lambda u: (u.lockouts, u.failed), reverse=True):
        likely = stats.likely_source
        users.append({
            "user": stats.user,
            "lockouts": stats.lockouts,
            "failed_logons": stats.failed,
            "first_seen": stats.first.isoformat() if stats.first else None,
            "last_seen": stats.last.isoformat() if stats.last else None,
            "likely_source": likely.source if likely else None,
            "sources": [{
                "source": s.source,
                "lockouts": s.lockouts,
                "failed_logons": s.failed,
                "ips": [ip for ip, _ in s.ips.most_common()],
                "first_seen": s.first.isoformat() if s.first else None,
                "last_seen": s.last.isoformat() if s.last else None,
            } for s in stats.top_sources(top)],
        })
    hours = sorted({bucket for bucket, _ in analysis["timeline"]})
    report = {
        "events_analyzed": len(events),
        "duplicates_removed": duplicates_removed,
        "lockouts": sum(1 for e in events if e.is_lockout),
        "failed_logons": sum(1 for e in events if not e.is_lockout),
        "users": users,
        "logon_types": {code: {"count": n, "meaning": LOGON_TYPES.get(code, "")}
                        for code, n in analysis["logon_types"].most_common()},
        "substatuses": {code: {"count": n, "meaning": SUBSTATUS.get(code, "")}
                        for code, n in analysis["substatuses"].most_common()},
        "timeline_hourly": [{
            "hour": hour.isoformat(),
            "lockouts": analysis["timeline"].get((hour, LOCKOUT_ID), 0),
            "failed_logons": analysis["timeline"].get((hour, FAILED_LOGON_ID), 0),
        } for hour in hours],
    }
    return json.dumps(report, indent=2)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockoutsrc",
        description="Find the source of AD account lockouts from an export "
                    "of Security events 4740 (lockout) and 4625 (failed logon). "
                    "Input can be CSV, JSON or XML (wevtutil / Get-WinEvent).")
    parser.add_argument("files", nargs="+", metavar="FILE",
                        help="export file(s) to analyze; '-' reads stdin. "
                             "Overlapping exports are de-duplicated")
    parser.add_argument("--user", metavar="NAME",
                        help="only this account (DOMAIN\\name and name@domain work too)")
    parser.add_argument("--since", metavar="WHEN",
                        help="only events at/after WHEN: 2026-12-22, "
                             "2026-12-22T09:00, or relative 30m / 24h / 7d")
    parser.add_argument("--until", metavar="WHEN",
                        help="only events at/before WHEN (same forms as "
                             "--since; a bare date covers that whole day)")
    parser.add_argument("--source", metavar="NAME", action="append",
                        help="only events from this source: hostname "
                             "(WS-1042 or ws-1042.example.com), IP, or "
                             "'unknown'; repeat to match several sources")
    parser.add_argument("--top", type=int, default=10, metavar="N",
                        help="max sources listed per user (default 10)")
    parser.add_argument("--quiet", action="store_true",
                        help="summary only: one header line, one line per user")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="report format (default text)")
    parser.add_argument("--version", action="version",
                        version=f"lockoutsrc {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.top < 1:
        print("lockoutsrc: --top must be at least 1", file=sys.stderr)
        return 2
    if args.quiet and args.format == "json":
        print("lockoutsrc: --quiet cannot be combined with --format json",
              file=sys.stderr)
        return 2
    try:
        since = parse_since(args.since) if args.since else None
        until = parse_until(args.until) if args.until else None
    except ValueError as exc:
        print(f"lockoutsrc: {exc}", file=sys.stderr)
        return 2
    if since and until and since > until:
        print("lockoutsrc: --since is after --until, so the window is empty",
              file=sys.stderr)
        return 2

    # Keep each export separate until the merge: de-duplication counts
    # copies per export, so the file boundaries are the whole point.
    # Filtering each export first makes the removed-duplicates count
    # describe the report actually shown.
    exports: list[list[Event]] = []
    for name in args.files:
        try:
            raw = sys.stdin.buffer.read() if name == "-" else Path(name).read_bytes()
        except OSError as exc:
            print(f"lockoutsrc: cannot read {name}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2
        try:
            parsed = parse_text(decode_bytes(raw),
                                "" if name == "-" else name)
        except Exception as exc:  # malformed export: say so, don't traceback
            print(f"lockoutsrc: cannot parse {name}: {exc}", file=sys.stderr)
            return 2
        exports.append(filter_events(parsed, args.user, since,
                                     until=until, source=args.source))

    events, duplicates_removed = merge_event_exports(exports)
    analysis = analyze(events)
    if args.format == "json":
        print(render_json(events, analysis, args.top, duplicates_removed))
    elif args.quiet:
        print(render_quiet(events, analysis, duplicates_removed))
    else:
        print(render_text(events, analysis, args.top, duplicates_removed))
    return 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
