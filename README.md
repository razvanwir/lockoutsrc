# lockoutsrc

> An AD account keeps locking out. Find which machine, service or IP is doing it.

Python 3.10+, MIT license.

`lockoutsrc` reads an export of Windows Security events — **4740** (account
locked out, includes the caller computer) and **4625** (failed logon,
includes workstation name and source IP) — and groups them by user and
source: lockout count, failed logons, first/last seen, IPs, an hourly
timeline, and breakdowns by logon type and failure reason. The source
with the lockouts on it is the machine to go fix (stale mapped drive,
service running with an old password, phone with cached credentials,
scheduled task, RDP brute force, ...).

Input can be CSV, JSON or XML, so whatever export route you already use
works. Standard library only, no dependencies, runs on Windows and Linux.

## Install

```bash
pipx install git+https://github.com/razvanwir/lockoutsrc.git
lockoutsrc events.xml --user jdoe
```

Or from a clone (on Windows use `py` instead of `python3`):

```bash
git clone https://github.com/razvanwir/lockoutsrc.git
cd lockoutsrc
python3 lockoutsrc.py events.xml --user jdoe
```

## Step 1: export the events from a domain controller

Two facts that save time:

- Event **4740 is only logged on the DC holding the PDC emulator role**.
  Export from that DC, or you will see failed logons but no lockouts.
- Event **4625 is logged on the DC that processed the logon**, so for a
  complete picture export from every DC and pass all files at once:
  `lockoutsrc dc01.xml dc02.xml --user jdoe`.

Auditing must be on: in Advanced Audit Policy, enable failure auditing
for **Logon** (4625) and success auditing for **User Account Management**
(4740). It usually already is on DCs.

### Option A: wevtutil (XML, built into Windows)

Run on the DC (elevated prompt), last 24 hours:

```bat
wevtutil qe Security "/q:*[System[(EventID=4740 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:xml > events.xml
```

`86400000` is 24 hours in milliseconds; use `604800000` for 7 days, or
drop the `and TimeCreated[...]` part to export everything still in the
log. From another machine add `/r:DC01.example.com` (and `/u:` + `/p:` if
your current credentials are not enough).

### Option B: PowerShell Get-WinEvent (CSV or JSON)

Run on the DC, or add `-ComputerName DC01.example.com` to query remotely:

```powershell
$since = (Get-Date).AddDays(-1)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740,4625; StartTime=$since} |
  Select-Object TimeCreated, Id, MachineName,
    @{n='User';e={ if ($_.Id -eq 4740) { $_.Properties[0].Value } else { $_.Properties[5].Value } }},
    @{n='CallerComputer';e={ if ($_.Id -eq 4740) { $_.Properties[7].Value } }},
    @{n='Workstation';e={ if ($_.Id -eq 4625) { $_.Properties[13].Value } }},
    @{n='IpAddress';e={ if ($_.Id -eq 4625) { $_.Properties[19].Value } }},
    @{n='LogonType';e={ if ($_.Id -eq 4625) { $_.Properties[10].Value } }},
    @{n='SubStatus';e={ if ($_.Id -eq 4625) { $v = $_.Properties[9].Value; if ($v -is [int] -or $v -is [long]) { '0x{0:x}' -f $v } else { $v } } }} |
  Export-Csv events.csv -NoTypeInformation
```

For JSON, replace the last line with
`ConvertTo-Json | Out-File events.json -Encoding utf8`.

Raw exports also work without the `Select-Object` shaping:
`Get-WinEvent ... | ConvertTo-Json` (positional `Properties` are mapped
using the known 4740/4625 schemas) and Event Viewer's
*Save Selected Events* / custom-view CSV export (fields are pulled out of
the rendered message text).

> Exports contain usernames, hostnames and IPs. Treat the file as
> internal data; don't paste it into public tickets or chats.

## Step 2: run lockoutsrc

```bash
lockoutsrc events.xml                    # full report, all users
lockoutsrc events.csv --user jdoe        # one account (EXAMPLE\jdoe works too)
lockoutsrc dc01.xml dc02.xml --since 24h # several DCs, last 24 hours
lockoutsrc events.json --since 2026-12-22T09:00
lockoutsrc events.xml --since 2026-12-22T09:00 --until 2026-12-22T10:00
lockoutsrc events.xml --source WS-1042   # one machine (FQDN works too)
lockoutsrc events.xml --source RAS-GW01 --source 198.51.100.7
lockoutsrc events.xml --format json      # machine-readable report
lockoutsrc events.xml --quiet            # summary only, one line per user
lockoutsrc events.xml --top 5            # at most 5 sources per user
cat events.xml | lockoutsrc -            # stdin
```

Overlapping exports do not double-count. When several files are passed,
an event that appears in more than one of them — the same export passed
twice, two exports with overlapping time ranges, or the same event
exported from two DCs — is counted once, and the report says how many
duplicate copies were removed. Identical events inside a single export
are kept as they are: a burst of failed logons within the same second
is real. Matching uses the timestamp, user, source, IP, logon type and
SubStatus, so the same event exported in shapes that carry different
timestamp precision or missing fields may not be recognized as a
duplicate.

`--since` accepts an ISO date/datetime (`2026-12-22`, `2026-12-22T09:00`)
or a relative span (`30m`, `24h`, `7d`, `2w`). `--until` is its inclusive
upper-bound pair and takes the same forms, so `--since 7d --until 24h` is
the window from a week ago up to a day ago; a bare `--until 2026-12-22`
covers that whole day. Times in the report are UTC. Timestamps in the
export that carry no timezone (Event Viewer CSV, `Get-WinEvent`
`TimeCreated`) are local wall-clock time on the DC; lockoutsrc reads
them in this machine's local timezone and converts to UTC, so run it
in the same timezone as the DC (or export XML, which is UTC) if the
absolute times matter.

`--source` keeps only events from one source: a hostname (`WS-1042`,
`ws-1042.example.com` — case and domain suffix don't matter), an IP, or
`unknown` for events with no source at all. Repeat it to match several
sources at once. Note that 4740 lockouts name the caller computer but
carry no IP, so filtering by IP alone shows the failed logons leading up
to a lockout, not the lockout itself — add the hostname as a second
`--source` to see both.

`--quiet` is the short version for a ticket or a chat message: a
header line plus one line per user with the likely source.

```text
$ lockoutsrc tests/fixtures/events.csv --user jdoe --quiet
events=9 lockouts=2 failed=7 users=1
jdoe lockouts=2 failed=7 likely_source=WS-1042
```

Example (from the fictional fixture in `tests/fixtures/`):

```text
$ lockoutsrc tests/fixtures/events.csv --user jdoe
lockoutsrc report
=================
Events analyzed : 9 (2 lockouts / 4740, 7 failed logons / 4625)
Time range      : 2026-12-22 09:01 .. 2026-12-22 10:12 UTC
Logged by       : DC01.example.com (9)

User: jdoe  -  2 lockout(s), 7 failed logon(s), 2026-12-22 09:01 .. 2026-12-22 10:12
  Likely source: WS-1042 (2 lockout(s) from it)
  source                       lockouts  failed  first            last             IPs seen
  WS-1042                             2       6  2026-12-22 09:01  2026-12-22 09:35 192.0.2.44
  WS-2077                             0       1  2026-12-22 10:12  2026-12-22 10:12 192.0.2.91
```

Reading it: WS-1042 caused both lockouts after a run of failed logons —
that is where the stale credential lives. The single failure from WS-2077
is probably the user typing the password wrong once. The full report also
breaks failed logons down by type (3 = network/SMB, 4 = scheduled task,
5 = service, 10 = RDP) and by SubStatus reason (`0xc000006a` = wrong
password, `0xc0000234` = already locked), plus an hourly timeline.

One quirk to know: for VPN/RAS or RADIUS logons, the 4740 caller computer
is often the gateway (e.g. `RAS-GW01`) while the 4625s carry the real
source IP, so they show as two sources for the same user. Correlate them
by time — failures from the IP right before a lockout from the gateway
are the same incident. `--source RAS-GW01 --source 198.51.100.7` puts
both halves in one report.

## Supported input shapes

| Format | Produced by |
|--------|-------------|
| XML | `wevtutil qe Security ... /f:xml` (named or positional `<Data>`, UTF-8 or UTF-16) |
| CSV | `Export-Csv` with the columns above, or Event Viewer CSV export (message parsed); `,` `;` and tab delimiters |
| JSON | `ConvertTo-Json` of the shaped objects, raw `Get-WinEvent` objects with `Properties`, or JSON Lines |

Events other than 4740/4625 in the export are ignored, so exporting a
broader query is fine.

## Limits and known issues

- **Same username, different domains merge.** Grouping is by bare
  account name (`jdoe`), so `EXAMPLE\jdoe` and `OTHER\jdoe` in one
  export land in a single user section. Known issue, not fixed yet;
  filter the export per domain if that matters.
- The rendered-message parsing (Event Viewer CSV) matches English
  field labels (`Account Name:`, `Caller Computer Name:`, ...). On a
  localized Windows, prefer the XML or shaped CSV/JSON export,
  which carry field names instead of message text.
- Hostnames are grouped by short name, so `WS-1042` in two different
  DNS domains would also merge into one source.
- The whole export is read into memory. Fine for DC exports of
  4740/4625; do not point it at a multi-GB full Security log.
- Not yet tested against an export from a live domain controller;
  the fixtures are fictional and the parsers are checked against
  each other across CSV/JSON/XML.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Fixtures in `tests/fixtures/` are fictional (`jdoe`, `asmith`,
`example.com`, TEST-NET IPs) and identical across CSV/JSON/XML so the
three parsers are checked against each other.

## License

MIT
