import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import lockoutsrc as ls

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name):
    path = FIXTURES / name
    return ls.parse_text(path.read_text(encoding="utf-8"), name)


class ParseFormatsTest(unittest.TestCase):
    def test_all_formats_parse_the_same_events(self):
        summaries = {}
        for name in ("events.xml", "events.json", "events.csv"):
            events = load(name)
            # 14 rows in the fixture, one is a 4624 success -> skipped.
            self.assertEqual(len(events), 13, name)
            self.assertEqual(sum(e.is_lockout for e in events), 3, name)
            summaries[name] = sorted(
                (e.time.isoformat(), e.event_id, e.user, e.source_key)
                for e in events)
        self.assertEqual(summaries["events.xml"], summaries["events.json"])
        self.assertEqual(summaries["events.xml"], summaries["events.csv"])

    def test_lockout_caller_computer(self):
        lockouts = [e for e in load("events.xml") if e.is_lockout]
        jdoe = [e for e in lockouts if e.user == "jdoe"]
        self.assertEqual(len(jdoe), 2)
        self.assertTrue(all(e.caller == "WS-1042" for e in jdoe))
        self.assertTrue(all(e.computer == "DC01.example.com" for e in lockouts))

    def test_failed_logon_fields(self):
        failed = [e for e in load("events.json")
                  if not e.is_lockout and e.user == "jdoe"]
        self.assertEqual(len(failed), 7)
        first = min(failed, key=lambda e: e.time)
        self.assertEqual(first.workstation, "WS-1042")
        self.assertEqual(first.ip, "192.0.2.44")
        self.assertEqual(first.logon_type, "3")
        self.assertEqual(first.substatus, "0xc000006a")

    def test_xml_without_data_names_uses_positional_schema(self):
        xml = """<Events><Event><System><EventID>4740</EventID>
        <TimeCreated SystemTime="2026-12-22T09:05:40.1234567Z"/>
        <Computer>DC01.example.com</Computer></System>
        <EventData><Data>jdoe</Data><Data>EXAMPLE</Data><Data>S-1-5-21-1</Data>
        <Data>S-1-5-18</Data><Data>DC01$</Data><Data>EXAMPLE</Data>
        <Data>0x3e7</Data><Data>WS-1042</Data></EventData></Event></Events>"""
        events = ls.parse_xml(xml)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "jdoe")
        self.assertEqual(events[0].caller, "WS-1042")
        self.assertEqual(events[0].time.hour, 9)

    def test_get_winevent_json_properties_array(self):
        # Raw `Get-WinEvent | ConvertTo-Json` shape: positional Properties.
        payload = json.dumps([{
            "Id": 4625,
            "TimeCreated": "/Date(1797932460000)/",
            "MachineName": "DC01.example.com",
            "Properties": [{"Value": v} for v in [
                "S-1-5-18", "DC01$", "EXAMPLE", "0x3e7", "S-1-5-21-1",
                "jdoe", "EXAMPLE", "0xc000006d", "%%2313", "0xc000006a",
                3, "NtLmSsp", "NTLM", "WS-1042", "-", "-", 0, "0x0", "-",
                "192.0.2.44", 0]],
        }])
        events = ls.parse_json(payload)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "jdoe")
        self.assertEqual(events[0].workstation, "WS-1042")
        self.assertEqual(events[0].ip, "192.0.2.44")
        self.assertEqual(events[0].logon_type, "3")
        self.assertIsNotNone(events[0].time)

    def test_numeric_substatus_normalized_to_hex(self):
        # 0xC000006A as the signed integer Get-WinEvent Properties return.
        payload = json.dumps([{"EventId": 4625, "User": "jdoe",
                               "Workstation": "WS-1042",
                               "SubStatus": -1073741718, "LogonType": 3}])
        event = ls.parse_json(payload)[0]
        self.assertEqual(event.substatus, "0xc000006a")
        self.assertEqual(ls.SUBSTATUS[event.substatus], "wrong password")

    def test_event_viewer_csv_message_only(self):
        csv_text = (
            "Level,Date and Time,Source,Event ID,Task Category,Description\n"
            'Information,12/22/2026 9:05:40 AM,Microsoft-Windows-Security-Auditing,4740,User Account Management,'
            '"A user account was locked out.\n\nSubject:\n\tAccount Name:\tDC01$\n\n'
            'Account That Was Locked Out:\n\tAccount Name:\tjdoe\n\n'
            'Additional Information:\n\tCaller Computer Name:\tWS-1042"\n')
        events = ls.parse_csv(csv_text)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "jdoe")  # not the DC machine account
        self.assertEqual(events[0].caller, "WS-1042")
        self.assertEqual(events[0].time.year, 2026)

    def test_semicolon_csv_and_utf16(self):
        text = ("TimeCreated;EventId;User;CallerComputer\n"
                "2026-12-22T09:05:40Z;4740;jdoe;WS-1042\n")
        events = ls.parse_text(ls.decode_bytes(text.encode("utf-16")), "x.csv")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].caller, "WS-1042")


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        self.events = load("events.xml")
        self.analysis = ls.analyze(self.events)

    def test_grouping_and_likely_source(self):
        jdoe = self.analysis["users"]["jdoe"]
        self.assertEqual((jdoe.lockouts, jdoe.failed), (2, 7))
        likely = jdoe.likely_source
        self.assertEqual(likely.source, "WS-1042")
        self.assertEqual((likely.lockouts, likely.failed), (2, 6))
        self.assertEqual(likely.ips["192.0.2.44"], 6)
        # The one-off typo on another machine stays a separate, minor source.
        self.assertEqual(jdoe.sources["WS-2077"].failed, 1)

    def test_ip_only_source(self):
        asmith = self.analysis["users"]["asmith"]
        self.assertEqual(asmith.sources["198.51.100.7"].failed, 3)
        self.assertEqual(asmith.sources["RAS-GW01"].lockouts, 1)

    def test_timeline_and_breakdowns(self):
        timeline = self.analysis["timeline"]
        hour9 = datetime(2026, 12, 22, 9, tzinfo=timezone.utc)
        self.assertEqual(timeline[(hour9, 4740)], 2)
        self.assertEqual(timeline[(hour9, 4625)], 6)
        self.assertEqual(self.analysis["logon_types"]["10"], 3)
        self.assertEqual(self.analysis["substatuses"]["0xc000006a"], 9)

    def test_hostname_variants_group_together(self):
        self.assertEqual(ls.normalize_source("ws-1042.example.com"), "WS-1042")
        self.assertEqual(ls.normalize_source("WS-1042"), "WS-1042")
        self.assertEqual(ls.normalize_source("-"), "(unknown)")


class FilterTest(unittest.TestCase):
    def setUp(self):
        self.events = load("events.csv")

    def test_user_filter_accepts_domain_forms(self):
        for form in ("jdoe", "EXAMPLE\\jdoe", "jdoe@example.com", "JDOE"):
            got = ls.filter_events(self.events, form, None)
            self.assertEqual(len(got), 9, form)
            self.assertTrue(all(e.user == "jdoe" for e in got))

    def test_since_filter(self):
        since = ls.parse_since("2026-12-22T11:00")
        got = ls.filter_events(self.events, None, since)
        self.assertEqual(len(got), 4)  # asmith only
        self.assertTrue(all(e.user == "asmith" for e in got))

    def test_relative_since(self):
        now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(ls.parse_since("24h", now),
                         datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(ls.parse_since("7d", now),
                         datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc))
        with self.assertRaises(ValueError):
            ls.parse_since("yesterday-ish")

    def test_until_filter_is_inclusive(self):
        until = ls.parse_until("2026-12-22T09:35:02")
        got = ls.filter_events(self.events, None, None, until=until)
        # jdoe up to and including the second lockout at 09:35:02.
        self.assertEqual(len(got), 8)
        self.assertTrue(all(e.user == "jdoe" for e in got))

    def test_until_bare_date_covers_the_whole_day(self):
        got = ls.filter_events(self.events, None, None,
                               until=ls.parse_until("2026-12-22"))
        self.assertEqual(len(got), 13)
        got = ls.filter_events(self.events, None, None,
                               until=ls.parse_until("2026-12-21"))
        self.assertEqual(got, [])

    def test_since_until_window(self):
        got = ls.filter_events(
            self.events, None,
            ls.parse_since("2026-12-22T10:00"),
            until=ls.parse_until("2026-12-22T11:10"))
        # jdoe's one-off typo at 10:12 plus asmith's four events.
        self.assertEqual(len(got), 5)
        self.assertEqual({e.user for e in got}, {"jdoe", "asmith"})

    def test_relative_until(self):
        now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(ls.parse_until("24h", now),
                         datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc))
        with self.assertRaises(ValueError) as ctx:
            ls.parse_until("tomorrow-ish")
        self.assertIn("--until", str(ctx.exception))

    def test_source_filter_hostname_variants(self):
        for form in ("WS-1042", "ws-1042", "ws-1042.example.com"):
            got = ls.filter_events(self.events, None, None, source=form)
            # 6 failed logons + 2 lockouts, all jdoe.
            self.assertEqual(len(got), 8, form)
            self.assertTrue(all(e.user == "jdoe" for e in got), form)

    def test_source_filter_by_ip(self):
        got = ls.filter_events(self.events, None, None, source="192.0.2.44")
        # The 4625s carry the IP; the 4740s only name the caller computer.
        self.assertEqual(len(got), 6)
        self.assertTrue(all(not e.is_lockout for e in got))

    def test_source_filter_multiple_sources(self):
        # Gateway lockout + the IP behind it, as in the README's VPN quirk.
        got = ls.filter_events(self.events, None, None,
                               source=["RAS-GW01", "198.51.100.7"])
        self.assertEqual(len(got), 4)
        self.assertTrue(all(e.user == "asmith" for e in got))

    def test_source_filter_no_match_and_unknown(self):
        self.assertEqual(
            ls.filter_events(self.events, None, None, source="WS-9999"), [])
        orphan = ls.Event(time=None, event_id=4625, user="jdoe",
                          source="(unknown)")
        got = ls.filter_events([orphan], None, None, source="unknown")
        self.assertEqual(got, [orphan])


class DeduplicationTest(unittest.TestCase):
    def failed(self, second=12, microsecond=0, **overrides):
        fields = dict(
            time=datetime(2026, 12, 22, 9, 1, second, microsecond,
                          tzinfo=timezone.utc),
            event_id=4625, user="jdoe", source="WS-1042",
            ip="192.0.2.44", workstation="WS-1042",
            computer="DC01.example.com", logon_type="3",
            substatus="0xc000006a")
        fields.update(overrides)
        return ls.Event(**fields)

    def test_same_event_in_overlapping_exports_counted_once(self):
        # The same event exported from two DCs: logging DC, hostname
        # form and user case differ, the event itself does not.
        from_dc01 = self.failed()
        from_dc02 = self.failed(user="JDOE", source="ws-1042.example.com",
                                workstation="ws-1042.example.com",
                                computer="DC02.example.com")
        merged, removed = ls.merge_event_exports([[from_dc01], [from_dc02]])
        self.assertEqual(merged, [from_dc01])
        self.assertEqual(removed, 1)

    def test_legitimate_duplicates_in_one_export_are_kept(self):
        # Two identical failed logons in the same second, in one file:
        # a real burst, not an overlap.
        merged, removed = ls.merge_event_exports(
            [[self.failed(), self.failed()]])
        self.assertEqual(len(merged), 2)
        self.assertEqual(removed, 0)

    def test_overlap_keeps_the_largest_per_export_count(self):
        # One export saw the burst twice, the overlapping one once:
        # the answer is two, not one (blind set) and not three (sum).
        merged, removed = ls.merge_event_exports(
            [[self.failed(), self.failed()], [self.failed()]])
        self.assertEqual(len(merged), 2)
        self.assertEqual(removed, 1)
        merged, removed = ls.merge_event_exports(
            [[self.failed()], [self.failed(), self.failed()]])
        self.assertEqual(len(merged), 2)
        self.assertEqual(removed, 1)

    def test_different_events_are_untouched(self):
        variants = [
            self.failed(second=13),                     # later
            self.failed(microsecond=500000),            # fraction later
            self.failed(user="asmith"),                 # other user
            self.failed(source="WS-2077", ip="192.0.2.91",
                        workstation="WS-2077"),         # other source
            self.failed(substatus="0xc0000234"),        # other reason
            self.failed(logon_type="10"),               # other logon type
            self.failed(event_id=4740, source="WS-1042", ip="",
                        workstation="", caller="WS-1042",
                        logon_type="", substatus=""),   # lockout, not 4625
        ]
        merged, removed = ls.merge_event_exports([[self.failed()], variants])
        self.assertEqual(len(merged), 1 + len(variants))
        self.assertEqual(removed, 0)

    def test_non_overlapping_exports_merge_fully(self):
        merged, removed = ls.merge_event_exports(
            [[self.failed(second=12)], [self.failed(second=40)]])
        self.assertEqual(len(merged), 2)
        self.assertEqual(removed, 0)


class CliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ls.main(argv)
        self.last_stderr = err.getvalue()
        return code, out.getvalue()

    def test_text_report(self):
        code, out = self.run_cli([str(FIXTURES / "events.xml"), "--user", "jdoe"])
        self.assertEqual(code, 0)
        self.assertIn("Likely source: WS-1042", out)
        self.assertNotIn("asmith", out)

    def test_same_export_twice_is_not_double_counted(self):
        fixture = str(FIXTURES / "events.csv")
        code, out = self.run_cli([fixture, fixture, "--user", "jdoe",
                                  "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["events_analyzed"], 9)
        self.assertEqual(report["lockouts"], 2)
        self.assertEqual(report["duplicates_removed"], 9)

    def test_duplicates_shown_only_when_removed(self):
        fixture = str(FIXTURES / "events.csv")
        code, out = self.run_cli([fixture, "--user", "jdoe"])
        self.assertEqual(code, 0)
        self.assertNotIn("Duplicates", out)
        code, out = self.run_cli([fixture, fixture, "--user", "jdoe"])
        self.assertEqual(code, 0)
        self.assertIn("Events analyzed : 9", out)
        self.assertIn("Duplicates      : 9 removed (overlapping exports)",
                      out)
        code, out = self.run_cli([fixture, fixture, "--user", "jdoe",
                                  "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[0],
                         "events=9 lockouts=2 failed=7 users=1 "
                         "duplicates_removed=9")

    def test_version_matches_pyproject(self):
        import re
        pyproject = (Path(__file__).resolve().parent.parent
                     / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'^version = "([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(declared)
        self.assertEqual(ls.__version__, declared.group(1))

    def test_json_report(self):
        code, out = self.run_cli([str(FIXTURES / "events.json"),
                                  "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["lockouts"], 3)
        self.assertEqual(report["failed_logons"], 10)
        jdoe = next(u for u in report["users"] if u["user"] == "jdoe")
        self.assertEqual(jdoe["likely_source"], "WS-1042")
        self.assertEqual(report["substatuses"]["0xc000006a"]["meaning"],
                         "wrong password")

    def test_missing_file_is_clean_error(self):
        code, _ = self.run_cli([str(FIXTURES / "nope.xml")])
        self.assertEqual(code, 2)

    def test_no_matches_still_reports(self):
        code, out = self.run_cli([str(FIXTURES / "events.csv"),
                                  "--user", "nobody"])
        self.assertEqual(code, 0)
        self.assertIn("No 4740/4625 events matched", out)

    def test_until_and_source_cli(self):
        code, out = self.run_cli([str(FIXTURES / "events.csv"),
                                  "--until", "2026-12-22T10:00Z",
                                  "--source", "ws-1042.example.com",
                                  "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["events_analyzed"], 8)
        self.assertEqual(report["lockouts"], 2)
        self.assertEqual([u["user"] for u in report["users"]], ["jdoe"])

    def test_repeated_source_cli(self):
        code, out = self.run_cli([str(FIXTURES / "events.csv"),
                                  "--source", "RAS-GW01",
                                  "--source", "198.51.100.7",
                                  "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["events_analyzed"], 4)
        self.assertEqual([u["user"] for u in report["users"]], ["asmith"])

    def test_invalid_until_is_clean_error(self):
        code, _ = self.run_cli([str(FIXTURES / "events.csv"),
                                "--until", "tomorrow-ish"])
        self.assertEqual(code, 2)
        self.assertIn("--until", self.last_stderr)

    def test_since_after_until_is_clean_error(self):
        code, _ = self.run_cli([str(FIXTURES / "events.csv"),
                                "--since", "2026-12-23",
                                "--until", "2026-12-22"])
        self.assertEqual(code, 2)
        self.assertIn("--since is after --until", self.last_stderr)


class QuietAndLookupTests(unittest.TestCase):
    def test_render_quiet(self):
        events = load("events.csv")
        jdoe = ls.filter_events(events, "jdoe", None)
        text = ls.render_quiet(jdoe, ls.analyze(jdoe))
        self.assertEqual(text.splitlines(), [
            "events=9 lockouts=2 failed=7 users=1",
            "jdoe lockouts=2 failed=7 likely_source=WS-1042",
        ])

    def test_top_and_quiet_json_validation(self):
        for argv in (["--top", "0"], ["--top", "-1"],
                     ["--quiet", "--format", "json"]):
            code = ls.main([str(FIXTURES / "events.csv")] + argv)
            self.assertEqual(code, 2, argv)

    def test_naive_time_is_local_not_utc(self):
        # Regression: naive export timestamps were treated as UTC,
        # shifting reports by the local offset.
        import os, time
        if not hasattr(time, "tzset"):
            self.skipTest("tzset unavailable")
        old = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Bucharest"
        time.tzset()
        try:
            parsed = ls.parse_time("2026-12-22 09:01:12")
        finally:
            if old is None:
                del os.environ["TZ"]
            else:
                os.environ["TZ"] = old
            time.tzset()
        # Bucharest is UTC+2 in December: 09:01 local = 07:01 UTC.
        self.assertEqual(parsed.hour, 7)

    def test_render_quiet_empty(self):
        self.assertEqual(ls.render_quiet([], ls.analyze([])),
                         "events=0 lockouts=0 failed=0 users=0")

    def test_pick_aliases_unchanged(self):
        fields = {"Event ID": "4740", "Target UserName": "jdoe",
                  "Caller Computer Name": "WS-1042", "IpAddress": "-"}
        self.assertEqual(ls.pick(fields, "event_id"), "4740")
        self.assertEqual(ls.pick(fields, "user"), "jdoe")
        self.assertEqual(ls.pick(fields, "caller"), "WS-1042")
        self.assertEqual(ls.pick(fields, "ip"), "")  # "-" means absent
        event = ls.event_from_fields(fields)
        self.assertEqual((event.user, event.source), ("jdoe", "WS-1042"))


if __name__ == "__main__":
    unittest.main()
