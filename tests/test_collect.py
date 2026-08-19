"""Tests for the collector, including a full round trip.

The round trip matters more than the unit tests: it renders the sample tenant
back out as the CSV and JSON a real export produces, feeds that through
collect, and checks the analyser reaches the same conclusions. That is the only
thing that actually proves the parsers match the shapes they claim to parse.
"""

from __future__ import annotations

import csv
import json
from datetime import date, timedelta
from pathlib import Path

import pytest

import support
from tokenledger import collect, ingest
from tokenledger.scopes import taxonomy
from tokenledger.signals import assess_all

AS_OF = date(2026, 8, 18)
FIXTURES = support.sample_tenant()


# ---------------------------------------------------------------- GAM CSV

def test_gam_space_separated_scopes(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("User,clientId,displayText,scopes\n"
                 "a@x.com,cid1,App One,openid email profile\n", encoding="utf-8")
    rows = collect.read_gam_tokens(p)
    assert rows[0]["scopes"] == ["openid", "email", "profile"]
    assert rows[0]["userEmail"] == "a@x.com"


def test_gam_indexed_scope_columns(tmp_path):
    """Older GAM versions emit scopes.0, scopes.1 instead of one column."""
    p = tmp_path / "t.csv"
    p.write_text("User,clientId,displayText,scopes.0,scopes.1\n"
                 "a@x.com,cid1,App One,openid,email\n", encoding="utf-8")
    assert collect.read_gam_tokens(p)[0]["scopes"] == ["openid", "email"]


def test_gam_rows_without_a_client_id_are_skipped(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("User,clientId,displayText,scopes\n"
                 "a@x.com,,App One,openid\n"
                 "b@x.com,cid1,App One,openid\n", encoding="utf-8")
    assert len(collect.read_gam_tokens(p)) == 1


# ---------------------------------------------------------------- manual

def test_short_scope_names_expand():
    assert collect.expand_scope("drive.readonly") == \
        "https://www.googleapis.com/auth/drive.readonly"
    assert collect.expand_scope("okta.users.manage") == "okta.users.manage"


def test_unresolvable_scope_passes_through_untouched():
    """Better an unclassified scope in the report than a wrong guess."""
    assert collect.expand_scope("something.invented") == "something.invented"


def test_manual_csv_ignores_leading_comments(tmp_path):
    p = tmp_path / "mine.csv"
    p.write_text("# instructions\n# more instructions\n"
                 "app,scopes,last_used\n"
                 "My Notes App,drive.file calendar.readonly,2026-08-01\n",
                 encoding="utf-8")
    rows = collect.read_manual(p, "me@example.invalid")
    assert len(rows) == 1
    assert rows[0]["displayText"] == "My Notes App"
    assert "https://www.googleapis.com/auth/drive.file" in rows[0]["scopes"]


def test_manual_rows_get_a_stable_synthetic_client_id(tmp_path):
    p = tmp_path / "mine.csv"
    p.write_text("app,scopes\nOld PDF Converter,drive\n", encoding="utf-8")
    assert collect.read_manual(p, "me@x.com")[0]["clientId"] == "old-pdf-converter.manual"


def test_manual_end_to_end(tmp_path):
    src = tmp_path / "mine.csv"
    src.write_text("app,scopes,last_used,publisher,publisher_domain,verified\n"
                   "Old PDF Converter,drive,2024-03-11,PDF Tools,pdftools.example,false\n"
                   "Notes,drive.file,2026-08-15,Notes Inc,notes.example,true\n",
                   encoding="utf-8")
    out = tmp_path / "export"
    collect.main(["--manual", str(src), "--user", "me@example.invalid",
                  "--as-of", AS_OF.isoformat(), "--out", str(out)])

    items = assess_all(ingest.load_tenant(out), AS_OF)
    by_name = {a.grant.app_name: a for a in items}
    assert len(items) == 2
    assert by_name["Old PDF Converter"].max_tier == 5
    assert "dormant" in by_name["Old PDF Converter"].flags
    assert "active-use" in by_name["Notes"].flags
    # Publisher columns supplied inline must survive rather than be overwritten.
    assert by_name["Notes"].grant.verified_publisher


def test_manual_scores_below_a_matching_unverified_app(tmp_path):
    src = tmp_path / "mine.csv"
    src.write_text("app,scopes,last_used,publisher,publisher_domain,verified\n"
                   "A,drive,2026-08-15,V,v.example,true\n"
                   "B,drive,2026-08-15,V,v.example,false\n", encoding="utf-8")
    out = tmp_path / "export"
    collect.main(["--manual", str(src), "--user", "me@x.com",
                  "--as-of", AS_OF.isoformat(), "--out", str(out)])
    scores = {a.grant.app_name: a.score for a in assess_all(ingest.load_tenant(out), AS_OF)}
    assert scores["A"] < scores["B"]


# ---------------------------------------------------------------- reports

def _event(when: str, name: str, client_id: str, actor: str) -> dict:
    return {
        "id": {"time": when, "applicationName": "token"},
        "actor": {"email": actor},
        "events": [{"name": name, "parameters": [{"name": "client_id", "value": client_id}]}],
    }


def test_consent_is_not_use(tmp_path):
    """An authorize event two years ago is not evidence anyone uses the app."""
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"items": [
        _event("2024-05-02T10:00:00Z", "authorize", "cid1", "a@x.com"),
    ]}), encoding="utf-8")
    assert collect.read_google_reports(p, AS_OF)["cid1"]["last_used"] is None


def test_last_used_takes_the_most_recent_use(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"items": [
        _event("2026-01-04T10:00:00Z", "activity", "cid1", "a@x.com"),
        _event("2026-08-14T10:00:00Z", "activity", "cid1", "b@x.com"),
    ]}), encoding="utf-8")
    assert collect.read_google_reports(p, AS_OF)["cid1"]["last_used"] == "2026-08-14"


def test_active_users_counts_distinct_actors_in_window(tmp_path):
    recent = (AS_OF - timedelta(days=5)).isoformat() + "T10:00:00Z"
    old = (AS_OF - timedelta(days=200)).isoformat() + "T10:00:00Z"
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"items": [
        _event(recent, "activity", "cid1", "a@x.com"),
        _event(recent, "activity", "cid1", "a@x.com"),
        _event(recent, "activity", "cid1", "b@x.com"),
        _event(old, "activity", "cid1", "c@x.com"),
    ]}), encoding="utf-8")
    assert collect.read_google_reports(p, AS_OF)["cid1"]["active_users_30d"] == 2


# ---------------------------------------------------------------- admins

def test_admins_from_plain_list(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("Admin@X.com\nb@x.com\n", encoding="utf-8")
    assert collect.read_admins(p) == ["admin@x.com", "b@x.com"]


def test_admins_from_gam_csv(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("primaryEmail,role\nadmin@x.com,SUPER_ADMIN\n", encoding="utf-8")
    assert collect.read_admins(p) == ["admin@x.com"]


# ---------------------------------------------------------------- round trip

@pytest.fixture
def exported(tmp_path):
    """Render the sample tenant back out as real export files."""
    src = json.loads((FIXTURES / "google_tokens.json").read_text(encoding="utf-8"))
    usage = json.loads((FIXTURES / "usage.json").read_text(encoding="utf-8"))

    tokens = tmp_path / "tokens.csv"
    with open(tokens, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["User", "clientId", "displayText", "scopes"])
        for row in src["items"]:
            w.writerow([row["userEmail"], row["clientId"], row["displayText"],
                        " ".join(row["scopes"])])

    publishers = tmp_path / "publishers.csv"
    with open(publishers, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["client_id", "publisher", "publisher_domain", "verified", "internal"])
        seen = set()
        for row in src["items"]:
            if row["clientId"] in seen:
                continue
            seen.add(row["clientId"])
            w.writerow([row["clientId"], row["publisher"], row["publisherDomain"],
                        str(row["verifiedPublisher"]).lower(), str(row["internal"]).lower()])

    items = [_event(seen_info["last_used"] + "T10:00:00Z", "activity", client_id,
                    "someone@altofoods.com")
             for client_id, seen_info in usage.items() if seen_info["last_used"]]
    reports = tmp_path / "reports.json"
    reports.write_text(json.dumps({"items": items}), encoding="utf-8")

    return tmp_path, tokens, publishers, reports


def test_round_trip_preserves_apps_and_scopes(exported):
    tmp_path, tokens, publishers, reports = exported
    out = tmp_path / "export"
    collect.main(["--gam-tokens", str(tokens), "--publishers", str(publishers),
                  "--reports", str(reports), "--as-of", AS_OF.isoformat(),
                  "--out", str(out)])

    collected = ingest.load_tenant(out)
    original = [g for g in ingest.load_tenant(FIXTURES) if g.provider == "google"]

    assert len(collected) == len(original)
    by_id = {g.app_id: g for g in collected}
    for g in original:
        assert set(by_id[g.app_id].scopes) == set(g.scopes)
        assert by_id[g.app_id].user_count == g.user_count


def test_round_trip_without_a_catalogue_flags_everything_unapproved(exported):
    """The collector's warnings are load-bearing: this is what a bare run costs."""
    tmp_path, tokens, publishers, reports = exported
    out = tmp_path / "export2"
    collect.main(["--gam-tokens", str(tokens), "--publishers", str(publishers),
                  "--reports", str(reports), "--as-of", AS_OF.isoformat(),
                  "--out", str(out)])
    for a in assess_all(ingest.load_tenant(out), AS_OF):
        assert "unapproved" in a.flags


def test_collect_requires_a_grant_source(tmp_path):
    with pytest.raises(SystemExit):
        collect.main(["--out", str(tmp_path / "x")])


# --------------------------------------------------- Admin console export

CONSOLE_HEADER = "Date,Event Name,User,Application Name,Client Id,Scopes\n"


def _console(tmp_path, *rows) -> Path:
    p = tmp_path / "oauth-log.csv"
    p.write_text(CONSOLE_HEADER + "".join(r + "\n" for r in rows), encoding="utf-8")
    return p


def test_console_export_builds_grants_and_usage(tmp_path):
    path = _console(
        tmp_path,
        "2025-04-02,Authorize,A@X.com,Notes App,cid-notes,drive.file",
        "2026-08-14,Activity,a@x.com,Notes App,cid-notes,drive.file",
        "2024-01-09,Authorize,b@x.com,Old Converter,cid-old,https://www.googleapis.com/auth/drive",
    )
    items, usage = collect.read_admin_console_csv(path, AS_OF)

    assert {i["clientId"] for i in items} == {"cid-notes", "cid-old"}
    assert usage["cid-notes"]["last_used"] == "2026-08-14"
    assert usage["cid-notes"]["active_users_30d"] == 1
    # Authorize alone is consent, not use.
    assert usage["cid-old"]["last_used"] is None


def test_console_export_unions_scopes_across_rows(tmp_path):
    path = _console(
        tmp_path,
        "2026-01-02,Authorize,a@x.com,App,cid,drive.file",
        "2026-01-03,Authorize,b@x.com,App,cid,calendar.readonly gmail.send",
    )
    items, _ = collect.read_admin_console_csv(path, AS_OF)
    assert set(items[0]["scopes"]) == {"drive.file", "calendar.readonly", "gmail.send"}
    assert len(items) == 2, "one row per consenting user"


def test_console_export_drops_users_who_already_revoked(tmp_path):
    """A revoked token is gone. Reporting it would be a phantom row."""
    path = _console(
        tmp_path,
        "2026-01-02,Authorize,a@x.com,App,cid,drive",
        "2026-01-02,Authorize,b@x.com,App,cid,drive",
        "2026-05-05,Revoke,b@x.com,App,cid,drive",
    )
    items, _ = collect.read_admin_console_csv(path, AS_OF)
    assert {i["userEmail"] for i in items} == {"a@x.com"}


def test_console_export_drops_an_app_nobody_holds_any_more(tmp_path):
    path = _console(
        tmp_path,
        "2026-01-02,Authorize,a@x.com,App,cid,drive",
        "2026-05-05,Revoke,a@x.com,App,cid,drive",
    )
    items, usage = collect.read_admin_console_csv(path, AS_OF)
    assert items == [] and usage == {}


@pytest.mark.parametrize("stamp", [
    "2026-08-14", "14/08/2026", "2026-08-14T09:14:02Z", "2026-08-14 09:14:02",
])
def test_console_export_accepts_the_date_shapes_the_console_emits(tmp_path, stamp):
    path = _console(tmp_path, f"{stamp},Activity,a@x.com,App,cid,drive.file")
    _, usage = collect.read_admin_console_csv(path, AS_OF)
    assert usage["cid"]["last_used"] == "2026-08-14"


def test_console_export_matches_columns_by_meaning_not_exact_header(tmp_path):
    """Header wording drifts between console versions and locales."""
    p = tmp_path / "log.csv"
    p.write_text("Timestamp,Event,Actor email,Application,Client ID,Scope\n"
                 "2026-08-14,Activity,a@x.com,App,cid,drive.file\n", encoding="utf-8")
    items, usage = collect.read_admin_console_csv(p, AS_OF)
    assert items[0]["clientId"] == "cid"
    assert usage["cid"]["last_used"] == "2026-08-14"


def test_the_wrong_csv_says_what_was_expected(tmp_path):
    p = tmp_path / "wrong.csv"
    p.write_text("name,quantity\nwidget,3\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        collect.read_admin_console_csv(p, AS_OF)
    assert "OAuth log events" in str(exc.value)


def test_console_export_end_to_end(tmp_path):
    path = _console(
        tmp_path,
        "2024-01-09,Authorize,b@x.com,Old Converter,cid-old,https://www.googleapis.com/auth/drive",
        "2024-02-01,Activity,b@x.com,Old Converter,cid-old,https://www.googleapis.com/auth/drive",
        "2026-08-14,Activity,a@x.com,Notes App,cid-notes,https://www.googleapis.com/auth/drive.file",
    )
    out = tmp_path / "tenant"
    collect.main(["--admin-csv", str(path), "--as-of", AS_OF.isoformat(), "--out", str(out)])

    items = assess_all(ingest.load_tenant(out), AS_OF)
    worst = items[0]
    assert worst.grant.app_name == "Old Converter"
    assert "dormant" in worst.flags
    assert worst.max_tier == 5


# ------------------------------------------------------- hand-entry template

def test_every_cheatsheet_scope_is_in_the_taxonomy():
    """A cheat sheet naming an unknown scope is worse than none: it would
    produce an unclassified row and no explanation of why."""
    known = taxonomy().known_scopes
    for phrase, short in collect.CHEATSHEET:
        assert collect.expand_scope(short) in known, f"{short!r} (for {phrase!r})"


def test_the_template_it_writes_is_a_valid_input_file(tmp_path):
    path = tmp_path / "blank.csv"
    collect.write_manual_template(path)
    rows = collect.read_manual(path, "me@x.com")
    assert len(rows) == 2 and all(r["scopes"] for r in rows)


# ------------------------------------- localised dates and retention window

@pytest.mark.parametrize("stamp,expected", [
    ("Aug 14, 2026, 9:14:02 AM GMT+2", "2026-08-14"),   # US console default
    ("August 14, 2026", "2026-08-14"),
    ("14 Aug 2026, 09:14 CET", "2026-08-14"),           # en-GB
    ("2026-08-14T09:14:02.000Z", "2026-08-14"),
    ("2026-08-14 09:14:02", "2026-08-14"),
    ("14/08/2026", "2026-08-14"),                       # unambiguous, day first
    ("08/14/2026", "2026-08-14"),                       # unambiguous, month first
    ("08/09/2026", "2026-08-09"),                       # ambiguous -> US order
])
def test_localised_timestamps_parse(stamp, expected):
    """A date that fails to parse is worse than one that is missing: the
    application silently reports as never used."""
    assert collect._loose_date(stamp).isoformat() == expected


@pytest.mark.parametrize("junk", ["", "   ", "n/a", "Aug 2026", "99/99/2026"])
def test_unparseable_timestamps_return_none_rather_than_guessing(junk):
    assert collect._loose_date(junk) is None


def test_a_localised_export_yields_usage_not_silence(tmp_path):
    """The regression that started this: month-name timestamps parsed to None,
    so every application in the tenant read as never-used."""
    p = tmp_path / "log.csv"
    p.write_text(
        'Date,Event,User,Application Name,Client ID,Scope\n'
        '"Aug 14, 2026, 9:14:02 AM GMT+2",Activity,a@x.com,Notes,cid,drive.readonly\n'
        '"Mar 03, 2026, 11:20:00 AM GMT+1",Authorize,a@x.com,Notes,cid,drive.readonly\n',
        encoding="utf-8")
    _, usage = collect.read_admin_console_csv(p, AS_OF)
    assert usage["cid"]["last_used"] == "2026-08-14"
    assert usage["cid"]["first_seen"] == "2026-03-03"


def test_a_revoke_is_only_honoured_once_its_date_parses(tmp_path):
    """Same regression, second symptom: rows with unreadable dates were skipped
    before the revoke could be recorded, so revoked users stayed in the ledger."""
    p = tmp_path / "log.csv"
    p.write_text(
        'Date,Event,User,Application Name,Client ID,Scope\n'
        '"Feb 27, 2026, 8:45:13 AM GMT+1",Authorize,gone@x.com,App,cid,drive\n'
        '"Jul 01, 2026, 2:30:00 PM GMT+2",Revoke,gone@x.com,App,cid,\n'
        '"Feb 27, 2026, 8:45:13 AM GMT+1",Authorize,stays@x.com,App,cid,drive\n',
        encoding="utf-8")
    items, _ = collect.read_admin_console_csv(p, AS_OF)
    assert {i["userEmail"] for i in items} == {"stays@x.com"}


def test_console_window_reports_the_span_covered(tmp_path):
    p = _console(
        tmp_path,
        "2026-02-27,Authorize,a@x.com,App,cid,drive",
        "2026-08-14,Activity,a@x.com,App,cid,drive",
    )
    first, last = collect.console_window(p)
    assert (first.isoformat(), last.isoformat()) == ("2026-02-27", "2026-08-14")


def test_console_window_is_empty_when_there_are_no_dates(tmp_path):
    p = tmp_path / "log.csv"
    p.write_text("User,Client ID,Scope\na@x.com,cid,drive\n", encoding="utf-8")
    assert collect.console_window(p) == (None, None)


def test_a_short_window_is_called_out(tmp_path, capsys):
    """A 60-day export cannot support a 180-day dormancy claim."""
    p = _console(
        tmp_path,
        "2026-06-20,Authorize,a@x.com,App,cid,drive",
        "2026-08-14,Activity,a@x.com,App,cid,drive",
    )
    collect.main(["--admin-csv", str(p), "--as-of", AS_OF.isoformat(),
                  "--out", str(tmp_path / "t")])
    assert "shorter than the 180-day dormancy threshold" in capsys.readouterr().err


# ---------------------------------------------------------------- --inspect

def test_inspect_names_the_columns_it_matched(tmp_path, capsys):
    p = _console(tmp_path, "2026-08-14,Activity,a@x.com,App,cid,drive.file")
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    out = capsys.readouterr().out
    assert "Client Id" in out and "user" in out
    assert "1 of 1 parsed" in out


def test_inspect_lists_columns_it_ignored(tmp_path, capsys):
    p = tmp_path / "log.csv"
    p.write_text("Date,Event,User,Application Name,Client ID,Scope,Serial Number\n"
                 "2026-08-14,Activity,a@x.com,App,cid,drive,ABC123\n",
                 encoding="utf-8")
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    assert "IGNORED COLUMNS: Serial Number" in capsys.readouterr().out


def test_inspect_explains_a_missing_client_id_column(tmp_path, capsys):
    """The likeliest real-world mistake: exporting without the column shown."""
    p = tmp_path / "log.csv"
    p.write_text("Date,Event,User,Application Name\n"
                 "2026-08-14,Activity,a@x.com,App\n", encoding="utf-8")
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    out = capsys.readouterr().out
    assert "cannot be used" in out
    assert "displayed columns" in out


def test_inspect_flags_unreadable_timestamps(tmp_path, capsys):
    p = _console(tmp_path, "the fourteenth of August,Activity,a@x.com,App,cid,drive")
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    out = capsys.readouterr().out
    assert "UNREADABLE" in out
    assert "almost certainly a parsing problem" in out


def test_inspect_writes_nothing(tmp_path, capsys):
    p = _console(tmp_path, "2026-08-14,Activity,a@x.com,App,cid,drive")
    before = set(tmp_path.iterdir())
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    assert set(tmp_path.iterdir()) == before


def test_inspect_reports_unrecognised_event_names(tmp_path, capsys):
    p = _console(tmp_path, "2026-08-14,Token Redeemed,a@x.com,App,cid,drive")
    collect.main(["--inspect", str(p), "--as-of", AS_OF.isoformat()])
    assert "not recognised as use or revoke" in capsys.readouterr().out


# ------------------------------------------------------------- source IPs

def test_source_ips_are_captured_and_deduplicated(tmp_path):
    p = tmp_path / "log.csv"
    p.write_text(
        "Date,Event,User,Application Name,Client ID,Scope,IP Address\n"
        "2026-08-14,Activity,a@x.com,App,cid,drive,81.2.69.144\n"
        "2026-08-13,Activity,b@x.com,App,cid,drive,81.2.69.144\n"
        "2026-08-12,Activity,b@x.com,App,cid,drive,203.0.113.7\n",
        encoding="utf-8")
    _, usage = collect.read_admin_console_csv(p, AS_OF)
    assert usage["cid"]["source_ips"] == ["203.0.113.7", "81.2.69.144"]
    assert usage["cid"]["source_ip_count"] == 2


def test_source_ips_are_capped_but_the_count_is_not(tmp_path):
    rows = "".join(f"2026-08-14,Activity,a@x.com,App,cid,drive,10.0.0.{i}\n"
                   for i in range(20))
    p = tmp_path / "log.csv"
    p.write_text("Date,Event,User,Application Name,Client ID,Scope,IP Address\n" + rows,
                 encoding="utf-8")
    _, usage = collect.read_admin_console_csv(p, AS_OF)
    assert len(usage["cid"]["source_ips"]) == collect.MAX_IPS_KEPT
    assert usage["cid"]["source_ip_count"] == 20


def test_an_export_without_an_ip_column_still_works(tmp_path):
    p = _console(tmp_path, "2026-08-14,Activity,a@x.com,App,cid,drive")
    _, usage = collect.read_admin_console_csv(p, AS_OF)
    assert usage["cid"]["source_ips"] == []


def test_ips_appear_as_evidence_and_change_no_score(tmp_path):
    """Addresses are context for a reviewer. Scoring them would need geo or ASN
    data, which this package cannot fetch."""
    from tokenledger.model import Grant
    from tokenledger.signals import assess

    base = dict(app_id="cid", app_name="App", provider="google", publisher="V",
                publisher_domain="v.example", scopes=["https://www.googleapis.com/auth/drive"],
                users=["a@x.com"], last_used=AS_OF, active_users_30d=1)
    plain = assess(Grant(**base), AS_OF)
    with_ips = assess(Grant(**base, source_ips=["81.2.69.144", "203.0.113.7"],
                            source_ip_count=9), AS_OF)

    assert plain.score == with_ips.score
    assert plain.flags == with_ips.flags
    evidence = " ".join(f.evidence[-1] for f in with_ips.findings if f.evidence)
    assert "9 addresses" in evidence and "+7 more" in evidence


# ------------------------------------------------------ the example tenant

def test_the_package_ships_no_pre_built_tenant():
    """The example must be built by the collector, not shipped beside it.

    Pre-built JSON inside the package meant the demo everyone looked at proved
    nothing about the code path real data takes."""
    import tokenledger
    pkg = Path(tokenledger.__file__).parent
    assert not (pkg / "fixtures").exists()
    assert not list(pkg.glob("**/google_tokens.json"))


def test_sample_exports_look_like_real_exports():
    from tokenledger.samplegen import SAMPLES

    log = SAMPLES / "sample-oauth-log.csv"
    assert log.exists(), "run python -m tokenledger.samplegen"
    header = log.read_text(encoding="utf-8").splitlines()[0]
    assert header.startswith("Date,Event,User,Application Name,Client ID,Scope")


def test_sample_log_uses_console_style_timestamps():
    """Not ISO. The generator emits what the console emits, so the sample
    exercises the localised date path rather than the easy one."""
    from tokenledger.samplegen import SAMPLES

    rows = (SAMPLES / "sample-oauth-log.csv").read_text(encoding="utf-8").splitlines()
    assert "GMT+" in rows[1] and "," in rows[1]


def test_building_the_sample_goes_through_the_collector(tmp_path):
    out = tmp_path / "sample"
    assert collect.main(["--sample", "--out", str(out)]) == 0
    for name in ("google_tokens.json", "okta_grants.json", "usage.json",
                 "app_catalog.json", "directory.json"):
        assert (out / name).exists()

    items = assess_all(ingest.load_tenant(out), AS_OF)
    assert len(items) == 28
    assert any("privileged-users" in a.flags for a in items)
    assert any("consumer-publisher" in a.flags for a in items)


# ------------------------------------------------- classifying a folder

def _samples():
    from tokenledger.samplegen import SAMPLES
    return SAMPLES


@pytest.mark.parametrize("name,kind", [
    ("sample-oauth-log.csv", "admin-log"),
    ("sample-publishers.csv", "publishers"),
    ("sample-catalog.csv", "catalog"),
    ("sample-admins.csv", "admins"),
    ("sample-okta-apps.json", "okta-apps"),
    ("sample-okta-grants.json", "okta-grants"),
])
def test_exports_are_classified_by_content(name, kind):
    """Filenames are unreliable - browsers produce "oauth-log (3).csv" and
    people rename things - so every kind is recognised from what is inside."""
    assert collect.classify_export(_samples() / name) == kind


def test_a_renamed_export_is_still_recognised(tmp_path):
    src = (_samples() / "sample-oauth-log.csv").read_text(encoding="utf-8")
    odd = tmp_path / "Download (3) FINAL.csv"
    odd.write_text(src, encoding="utf-8")
    assert collect.classify_export(odd) == "admin-log"


@pytest.mark.parametrize("content", ["", "just some prose\n", "a,b,c\n1,2,3\n"])
def test_unrecognised_files_are_reported_not_guessed(tmp_path, content):
    p = tmp_path / "mystery.csv"
    p.write_text(content, encoding="utf-8")
    assert collect.classify_export(p) == "unknown"


def test_scan_picks_the_newer_of_two_files_of_a_kind(tmp_path):
    src = (_samples() / "sample-oauth-log.csv").read_text(encoding="utf-8")
    old = tmp_path / "old.csv"
    old.write_text(src, encoding="utf-8")
    new = tmp_path / "new.csv"
    new.write_text(src, encoding="utf-8")
    import os, time
    os.utime(old, (time.time() - 9000, time.time() - 9000))

    chosen, ignored = collect.scan_exports(tmp_path)
    assert chosen["admin-log"].name == "new.csv"
    assert old in ignored


def test_scan_skips_the_folder_readme(tmp_path):
    (tmp_path / "README.txt").write_text("instructions", encoding="utf-8")
    chosen, ignored = collect.scan_exports(tmp_path)
    assert chosen == {} and ignored == []


# ------------------------------------------------------------------ --auto

def _fill(folder, *names):
    folder.mkdir(parents=True, exist_ok=True)
    for name in names:
        (folder / name.replace("sample-", "")).write_bytes(
            (_samples() / name).read_bytes())
    return folder


def test_auto_collects_a_whole_folder(tmp_path, capsys):
    src = _fill(tmp_path / "exports", "sample-oauth-log.csv", "sample-publishers.csv",
                "sample-catalog.csv", "sample-admins.csv",
                "sample-okta-apps.json", "sample-okta-grants.json")
    out = tmp_path / "tenants" / "work"
    assert collect.main(["--auto", str(src), "--as-of", AS_OF.isoformat(),
                         "--out", str(out)]) == 0

    items = assess_all(ingest.load_tenant(out), AS_OF)
    assert len(items) == 28
    printed = capsys.readouterr().out
    assert "admin-log" in printed and "oauth-log.csv" in printed


def test_auto_names_the_tenant_after_the_folder(tmp_path, monkeypatch, capsys):
    src = _fill(tmp_path / "exports", "sample-oauth-log.csv")
    monkeypatch.chdir(tmp_path)
    assert collect.main(["--auto", str(src), "--as-of", AS_OF.isoformat()]) == 0
    assert (tmp_path / "tenants" / "exports" / "google_tokens.json").exists()


def test_auto_refuses_a_folder_with_no_grant_source(tmp_path, capsys):
    """publishers.csv alone says who the vendors are, not who granted anything."""
    src = _fill(tmp_path / "exports", "sample-publishers.csv")
    assert collect.main(["--auto", str(src), "--out", str(tmp_path / "t")]) == 2
    err = capsys.readouterr().err
    assert "OAuth log events" in err and "--inspect" in err


def test_auto_lists_files_it_did_not_recognise(tmp_path, capsys):
    src = _fill(tmp_path / "exports", "sample-oauth-log.csv")
    (src / "holiday-photos.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    collect.main(["--auto", str(src), "--as-of", AS_OF.isoformat(),
                  "--out", str(tmp_path / "t")])
    assert "not recognised" in capsys.readouterr().out


def test_auto_on_a_missing_folder_is_an_error(tmp_path, capsys):
    assert collect.main(["--auto", str(tmp_path / "nope")]) == 2
    assert "no such folder" in capsys.readouterr().err


# ------------------------------------------------- column binding precision

def test_a_user_agent_column_does_not_capture_the_user_column():
    """Substring matching alone bound "user" to "User Agent" when both were
    present, so every user in the ledger became a browser string. Nothing
    errored; the output was simply wrong."""
    cols = collect._map_columns(
        ["Date", "Event", "User Agent", "User", "Application Name", "Client ID", "Scope"])
    assert cols["user"] == "User"


def test_an_exact_header_beats_a_partial_one():
    cols = collect._map_columns(["Client ID Hash", "Client ID", "User", "Date"])
    assert cols["client"] == "Client ID"


def test_locale_variant_headers_still_bind(tmp_path):
    p = tmp_path / "log.csv"
    p.write_text("Timestamp,Event Name,Actor email,Application,Client ID,Scope,IP Address\n"
                 "2026-08-14,Activity,a@x.com,App,cid,drive.file,10.0.0.1\n",
                 encoding="utf-8")
    items, usage = collect.read_admin_console_csv(p, AS_OF)
    assert items[0]["userEmail"] == "a@x.com"
    assert usage["cid"]["last_used"] == "2026-08-14"
    assert usage["cid"]["source_ips"] == ["10.0.0.1"]


def test_a_user_agent_column_does_not_become_the_user_end_to_end(tmp_path):
    p = tmp_path / "log.csv"
    p.write_text("Date,Event,User Agent,User,Application Name,Client ID,Scope\n"
                 '2026-08-14,Activity,"Mozilla/5.0 (Windows NT 10.0)",'
                 'real@x.com,App,cid,drive.file\n', encoding="utf-8")
    items, _ = collect.read_admin_console_csv(p, AS_OF)
    assert {i["userEmail"] for i in items} == {"real@x.com"}


def test_a_user_agent_never_wins_even_with_no_plain_user_column():
    """The blocklist, not the ranking, is what guarantees this: "User Agent"
    genuinely does start with the hint, so no scoring scheme excludes it."""
    cols = collect._map_columns(
        ["Timestamp", "Event Name", "User Agent", "Actor email", "Client ID", "Scope"])
    assert cols["user"] == "Actor email"


def test_a_quoted_newline_inside_a_field_does_not_split_the_row():
    """splitlines() breaks a CSV field that legitimately contains a newline.
    Feeding csv the file object handles it; feeding it a list of lines does not."""
    p = Path(__file__).parent / "_quoted.csv"
    p.write_text('Date,Event,User,Application Name,Client ID,Scope\n'
                 '2026-08-14,Activity,a@x.com,"Multi\nLine App",cid,drive.file\n',
                 encoding="utf-8")
    try:
        items, _ = collect.read_admin_console_csv(p, AS_OF)
        assert len(items) == 1, "the embedded newline split one row into two"
        # Compared on content, not on the exact line ending: writing the file
        # on Windows turns the \n into \r\n, and reading with newline="" keeps
        # whatever was written.
        assert items[0]["displayText"].split() == ["Multi", "Line", "App"]
    finally:
        p.unlink()
