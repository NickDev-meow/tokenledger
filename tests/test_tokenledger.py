"""Tests for tokenledger.

The interesting ones are the flag tests and the two that enforce claims made
in the README: that nothing here can execute anything, and that findings
describe rather than advise.
"""

from __future__ import annotations

import os
from datetime import date, timedelta
from pathlib import Path

import pytest

import support
from tokenledger import ingest
from tokenledger.model import Grant, plural
from tokenledger.scopes import taxonomy
from tokenledger.scoring import band_for
from tokenledger.signals import (
    FLAGS, MAX_SHOWN_USERS, assess, assess_all, revocation_commands,
)

AS_OF = date(2026, 8, 18)
FIXTURES = support.sample_tenant()

DRIVE_FULL = "https://www.googleapis.com/auth/drive"
GMAIL_SEND = "https://www.googleapis.com/auth/gmail.send"
FORWARDING = "https://www.googleapis.com/auth/gmail.settings.sharing"


def make_grant(**kw) -> Grant:
    base = dict(
        app_id="test.apps.googleusercontent.com",
        app_name="Test App",
        provider="google",
        publisher="Test Vendor",
        publisher_domain="testvendor.example",
        scopes=[DRIVE_FULL],
        users=["a@altofoods.com"],
        verified_publisher=False,
        last_used=AS_OF - timedelta(days=400),
    )
    base.update(kw)
    return Grant(**base)


# ---------------------------------------------------------------- taxonomy

def test_known_scope_resolves_exactly():
    s = taxonomy().resolve(DRIVE_FULL)
    assert s.tier == 5 and s.domain == "files" and not s.inferred


def test_unknown_admin_scope_infers_high_not_zero():
    s = taxonomy().resolve("https://www.googleapis.com/auth/admin.directory.orgunit")
    assert s.inferred and s.tier == 5 and s.inference_reason


def test_wholly_unrecognised_scope_defaults_to_elevated():
    s = taxonomy().resolve("https://vendor.example/auth/whatever")
    assert s.inferred and s.tier == 3


def test_scopes_sort_worst_first():
    resolved = taxonomy().resolve_all(["openid", DRIVE_FULL, "email"])
    assert resolved[0].scope == DRIVE_FULL


def test_duplicate_scopes_collapse():
    assert len(taxonomy().resolve_all(["openid", "openid"])) == 1


# ---------------------------------------------------------------- ingest

def test_per_user_rows_aggregate_into_one_grant():
    grants = ingest.load_tenant(FIXTURES)
    slack = next(g for g in grants if g.app_name == "Slack")
    assert slack.user_count == 212
    assert len({g.app_id for g in grants}) == len(grants), "one Grant per client id"


def test_scope_union_across_users():
    """Users consent at different times and can hold different scope sets."""
    rows = {"items": [
        {"clientId": "x", "displayText": "X", "userEmail": "a@x.com", "scopes": ["openid"]},
        {"clientId": "x", "displayText": "X", "userEmail": "b@x.com", "scopes": [DRIVE_FULL]},
    ]}
    grant = ingest._from_google(rows, privileged=set())[0]
    assert set(grant.scopes) == {"openid", DRIVE_FULL}
    assert grant.user_count == 2


def test_privileged_users_are_tagged_from_directory():
    grants = ingest.load_tenant(FIXTURES)
    crm = next(g for g in grants if g.app_name == "Smart CRM Sync")
    assert len(crm.privileged_users) == 1


def test_consumer_publisher_detected():
    assert ingest.is_consumer_publisher(make_grant(publisher_domain="gmail.com"))
    assert not ingest.is_consumer_publisher(make_grant(publisher_domain="zoom.us"))


# ---------------------------------------------------------------- scoring

def test_score_never_goes_negative():
    a = assess(make_grant(scopes=["openid"], verified_publisher=True,
                          last_used=AS_OF, active_users_30d=1), AS_OF)
    assert a.score == 0


def test_credits_reduce_the_score():
    risky = assess(make_grant(), AS_OF)
    vouched = assess(make_grant(verified_publisher=True), AS_OF)
    assert vouched.score < risky.score


def test_breadth_scores_above_depth():
    narrow = assess(make_grant(scopes=["https://www.googleapis.com/auth/documents"]), AS_OF)
    broad = assess(make_grant(scopes=["https://www.googleapis.com/auth/documents",
                                      "https://www.googleapis.com/auth/calendar"]), AS_OF)
    assert broad.score > narrow.score


def test_never_used_scores_above_recently_used():
    never = assess(make_grant(last_used=None), AS_OF)
    recent = assess(make_grant(last_used=AS_OF - timedelta(days=2), active_users_30d=3), AS_OF)
    assert never.score > recent.score


def test_bands():
    assert band_for(0) == "low"
    assert band_for(25) == "moderate"
    assert band_for(50) == "high"
    assert band_for(80) == "critical"


def test_inferred_scope_finding_adds_no_points():
    """A gap in the taxonomy is our problem, not an observation about the app."""
    a = assess(make_grant(scopes=[DRIVE_FULL, "https://vendor.example/auth/mystery"]), AS_OF)
    gap = next(f for f in a.findings if f.id == "TL-SCOPE-006")
    assert gap.score == 0 and gap.confidence == "low"


# ---------------------------------------------------------------- flags

def test_dormant_and_never_used_are_distinct():
    assert "never-used" in assess(make_grant(last_used=None), AS_OF).flags
    assert "dormant" in assess(make_grant(last_used=AS_OF - timedelta(days=200)), AS_OF).flags


def test_missing_telemetry_is_not_treated_as_never_used():
    """Without this, an uninstrumented tenant reads as a tenant of dead apps."""
    blind = assess(make_grant(usage_known=False, last_used=None), AS_OF)
    known = assess(make_grant(usage_known=True, last_used=None), AS_OF)
    assert "usage-unknown" in blind.flags
    assert "never-used" not in blind.flags
    assert blind.score < known.score


def test_active_use_flag_tracks_the_30_day_window():
    a = assess(make_grant(last_used=AS_OF - timedelta(days=2), active_users_30d=4), AS_OF)
    assert "active-use" in a.flags
    assert "dormant" not in a.flags


def test_first_party_apps_are_not_marked_unverified():
    a = assess(make_grant(internal=True, verified_publisher=False), AS_OF)
    assert "first-party" in a.flags
    assert "unverified" not in a.flags


def test_persistence_and_impersonation_flags():
    a = assess(make_grant(scopes=[FORWARDING, GMAIL_SEND]), AS_OF)
    assert "persistence-scope" in a.flags
    assert "impersonation-scope" in a.flags


def test_privileged_users_flag():
    a = assess(make_grant(privileged_users=["admin@x.com"], users=["admin@x.com"]), AS_OF)
    assert "privileged-users" in a.flags


def test_every_flag_emitted_has_a_definition():
    for a in assess_all(ingest.load_tenant(FIXTURES), AS_OF):
        for flag in a.flags:
            assert flag in FLAGS, f"{flag} has no entry in FLAGS"


def test_flags_are_in_a_stable_order():
    a = assess(make_grant(scopes=[FORWARDING, GMAIL_SEND], last_used=None), AS_OF)
    assert a.flags == sorted(a.flags, key=lambda f: list(FLAGS).index(f))


# ------------------------------------------------- revocation reference

def test_one_command_per_consenting_user():
    a = assess(make_grant(users=["a@x.com", "b@x.com"]), AS_OF)
    cmds = revocation_commands(a)
    assert len(cmds) == 2
    assert all("a@x.com" in c or "b@x.com" in c for c in cmds)


def test_google_commands_use_gam():
    a = assess(make_grant(users=["a@x.com"]), AS_OF)
    assert revocation_commands(a)[0].startswith("gam user a@x.com delete token")


def test_okta_commands_use_the_okta_endpoint():
    a = assess(make_grant(provider="okta", scopes=["okta.users.manage"]), AS_OF)
    assert "api/v1/users" in revocation_commands(a)[0]


def test_long_user_lists_are_truncated_with_a_count():
    users = [f"u{i}@x.com" for i in range(20)]
    cmds = revocation_commands(assess(make_grant(users=users), AS_OF))
    assert len(cmds) == MAX_SHOWN_USERS + 1
    assert f"{20 - MAX_SHOWN_USERS} more" in cmds[-1]


def test_the_package_has_no_way_to_execute_anything():
    """The claim on the front of the README, enforced.

    If an HTTP client or a credential library ever gets imported, this fails
    and somebody has to justify it."""
    import tokenledger as pkg

    banned = ("import requests", "import httplib", "http.client", "urllib.request",
              "googleapiclient", "from google.oauth2", "import socket")
    for path in Path(pkg.__file__).parent.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        for phrase in banned:
            assert phrase not in source, f"{path.name} imports {phrase}"


# ---------------------------------------------------------------- end to end

def test_sample_tenant_shape_is_stable():
    """Regression guard on the demo. If this moves, the README moves with it."""
    items = assess_all(ingest.load_tenant(FIXTURES), AS_OF)
    bands = {b: sum(1 for a in items if a.band == b) for b in
             ("critical", "high", "moderate", "low")}
    assert len(items) == 28
    assert bands == {"critical": 5, "high": 8, "moderate": 4, "low": 11}


def test_okta_apps_report_unknown_usage_in_the_sample():
    """The sample ships a Google audit log and an Okta grant dump, and Okta
    usage lives in a third place - the system log - which is not included.

    So the Okta rows come out `usage-unknown` rather than `dormant`. That is
    the honest answer and it is worth pinning: an earlier version hand-wrote
    usage figures for those applications, which no real collection would ever
    produce."""
    items = assess_all(ingest.load_tenant(FIXTURES), AS_OF)
    okta = [a for a in items if a.grant.provider == "okta"]
    assert okta, "the sample should still contain Okta grants"
    assert all("usage-unknown" in a.flags for a in okta)
    assert not any("never-used" in a.flags or "dormant" in a.flags for a in okta)


def test_every_finding_carries_evidence():
    for a in assess_all(ingest.load_tenant(FIXTURES), AS_OF):
        for f in a.findings:
            assert f.evidence, f"{f.id} on {a.grant.app_name} has no evidence"


def test_findings_describe_rather_than_advise():
    """The tool reports what it observed; the operator decides what it means.

    Second-person phrasing is how advice creeps back in ("you should", "this
    will cost you"), so it is barred outright from anything a reader sees.
    """
    banned = (" you ", " your ", " we ", " our ", "should ", "must be revoked")
    for a in assess_all(ingest.load_tenant(FIXTURES), AS_OF):
        for f in a.findings:
            text = f" {f.detail.lower()} "
            for phrase in banned:
                assert phrase not in text, f"{f.id}: advisory phrasing {phrase!r} in detail"
        for scope in a.resolved_scopes:
            text = f" {scope.notes.lower()} "
            for phrase in banned:
                assert phrase not in text, f"{scope.scope}: advisory phrasing {phrase!r}"


def test_plural():
    assert plural(1, "user") == "1 user"
    assert plural(2, "user") == "2 users"


@pytest.mark.parametrize("severity", ["nonsense", ""])
def test_finding_rejects_unknown_severity(severity):
    from tokenledger.model import Finding
    with pytest.raises(ValueError):
        Finding(id="X", title="t", category="scope", severity=severity, score=1, detail="d")


def test_the_bundled_fixtures_are_labelled_as_sample_data(capsys):
    """A text run against the bundled tenant must say so too, not just the UI."""
    from tokenledger.__main__ import main

    main(["--report", "--fixtures", str(FIXTURES), "--as-of", AS_OF.isoformat()])
    assert "None of this is yours" in capsys.readouterr().out


def test_a_collected_tenant_is_not_labelled_as_sample(tmp_path, capsys):
    from tokenledger.__main__ import main

    dest = tmp_path / "work"
    dest.mkdir()
    for name in ("google_tokens.json", "okta_grants.json", "usage.json",
                 "app_catalog.json", "directory.json"):
        (dest / name).write_text((FIXTURES / name).read_text(encoding="utf-8"),
                                 encoding="utf-8")
    main(["--report", "--fixtures", str(dest), "--as-of", AS_OF.isoformat()])
    assert "None of this is yours" not in capsys.readouterr().out


# --------------------------------------------------- first run with no tenant

def _first_run(tmp_path, monkeypatch, answer, exports=None):
    """Run the ledger with nothing collected, at a fake terminal."""
    from tokenledger.__main__ import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: answer)
    if exports:
        from tokenledger.samplegen import SAMPLES
        folder = tmp_path / "exports"
        folder.mkdir()
        for name in exports:
            (folder / name.replace("sample-", "")).write_bytes((SAMPLES / name).read_bytes())
    return main(["--report", "--as-of", AS_OF.isoformat()])


def test_first_run_offers_the_example_when_there_is_nothing_else(tmp_path, monkeypatch, capsys):
    assert _first_run(tmp_path, monkeypatch, "n") == 2
    out = capsys.readouterr().out
    assert "Nothing collected yet" in out
    assert "--sample" in out


def test_first_run_offers_your_exports_when_they_are_there(tmp_path, monkeypatch, capsys):
    """Having put files in exports, the next thing you do is run the tool. It
    should notice, rather than making you find a command."""
    rc = _first_run(tmp_path, monkeypatch, "y", exports=["sample-oauth-log.csv"])
    out = capsys.readouterr().out
    assert "look collectable" in out
    assert rc == 0
    assert (tmp_path / "tenants" / "exports" / "google_tokens.json").exists()


def test_declining_the_offer_changes_nothing(tmp_path, monkeypatch, capsys):
    assert _first_run(tmp_path, monkeypatch, "n", exports=["sample-oauth-log.csv"]) == 2
    assert not (tmp_path / "tenants").exists()


def test_a_scheduled_run_never_blocks_on_the_prompt(tmp_path, monkeypatch, capsys):
    """Piped or redirected, it must exit rather than wait for an answer nobody
    is there to give."""
    from tokenledger.__main__ import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("prompted"))
    assert main(["--report", "--as-of", AS_OF.isoformat()]) == 2


def test_new_exports_are_noticed_even_when_a_tenant_exists(tmp_path, monkeypatch, capsys):
    """The case that matters after the first week: you already collected once,
    you download a fresher report, and you double-click the same shortcut."""
    from tokenledger.__main__ import main
    from tokenledger.samplegen import SAMPLES

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: "y")

    old = tmp_path / "tenants" / "work"
    old.mkdir(parents=True)
    for name in ("google_tokens.json", "okta_grants.json", "usage.json",
                 "app_catalog.json", "directory.json"):
        (old / name).write_text((FIXTURES / name).read_text(encoding="utf-8"),
                                encoding="utf-8")

    exports = tmp_path / "exports"
    exports.mkdir()
    log = exports / "oauth-log.csv"
    log.write_bytes((SAMPLES / "sample-oauth-log.csv").read_bytes())
    # Set the download an hour ahead rather than trusting that writing two
    # files lands on two distinct filesystem timestamps.
    later = old.stat().st_mtime + 3600
    os.utime(log, (later, later))

    assert main(["--report", "--as-of", AS_OF.isoformat()]) == 0
    out = capsys.readouterr().out
    assert "newer than the last collection" in out
    assert (tmp_path / "tenants" / "exports").exists()


def test_an_unchanged_exports_folder_is_not_re_offered(tmp_path, monkeypatch, capsys):
    """Collect once, and the same files must not prompt again every run."""
    from tokenledger.__main__ import main
    from tokenledger.samplegen import SAMPLES

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: "y")

    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "oauth-log.csv").write_bytes(
        (SAMPLES / "sample-oauth-log.csv").read_bytes())

    assert main(["--report", "--as-of", AS_OF.isoformat()]) == 0
    capsys.readouterr()

    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("prompted again"))
    assert main(["--report", "--as-of", AS_OF.isoformat()]) == 0
    assert "newer than the last collection" not in capsys.readouterr().out


def test_declining_a_refresh_still_opens_what_you_have(tmp_path, monkeypatch, capsys):
    """Saying no must not leave you staring at an error."""
    from tokenledger.__main__ import main
    from tokenledger.samplegen import SAMPLES

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: "n")

    old = tmp_path / "tenants" / "work"
    old.mkdir(parents=True)
    for name in ("google_tokens.json", "okta_grants.json", "usage.json",
                 "app_catalog.json", "directory.json"):
        (old / name).write_text((FIXTURES / name).read_text(encoding="utf-8"),
                                encoding="utf-8")
    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "oauth-log.csv").write_bytes(
        (SAMPLES / "sample-oauth-log.csv").read_bytes())

    assert main(["--report", "--as-of", AS_OF.isoformat()]) == 0
    assert "OAUTH GRANT LEDGER" in capsys.readouterr().out
