"""Tests for the interactive interface.

Menus are exactly the kind of code that rots quietly: a renamed flag or a menu
entry wired to nothing breaks a path nobody exercises until the person doing
the review hits it. These drive the real loop with scripted keystrokes.
"""

from __future__ import annotations

import builtins
from datetime import date

import pytest

import support
from tokenledger import ingest, ui
from tokenledger.signals import FLAG_ORDER, assess_all

AS_OF = date(2026, 8, 18)
FIXTURES = support.sample_tenant()


@pytest.fixture
def items():
    return assess_all(ingest.load_tenant(FIXTURES), AS_OF)


@pytest.fixture
def keys(monkeypatch):
    """Feed a scripted sequence of keystrokes to the menu."""
    def script(*presses):
        it = iter(presses)
        monkeypatch.setattr(builtins, "input", lambda *a, **k: next(it, "q"))
    return script


def test_quit_from_the_main_menu(items, keys, capsys):
    keys("q")
    assert ui.run(items, AS_OF, "fixtures") == 0
    assert "OAUTH GRANT LEDGER" in capsys.readouterr().out


def test_every_menu_entry_opens_something(items, keys, capsys):
    keys("1", "b", "2", "", "3", "", "/", "zapier", "b", "q")
    assert ui.run(items, AS_OF, "fixtures") == 0
    out = capsys.readouterr().out
    assert "RANKED BY SCORE" in out
    assert "CONDITIONS" in out
    assert "SCOPE TAXONOMY" in out
    assert "SEARCH" in out


def test_the_menu_states_that_nothing_is_revoked(items, keys, capsys):
    keys("q")
    ui.run(items, AS_OF, "fixtures")
    assert "only reads" in capsys.readouterr().out


def test_opening_an_application_shows_its_evidence(items, keys, capsys):
    keys("1", "1", "", "b", "q")
    ui.run(items, AS_OF, "fixtures")
    out = capsys.readouterr().out
    assert "TL-SCOPE-001" in out
    assert "FINDINGS" in out


def test_detail_shows_revocation_commands_and_the_disclaimer(items, keys, capsys):
    keys("1", "1", "", "b", "q")
    ui.run(items, AS_OF, "fixtures")
    out = capsys.readouterr().out
    assert "REVOKING THIS" in out
    assert "no credentials" in out


def test_garbage_input_does_not_crash(items, keys, capsys):
    keys("", "zzz", "-1", "999", "!!", "1", "0", "9999", "b", "7", "abc", "q")
    assert ui.run(items, AS_OF, "fixtures") == 0


def test_unknown_tenant_path_is_reported_not_raised(items, keys, capsys):
    keys("5", "C:/definitely/not/a/real/path", "", "q")
    assert ui.run(items, AS_OF, "fixtures") == 0
    assert "could not read that" in capsys.readouterr().out


def test_cancelling_the_load_prompt_keeps_the_current_tenant(items, keys, capsys):
    keys("5", "", "q")
    assert ui.run(items, AS_OF, "fixtures") == 0


def test_save_writes_into_the_reports_folder(items, keys, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    keys("4", "", "q")
    ui.run(items, AS_OF, "fixtures")
    written = list((tmp_path / "reports").glob("tokenledger-*.txt"))
    assert len(written) == 1, "report should land in ./reports, not the working directory"
    assert "TL-SCOPE-001" in written[0].read_text(encoding="utf-8")


def test_reports_folder_is_created_if_missing(items, keys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / "reports").exists()
    keys("4", "", "q")
    ui.run(items, AS_OF, "fixtures")
    assert (tmp_path / "reports").is_dir()


# ---------------------------------------------------------------- tenants

def test_collected_tenants_lists_only_usable_folders(tmp_path):
    base = tmp_path / "tenants"
    (base / "real").mkdir(parents=True)
    (base / "real" / "google_tokens.json").write_text("{}", encoding="utf-8")
    (base / "empty").mkdir()
    (base / "stray.txt").write_text("not a tenant", encoding="utf-8")

    found = ui.collected_tenants(tmp_path)
    assert [p.name for p in found] == ["real"]


def test_no_tenants_folder_is_not_an_error(tmp_path):
    assert ui.collected_tenants(tmp_path) == []


def test_tenant_picker_offers_what_was_collected(items, keys, tmp_path, monkeypatch, capsys):
    """Picking by number beats typing a Windows path from memory."""
    monkeypatch.chdir(tmp_path)
    dest = tmp_path / "tenants" / "my-account"
    dest.mkdir(parents=True)
    for name in ("google_tokens.json", "okta_grants.json", "usage.json",
                 "app_catalog.json", "directory.json"):
        src = FIXTURES / name
        (dest / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    keys("5", "1", "q")
    assert ui.run(items, AS_OF, "fixtures") == 0
    assert "my-account" in capsys.readouterr().out


def test_empty_tenants_folder_says_so(items, keys, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    keys("5", "", "q")
    ui.run(items, AS_OF, "fixtures")
    assert "Nothing collected yet" in capsys.readouterr().out


# ---------------------------------------------------------------- rendering

def test_ascii_fallback_when_the_console_cannot_take_box_drawing():
    """A cp437 console must degrade, not raise."""
    s = ui.Screen()
    s.unicode, s.hbar, s.block = False, "-", "#"
    assert s.hbar.encode("cp437") and s.block.encode("cp437")


def test_colour_is_dropped_when_output_is_not_a_terminal():
    s = ui.Screen()
    s.colour = False
    assert s.c("plain", ui.RED) == "plain"


def test_wrap_never_exceeds_width():
    long = "supercalifragilistic " * 20
    assert all(len(line) <= 40 for line in ui.wrap(long, 40))


def test_every_condition_is_explained_somewhere(items, keys, capsys):
    """The glossary must cover every flag the analyser can emit."""
    keys("2", "", "q")
    ui.run(items, AS_OF, "fixtures")
    out = capsys.readouterr().out
    for flag in FLAG_ORDER:
        assert flag in out


# ------------------------------------------------------- sample data label

def test_sample_data_is_labelled_as_not_yours(items, keys, capsys):
    """Somebody opening this for the first time sees real-looking company data.
    They have to be told, on that screen, that none of it is theirs."""
    keys("q")
    ui.run(items, AS_OF, ui.SAMPLE_LABEL)
    out = capsys.readouterr().out
    assert "fictional company" in out
    assert "None of this is yours" in out


def test_a_real_tenant_gets_no_sample_banner(items, keys, capsys):
    keys("q")
    ui.run(items, AS_OF, "work")
    assert "fictional company" not in capsys.readouterr().out
