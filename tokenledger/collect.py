"""Convert real Google Workspace and Okta exports into a tokenledger input set.

tokenledger holds no credentials and makes no API calls. You run the exports
yourself, with your own admin session, and this turns what comes back into the
five JSON files the analyser reads. The part of this system that talks to your
tenant is a command you typed, not a library you trusted.

    python -m tokenledger.collect --gam-tokens tokens.csv \\
                                  --reports token-activity.json \\
                                  --admins admins.csv \\
                                  --out ./export
    python -m tokenledger --fixtures ./export

Every input is optional except one grant source. What you leave out shows up in
the report as a stated gap rather than as a wrong answer - see the warnings the
collector prints when it finishes.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path

from .scopes import taxonomy

# Google Reports events that mean the application actually did something, as
# opposed to a user consenting to it. Consent is not use: an app authorised
# two years ago and never called since is exactly what we are hunting.
USE_EVENTS = {"activity", "request"}

# The example exports are generated against a fixed date, so the demo reads the
# same next year as it does today.
AS_OF_SAMPLE = "2026-08-18"


# --------------------------------------------------------------------------
# Google: gam all users print tokens
# --------------------------------------------------------------------------

def read_gam_tokens(path: Path) -> list[dict]:
    """Parse GAM token CSV into admin.directory.tokens.list-shaped rows.

    GAM has emitted scopes both as one space-separated column and as indexed
    `scopes.0`, `scopes.1` columns depending on version, so both are handled.
    """
    items: list[dict] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            user = row.get("User") or row.get("primaryEmail") or row.get("userEmail")
            client_id = row.get("clientId") or row.get("client_id")
            if not user or not client_id:
                continue

            scopes: list[str] = []
            if row.get("scopes"):
                scopes = row["scopes"].replace(",", " ").split()
            else:
                indexed = sorted(k for k in row if k.startswith("scopes."))
                scopes = [row[k] for k in indexed if row[k]]

            items.append({
                "kind": "admin#directory#token",
                "clientId": client_id,
                "displayText": row.get("displayText") or client_id,
                "userEmail": user.strip().lower(),
                "scopes": scopes,
                "nativeApp": row.get("nativeApp", "").lower() == "true",
                "anonymous": row.get("anonymous", "").lower() == "true",
            })
    return items


# --------------------------------------------------------------------------
# Google Admin console: the OAuth token audit log, exported as CSV
# --------------------------------------------------------------------------

# Header names drift between console versions and locales, so columns are
# matched on what they contain rather than on an exact string.
_COLUMN_HINTS = {
    "when": ("date", "time", "timestamp"),
    "event": ("event",),
    "user": ("user", "actor", "email"),
    "app": ("application", "app name", "app_name"),
    "client": ("client",),
    "scopes": ("scope",),
    "ip": ("ip", "address"),
}

# Kept as evidence, never scored. Turning an address into a judgement needs
# geolocation or ASN data, which means a database to ship or a network call to
# make, and this package has neither. A reviewer looking at one application can
# still tell at a glance whether a "SaaS vendor" is calling from one datacentre
# or from forty residential addresses.
MAX_IPS_KEPT = 5

# What the console calls the events. "authorize" is a person clicking Allow;
# the others are the application actually doing something.
USE_EVENT_WORDS = ("activity", "request")
REVOKE_EVENT_WORDS = ("revoke",)


# Headers that contain one of these can never bind to that column, whatever
# else they look like. "User Agent" starts with "user" and is not a user; no
# amount of ranking fixes that, because the string genuinely does begin with
# the hint. It has to be excluded by name.
_COLUMN_BLOCK: dict[str, tuple[str, ...]] = {
    "user": ("agent", "count"),
    "app": ("id",),
    "client": ("hash", "count"),
}


def _hint_match(lowered: str, hints: tuple[str, ...]) -> tuple[int, int] | None:
    """How well one header matches a hint list. Higher is better.

    Ranked rather than boolean because a substring test alone picks whichever
    column happens to come first: an export carrying both "User Agent" and
    "User" would bind the user column to the browser string, and every
    downstream user count, admin match and revocation command would be built
    from it. Nothing would error - it would just be wrong.
    """
    for index, hint in enumerate(hints):
        if lowered == hint:
            return (3, -index)
        if lowered.startswith(hint) or lowered.endswith(hint):
            return (2, -index)
        if hint in lowered:
            return (1, -index)
    return None


def _rows(path: Path):
    """Stream a CSV row by row.

    Reading the whole file and splitting it holds the export in memory twice -
    once as text, once as a list of lines - which is fine for a sample and not
    fine for the tenant-scale exports this is pointed at. csv handles quoted
    fields containing newlines correctly only when it is fed the file object,
    which splitlines() defeats.
    """
    with open(path, newline="", encoding="utf-8-sig") as fh:
        yield from csv.DictReader(fh)


def _header(path: Path) -> list[str]:
    """Just the column names, without reading the body."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.reader(fh):
            return row
    return []


def _map_columns(fieldnames: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for key, hints in _COLUMN_HINTS.items():
        blocked = _COLUMN_BLOCK.get(key, ())
        best: tuple[tuple[int, int, int], str] | None = None
        for name in fieldnames:
            lowered = (name or "").strip().lower()
            if any(word in lowered for word in blocked):
                continue
            rank = _hint_match(lowered, hints)
            if rank is None:
                continue
            # Length breaks a tie: "Client ID" is a closer fit than
            # "Client ID Hash", and both start with the same hint.
            scored = (rank[0], rank[1], -len(lowered))
            if best is None or scored > best[0]:
                best = (scored, name)
        if best is not None:
            found[key] = best[1]
    return found


def read_admin_console_csv(path: Path, as_of: date) -> tuple[list[dict], dict[str, dict]]:
    """Parse the OAuth token log downloaded from the Admin console.

    This is the whole production path in one file. The console's audit log
    carries every consent and every subsequent call, which means it answers
    both questions at once: who granted what, and whether anything has used it
    since. No admin API, no command line tooling, no credentials on disk.

    A grant whose most recent event for a user is a revoke is dropped: the
    token is already gone and reporting it would be a phantom row.
    """
    header = _header(path)
    if not header:
        return [], {}

    cols = _map_columns(header)
    missing = {"user", "client"} - set(cols)
    if missing:
        raise ValueError(
            f"{path.name} does not look like an OAuth token log: no column for "
            f"{', '.join(sorted(missing))}. Expected the export from Admin console "
            f"> Reporting > Audit and investigation > OAuth log events.")

    apps: dict[str, dict] = {}
    latest_event: dict[tuple[str, str], tuple[date, str]] = {}
    cutoff = as_of - timedelta(days=30)

    for row in _rows(path):
        client_id = (row.get(cols["client"]) or "").strip()
        user = (row.get(cols["user"]) or "").strip().lower()
        if not client_id or not user:
            continue

        event = (row.get(cols.get("event", "")) or "").strip().lower()
        when = _loose_date(row.get(cols.get("when", "")) or "")
        scopes = [s for s in (row.get(cols.get("scopes", "")) or "")
                  .replace(";", " ").replace(",", " ").split() if s]

        app = apps.setdefault(client_id, {
            "name": (row.get(cols.get("app", "")) or "").strip() or client_id,
            "users": set(), "scopes": set(),
            "first_seen": None, "last_used": None, "recent_users": set(),
            "ips": set(),
        })
        if not app["name"] or app["name"] == client_id:
            app["name"] = (row.get(cols.get("app", "")) or "").strip() or client_id
        app["users"].add(user)
        app["scopes"].update(scopes)
        address = (row.get(cols.get("ip", "")) or "").strip()
        if address:
            app["ips"].add(address)

        if when is None:
            continue
        if app["first_seen"] is None or when < app["first_seen"]:
            app["first_seen"] = when
        key = (client_id, user)
        if key not in latest_event or when >= latest_event[key][0]:
            latest_event[key] = (when, event)
        if any(w in event for w in USE_EVENT_WORDS):
            if app["last_used"] is None or when > app["last_used"]:
                app["last_used"] = when
            if when >= cutoff:
                app["recent_users"].add(user)

    # Drop users whose last recorded event was a revocation.
    for (client_id, user), (_when, event) in latest_event.items():
        if any(w in event for w in REVOKE_EVENT_WORDS):
            apps[client_id]["users"].discard(user)
            apps[client_id]["recent_users"].discard(user)

    items: list[dict] = []
    usage: dict[str, dict] = {}
    for client_id, app in apps.items():
        if not app["users"]:
            continue
        for user in sorted(app["users"]):
            items.append({
                "kind": "admin#directory#token",
                "clientId": client_id,
                "displayText": app["name"],
                "userEmail": user,
                "scopes": sorted(app["scopes"]),
            })
        usage[client_id] = {
            "first_seen": app["first_seen"].isoformat() if app["first_seen"] else None,
            "last_used": app["last_used"].isoformat() if app["last_used"] else None,
            "active_users_30d": len(app["recent_users"]),
            "source_ips": sorted(app["ips"])[:MAX_IPS_KEPT],
            "source_ip_count": len(app["ips"]),
        }
    return items, usage


# --------------------------------------------------------------------------
# Working out what a file is, so a folder can be collected without arguments
# --------------------------------------------------------------------------

# Recognised by content rather than by filename. People rename downloads, and
# "oauth-log (3).csv" is what a browser actually produces.
def classify_export(path: Path) -> str:
    """Return what kind of export a file is, or "unknown"."""
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            return _classify_json(path)
        if suffix == ".csv":
            return _classify_csv(path)
    except (ValueError, OSError, UnicodeDecodeError):
        return "unknown"
    return "unknown"


def _classify_json(path: Path) -> str:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(payload, dict):
        items = payload.get("items")
        if isinstance(items, list) and items and "events" in items[0]:
            return "reports"
        return "unknown"
    if not isinstance(payload, list) or not payload:
        return "unknown"
    first = payload[0]
    if "scopeId" in first:
        return "okta-grants"
    if "signOnMode" in first or "label" in first or "credentials" in first:
        return "okta-apps"
    return "unknown"


def _classify_csv(path: Path) -> str:
    lines = [ln for ln in path.read_text(encoding="utf-8-sig").splitlines()
             if not ln.lstrip().startswith("#")]
    if not lines:
        return "unknown"
    header = {h.strip().lower() for h in next(csv.reader(lines[:1]))}

    def has(*names: str) -> bool:
        return any(any(n in h for h in header) for n in names)

    if "client_id" in header and any(h in header for h in ("verified", "publisher_domain")):
        return "publishers"
    if "client_id" in header and any(h in header for h in ("owner", "approved_on", "last_review")):
        return "catalog"
    if "app" in header and "scopes" in header:
        return "manual"
    if "clientid" in header and "displaytext" in header:
        return "gam-tokens"
    cols = _map_columns(list(next(csv.reader(lines[:1]))))
    if {"user", "client"} <= set(cols):
        return "admin-log"
    if has("primaryemail", "role") or header <= {"user", "primaryemail", "email", "role"}:
        return "admins"
    return "unknown"


# What each kind becomes on the collector command line.
KIND_TO_FLAG = {
    "admin-log": "--admin-csv",
    "gam-tokens": "--gam-tokens",
    "manual": "--manual",
    "reports": "--reports",
    "okta-apps": "--okta-apps",
    "okta-grants": "--okta-grants",
    "publishers": "--publishers",
    "catalog": "--catalog",
    "admins": "--admins",
}
GRANT_SOURCES = ("admin-log", "gam-tokens", "manual", "okta-grants")


def scan_exports(folder: Path) -> tuple[dict[str, Path], list[Path]]:
    """Classify every file in a folder. Returns (chosen by kind, ignored).

    When two files claim the same slot the newer one wins, because the usual
    cause is a second download of the same report.
    """
    chosen: dict[str, Path] = {}
    ignored: list[Path] = []
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.name.lower().endswith(".txt"):
            continue
        kind = classify_export(path)
        if kind == "unknown":
            ignored.append(path)
            continue
        current = chosen.get(kind)
        if current is None or path.stat().st_mtime > current.stat().st_mtime:
            if current is not None:
                ignored.append(current)
            chosen[kind] = path
        else:
            ignored.append(path)
    return chosen, ignored


def inspect_console_csv(path: Path, as_of: date) -> str:
    """Report what a CSV looks like to the parser, without writing anything.

    The point at which this tool most likely breaks is the first real export,
    because the console's column headers vary by version and locale and its
    timestamps vary by locale again. Guessing wrong is silent: unparsed dates
    turn into "never used" and a missing column turns into an empty ledger.

    So there is a mode that just says what it sees. Run it on the file before
    trusting anything built from it.
    """
    text = path.read_text(encoding="utf-8-sig")
    rows = list(csv.DictReader(text.splitlines()))
    out: list[str] = [f"  {path.name}: {len(rows)} data rows"]
    if not rows:
        return "\n".join(out + ["  Empty file."])

    headers = list(rows[0].keys())
    cols = _map_columns(headers)
    out.append("")
    out.append("  COLUMNS THE PARSER FOUND")
    for key in ("when", "event", "user", "app", "client", "scopes"):
        need = " (required)" if key in ("user", "client") else ""
        matched = cols.get(key)
        mark = "ok  " if matched else "MISS"
        out.append(f"    {mark} {key:<7} -> {matched or '(nothing matched)'}{need}")

    unused = [h for h in headers if h not in cols.values()]
    if unused:
        out.append("")
        out.append(f"  IGNORED COLUMNS: {', '.join(unused)}")

    missing = {"user", "client"} - set(cols)
    if missing:
        out.append("")
        out.append(f"  This file cannot be used: no column for {', '.join(sorted(missing))}.")
        out.append("  In the console, add Client ID and Scopes to the displayed columns")
        out.append("  before downloading - the export contains only what is on screen.")
        return "\n".join(out)

    if "when" in cols:
        stamps = [r.get(cols["when"]) or "" for r in rows]
        parsed = [_loose_date(x) for x in stamps]
        good = [d for d in parsed if d]
        out.append("")
        out.append(f"  DATES: {len(good)} of {len(stamps)} parsed")
        if good:
            out.append(f"    window {min(good)} to {max(good)}")
        bad = [x for x, d in zip(stamps, parsed) if x.strip() and not d][:3]
        for x in bad:
            out.append(f"    UNREADABLE: {x!r}")
        if bad:
            out.append("    Send these to whoever maintains _loose_date.")

    if "event" in cols:
        events = sorted({(r.get(cols["event"]) or "").strip().lower() for r in rows} - {""})
        out.append("")
        out.append(f"  EVENTS SEEN: {', '.join(events) or '(none)'}")
        known = [e for e in events
                 if any(w in e for w in USE_EVENT_WORDS + REVOKE_EVENT_WORDS)
                 or "authoriz" in e]
        unknown = [e for e in events if e not in known]
        if unknown:
            out.append(f"    not recognised as use or revoke: {', '.join(unknown)}")

    items, usage = read_admin_console_csv(path, as_of)
    out.append("")
    out.append(f"  RESULT: {len({i['clientId'] for i in items})} applications, "
               f"{len({i['userEmail'] for i in items})} users")
    for i in items[:3]:
        out.append(f"    {i['displayText']}  <{i['clientId']}>  {len(i['scopes'])} scope(s)")
    dated = sum(1 for u in usage.values() if u["last_used"])
    out.append(f"    {dated} of {len(usage)} have a last-used date")
    if usage and not dated:
        out.append("    None have usage dates. Every application will read as")
        out.append("    never-used, which is almost certainly a parsing problem.")
    return "\n".join(out)


def console_window(path: Path) -> tuple[date | None, date | None]:
    """Earliest and latest event in an Admin console export.

    The audit log is not archival: Google keeps OAuth token events for a
    limited period, so an export is a window, not a history. Inside that window
    "no recorded activity" is a fact. Outside it, it is an artefact of
    retention - an application last used two years ago and one used the day
    before the window opens are indistinguishable, and both land as
    "never-used". The collector states the window so nobody mistakes one for
    the other.
    """
    header = _header(path)
    if not header:
        return None, None
    cols = _map_columns(header)
    if "when" not in cols:
        return None, None
    first = last = None
    for row in _rows(path):
        when = _loose_date(row.get(cols["when"]) or "")
        if when is None:
            continue
        first = when if first is None or when < first else first
        last = when if last is None or when > last else last
    return first, last


MONTHS = {m.lower(): i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}

_ISO = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})")
_MONTH_FIRST = re.compile(r"([A-Za-z]{3,9})\s+(\d{1,2})\s*,?\s+(\d{4})")
_DAY_FIRST = re.compile(r"(\d{1,2})\s+([A-Za-z]{3,9})\s+(\d{4})")
_NUMERIC = re.compile(r"(\d{1,2})[/.](\d{1,2})[/.](\d{4})")


def _loose_date(raw: str) -> date | None:
    """Pull a date out of whatever the console produced.

    The export is localised, and the timestamp column comes back looking like
    "Aug 14, 2026, 9:14:02 AM GMT+2" as often as it does an ISO string. Parsing
    the leading token and hoping fails on every locale that puts a month name
    first - and a date that fails to parse is worse than one that is missing,
    because the application silently reports as never used.

    So: find a date-shaped run of characters anywhere in the value, rather than
    assuming where it starts.
    """
    raw = (raw or "").strip()
    if not raw:
        return None

    m = _ISO.search(raw)
    if m:
        return _safe(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    m = _MONTH_FIRST.search(raw)
    if m and m.group(1)[:3].lower() in MONTHS:
        return _safe(int(m.group(3)), MONTHS[m.group(1)[:3].lower()], int(m.group(2)))

    m = _DAY_FIRST.search(raw)
    if m and m.group(2)[:3].lower() in MONTHS:
        return _safe(int(m.group(3)), MONTHS[m.group(2)[:3].lower()], int(m.group(1)))

    m = _NUMERIC.search(raw)
    if m:
        a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        # 14/08 can only be day-first; 08/14 can only be month-first. When both
        # are under 13 the value is genuinely ambiguous, and the console's
        # default locale is US English, so month-first is the better guess.
        if a > 12:
            return _safe(year, b, a)
        return _safe(year, a, b)

    return None


def _safe(year: int, month: int, day: int) -> date | None:
    try:
        return date(year, month, day)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Manual: one account, typed in by hand
# --------------------------------------------------------------------------

def expand_scope(raw: str) -> str:
    """Accept a short scope name and return the full one where it is unambiguous.

    Nobody is going to hand-type
    `https://www.googleapis.com/auth/drive.readonly` forty times off a settings
    page. `drive.readonly` resolves to the same thing. Anything that does not
    match exactly one taxonomy entry is passed through untouched and shows up
    in the report as an unclassified scope, which is the honest outcome.
    """
    raw = raw.strip()
    if not raw:
        return raw
    known = taxonomy().known_scopes
    if raw in known or "://" in raw:
        return raw
    matches = [k for k in known if raw in _short_forms(k)]
    return matches[0] if len(matches) == 1 else raw


def _short_forms(scope: str) -> set[str]:
    """The abbreviations a person might reasonably type for one scope.

    Two shapes have to work. Most Google scopes are a path, so the last segment
    identifies them (`drive.readonly`). The legacy mailbox scope is a bare
    origin with a trailing slash, `https://mail.google.com/`, whose last path
    segment is the empty string - so the host form has to be accepted too.
    """
    trimmed = scope.rstrip("/")
    return {
        trimmed.rsplit("/", 1)[-1],
        trimmed.split("://", 1)[-1],
    } - {""}


def read_manual(path: Path, user: str) -> list[dict]:
    """Parse a hand-written CSV of one account's connected applications.

    Columns: app, scopes, last_used (optional), publisher (optional),
    publisher_domain (optional), verified (optional).

    This is the path for looking at your own account, where there is no admin
    API to call. It tests the analysis, not the collection.
    """
    items: list[dict] = []
    # The template leads with commented instructions, so strip those before
    # csv sees them - otherwise the first comment becomes the header row and
    # every real row parses into nothing.
    lines = [ln for ln in path.read_text(encoding="utf-8-sig").splitlines()
             if not ln.lstrip().startswith("#")]
    for row in csv.DictReader(lines):
        app = (row.get("app") or "").strip()
        if app:
            scopes = [expand_scope(x) for x in
                      (row.get("scopes") or "").replace(",", " ").split()]
            items.append({
                "kind": "admin#directory#token",
                "clientId": (row.get("client_id") or "").strip() or _slug(app),
                "displayText": app,
                "userEmail": user,
                "scopes": [x for x in scopes if x],
                "publisher": (row.get("publisher") or "").strip() or app,
                "publisherDomain": (row.get("publisher_domain") or "").strip(),
                "verifiedPublisher": (row.get("verified") or "").lower() in ("true", "yes", "1"),
                "internal": False,
                "_last_used": (row.get("last_used") or "").strip(),
            })
    return items


CHEATSHEET = [
    ("See, edit, create and delete all of your Google Drive files", "drive"),
    ("See and download all your Google Drive files", "drive.readonly"),
    ("See and download only the files you use with this app", "drive.file"),
    ("Read, compose, send and permanently delete all your email", "mail.google.com"),
    ("Read, compose and send emails from your Gmail account", "gmail.modify"),
    ("View your email messages and settings", "gmail.readonly"),
    ("Send email on your behalf", "gmail.send"),
    ("See, edit, share and permanently delete all your calendars", "calendar"),
    ("View events on all your calendars", "calendar.readonly"),
    ("See and download your contacts", "contacts.readonly"),
    ("See your primary Google Account email address", "email"),
    ("See your personal info, including any personal info you have made public", "profile"),
]

MANUAL_TEMPLATE = """\
# CONNECTED APPLICATIONS, TYPED IN BY HAND
#
# For an account with no admin console behind it - a personal Gmail, or a
# tenant you cannot get an export out of.
#
# 1. Open https://myaccount.google.com/connections
# 2. Click each application and read what access it has.
# 3. Add one row below per application, then delete the two examples.
#
# COLUMNS
#   app               whatever the page calls it
#   scopes            space separated, from the table below
#   last_used         YYYY-MM-DD if the page says, otherwise blank
#   publisher         the company, if you know it
#   publisher_domain  their website domain, e.g. dropbox.com
#   verified          true if the app was marked verified, otherwise false
#
# WHAT THE PAGE SAYS  ->  WHAT TO TYPE IN scopes
{cheatsheet}
#
# Anything not in that table: type it as you like. It will be reported as an
# unclassified scope rather than guessed at.
#
app,scopes,last_used,publisher,publisher_domain,verified
Example Notes App,drive.file calendar.readonly,2026-08-01,Example Inc,example.com,true
Old PDF Converter,drive,2024-03-11,PDF Tools,pdftools.example,false
"""


def write_manual_template(path: Path) -> None:
    width = max(len(phrase) for phrase, _ in CHEATSHEET)
    block = "\n".join(f"#   {phrase.ljust(width)}  ->  {scope}"
                      for phrase, scope in CHEATSHEET)
    path.write_text(MANUAL_TEMPLATE.format(cheatsheet=block), encoding="utf-8")


def _slug(name: str) -> str:
    keep = "".join(c.lower() if c.isalnum() else "-" for c in name).strip("-")
    while "--" in keep:
        keep = keep.replace("--", "-")
    return f"{keep}.manual"


# --------------------------------------------------------------------------
# Okta: /api/v1/apps and /api/v1/users/{id}/grants
# --------------------------------------------------------------------------

def read_okta(apps_path: Path | None, grants_path: Path | None) -> dict:
    apps, grants = [], []

    if apps_path:
        for app in json.loads(apps_path.read_text(encoding="utf-8")):
            client_id = (app.get("credentials", {})
                            .get("oauthClient", {})
                            .get("client_id")) or app.get("id")
            apps.append({
                "id": app.get("id"),
                "clientId": client_id,
                "label": app.get("label", client_id),
                "status": app.get("status", "ACTIVE"),
                "signOnMode": app.get("signOnMode", ""),
            })

    if grants_path:
        for g in json.loads(grants_path.read_text(encoding="utf-8")):
            grants.append({
                "id": g.get("id"),
                "status": g.get("status", "ACTIVE"),
                "clientId": g.get("clientId"),
                "userId": g.get("userId"),
                # Okta grants carry userId, not an address. If the export was
                # not joined to the user list, fall back to the id so the row
                # still counts toward blast radius.
                "userEmail": g.get("userEmail") or g.get("userId"),
                "scopeId": g.get("scopeId"),
                "created": g.get("created"),
            })

    return {"apps": apps, "grants": grants}


# --------------------------------------------------------------------------
# Usage: Google Admin Reports API, applications/token
# --------------------------------------------------------------------------

def read_google_reports(path: Path, as_of: date) -> dict[str, dict]:
    """Derive last-used and 30-day active users from token activity events."""
    last_seen: dict[str, date] = {}
    first_seen: dict[str, date] = {}
    recent: dict[str, set[str]] = defaultdict(set)
    cutoff = as_of - timedelta(days=30)

    payload = json.loads(path.read_text(encoding="utf-8"))
    items = payload.get("items", payload) if isinstance(payload, dict) else payload

    for item in items:
        when = _loose_date(item["id"]["time"])
        if when is None:
            continue
        actor = item.get("actor", {}).get("email", "")
        for event in item.get("events", []):
            params = {p["name"]: p.get("value") for p in event.get("parameters", [])}
            client_id = params.get("client_id")
            if not client_id:
                continue
            if when < first_seen.get(client_id, date.max):
                first_seen[client_id] = when
            if event.get("name") not in USE_EVENTS:
                continue
            if when > last_seen.get(client_id, date.min):
                last_seen[client_id] = when
            if when >= cutoff and actor:
                recent[client_id].add(actor)

    usage: dict[str, dict] = {}
    for client_id in set(last_seen) | set(first_seen):
        usage[client_id] = {
            "first_seen": first_seen.get(client_id, as_of).isoformat(),
            "last_used": last_seen[client_id].isoformat() if client_id in last_seen else None,
            "active_users_30d": len(recent.get(client_id, ())),
        }
    return usage


# --------------------------------------------------------------------------
# Enrichments the providers do not give you
# --------------------------------------------------------------------------

def read_publishers(path: Path) -> dict[str, dict]:
    """Publisher identity and verification, which no export includes.

    Google shows verification status on the consent screen but does not expose
    it through the Directory API, so it has to be supplied. Anything missing is
    treated as unverified, which raises the score of every unlisted app.
    """
    out: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            out[row["client_id"]] = {
                "publisher": row.get("publisher", ""),
                "publisherDomain": row.get("publisher_domain", ""),
                "verifiedPublisher": row.get("verified", "").lower() in ("true", "yes", "1"),
                "internal": row.get("internal", "").lower() in ("true", "yes", "1"),
            }
    return out


def read_catalog(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [dict(row) for row in csv.DictReader(fh)]


def read_admins(path: Path) -> list[str]:
    """Accept a GAM admin CSV or a plain list of addresses."""
    text = path.read_text(encoding="utf-8-sig")
    if "," in text.splitlines()[0]:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        key = next((k for k in ("primaryEmail", "User", "userEmail", "email")
                    if rows and k in rows[0]), None)
        if key:
            return sorted({r[key].strip().lower() for r in rows if r.get(key)})
    return sorted({line.strip().lower() for line in text.splitlines() if line.strip()})


# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="tokenledger.collect",
        description="Turn Google Workspace and Okta exports into a tokenledger input set.")
    p.add_argument("--admin-csv", type=Path,
                   help="OAuth token log exported from the Google Admin console")
    p.add_argument("--auto", nargs="?", const="exports", metavar="DIR",
                   help="work out what is in a folder (default: exports) and collect it")
    p.add_argument("--sample", action="store_true",
                   help="build the example tenant from ../samples into tenants/sample")
    p.add_argument("--inspect", type=Path, metavar="CSV",
                   help="report how a CSV parses, write nothing, and exit")
    p.add_argument("--gam-tokens", type=Path, help="CSV from: gam all users print tokens")
    p.add_argument("--manual", type=Path,
                   help="hand-written CSV of one account's connected apps "
                        "(columns: app,scopes,last_used)")
    p.add_argument("--manual-template", type=Path, metavar="PATH",
                   help="write a blank hand-entry CSV, with instructions, and exit")
    p.add_argument("--user", default="me@example.invalid",
                   help="the account --manual describes")
    p.add_argument("--okta-apps", type=Path, help="JSON array from /api/v1/apps")
    p.add_argument("--okta-grants", type=Path, help="JSON array of user grants")
    p.add_argument("--reports", type=Path, help="JSON from the Admin Reports API, applications/token")
    p.add_argument("--publishers", type=Path, help="CSV: client_id,publisher,publisher_domain,verified,internal")
    p.add_argument("--catalog", type=Path, help="CSV: client_id,name,owner,approved_on,last_review,data_classification")
    p.add_argument("--admins", type=Path, help="CSV or list of privileged users")
    p.add_argument("--tenant", default="", help="primary domain, for the directory file")
    p.add_argument("--as-of", default=None, help="collection date, YYYY-MM-DD (default: today)")
    p.add_argument("--out", type=Path, default=Path("tenants/tenant"),
                   help="output directory (default: tenants/tenant)")
    args = p.parse_args(argv)

    if args.auto:
        folder = Path(args.auto)
        if not folder.is_dir():
            print(f"no such folder: {folder}", file=sys.stderr)
            return 2
        chosen, ignored = scan_exports(folder)
        print(f"  {folder}:")
        for kind, path in sorted(chosen.items()):
            print(f"    {kind:<13} {path.name}")
        for path in ignored:
            print(f"    {'not recognised':<13} {path.name}")
        if not any(k in chosen for k in GRANT_SOURCES):
            print()
            print(f"  Nothing in {folder} lists OAuth grants. Expected an OAuth log "
                  f"exported from", file=sys.stderr)
            print("  admin.google.com > Reporting > Audit and investigation > OAuth log "
                  "events.", file=sys.stderr)
            print("  Check one file with: python -m tokenledger.collect --inspect FILE",
                  file=sys.stderr)
            return 2
        forwarded: list[str] = []
        for kind, path in chosen.items():
            forwarded += [KIND_TO_FLAG[kind], str(path)]
        if args.as_of:
            forwarded += ["--as-of", args.as_of]
        if args.user != "me@example.invalid":
            forwarded += ["--user", args.user]
        out = args.out if args.out != Path("tenants/tenant") else Path("tenants") / folder.name
        print()
        sys.stdout.flush()  # keep the file list above the collector's warnings
        return main(forwarded + ["--out", str(out)])

    if args.sample:
        # Deliberately re-enters through the same argument parser: the example
        # tenant is built by the run any operator would type, so a break in the
        # real path breaks the demo too rather than hiding behind it.
        from .samplegen import SAMPLES

        if not (SAMPLES / "sample-oauth-log.csv").exists():
            print(f"no sample exports in {SAMPLES}. Run: python -m tokenledger.samplegen",
                  file=sys.stderr)
            return 2
        out = args.out if args.out != Path("tenants/tenant") else Path("tenants/sample")
        return main([
            "--admin-csv", str(SAMPLES / "sample-oauth-log.csv"),
            "--okta-apps", str(SAMPLES / "sample-okta-apps.json"),
            "--okta-grants", str(SAMPLES / "sample-okta-grants.json"),
            "--publishers", str(SAMPLES / "sample-publishers.csv"),
            "--catalog", str(SAMPLES / "sample-catalog.csv"),
            "--admins", str(SAMPLES / "sample-admins.csv"),
            "--as-of", (args.as_of or AS_OF_SAMPLE),
            "--out", str(out),
        ])

    if args.inspect:
        as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
        try:
            print(inspect_console_csv(args.inspect, as_of))
        except (ValueError, OSError) as exc:
            print(f"cannot read that file: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.manual_template:
        write_manual_template(args.manual_template)
        print(f"wrote {args.manual_template}")
        print("Fill it in, then re-run with --manual", args.manual_template)
        return 0

    if not any([args.admin_csv, args.gam_tokens, args.okta_grants, args.manual]):
        p.error("need at least one grant source: --admin-csv, --gam-tokens, "
                "--okta-grants or --manual")

    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    args.out.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []

    google_items = read_gam_tokens(args.gam_tokens) if args.gam_tokens else []

    console_usage: dict[str, dict] = {}
    if args.admin_csv:
        console_items, console_usage = read_admin_console_csv(args.admin_csv, as_of)
        google_items.extend(console_items)

    manual_usage: dict[str, dict] = {}
    if args.manual:
        for row in read_manual(args.manual, args.user):
            when = row.pop("_last_used", "")
            if when:
                manual_usage[row["clientId"]] = {
                    "first_seen": when,
                    "last_used": when,
                    "active_users_30d": 1 if (as_of - date.fromisoformat(when)).days <= 30 else 0,
                }
            google_items.append(row)
    okta = read_okta(args.okta_apps, args.okta_grants)
    publishers = read_publishers(args.publishers) if args.publishers else {}

    # Fold publisher identity into both sources. Unknown means unverified,
    # which is the safe direction but is not free - it is called out below.
    unknown_publishers = set()
    for row in google_items:
        meta = publishers.get(row["clientId"])
        if meta is None and row.get("publisherDomain"):
            continue  # supplied inline, e.g. by --manual
        if meta is None:
            unknown_publishers.add(row["clientId"])
            meta = {"publisher": row["displayText"], "publisherDomain": "",
                    "verifiedPublisher": False, "internal": False}
        row.update(meta)
    for app in okta["apps"]:
        meta = publishers.get(app["clientId"])
        if meta is None and app.get("publisherDomain"):
            continue
        if meta is None:
            unknown_publishers.add(app["clientId"])
            meta = {"publisher": app["label"], "publisherDomain": "",
                    "verifiedPublisher": False, "internal": False}
        app.update(meta)

    usage = read_google_reports(args.reports, as_of) if args.reports else {}
    usage.update(console_usage)
    usage.update(manual_usage)
    catalog = read_catalog(args.catalog) if args.catalog else []
    admins = read_admins(args.admins) if args.admins else []

    all_clients = ({r["clientId"] for r in google_items}
                   | {g["clientId"] for g in okta["grants"]})
    uninstrumented = sorted(all_clients - set(usage))

    _write(args.out / "google_tokens.json", {
        "kind": "admin#directory#tokenList",
        "exported_at": as_of.isoformat(),
        "items": google_items,
    })
    _write(args.out / "okta_grants.json", {"exported_at": as_of.isoformat(), **okta})
    _write(args.out / "usage.json", usage)
    _write(args.out / "app_catalog.json", {"approved_apps": catalog})
    _write(args.out / "directory.json", {
        "tenant": args.tenant,
        "privileged_users": admins,
    })

    if args.admin_csv:
        first, last = console_window(args.admin_csv)
        if first and last:
            span = (last - first).days
            warnings.append(
                f"This export covers {first} to {last} ({span} days). Applications with "
                f"no activity in that window are reported as never-used, but the audit "
                f"log is not archival - anything older simply is not in the file.")
            if span < 180:
                warnings.append(
                    f"The window is shorter than the {180}-day dormancy threshold, so "
                    f"'dormant' cannot be distinguished from 'recently consented'. "
                    f"Widen the date range in the console and export again.")
        else:
            warnings.append(
                "No usable dates in the export, so nothing can be said about whether "
                "these applications are in use. Add the date column in the console "
                "before downloading.")

    if unknown_publishers:
        warnings.append(
            f"{len(unknown_publishers)} applications have no publisher record, so they will "
            f"score as unverified. Supply --publishers to fix; without it the report "
            f"overstates risk for every legitimate vendor.")
    if uninstrumented:
        warnings.append(
            f"{len(uninstrumented)} applications have no usage telemetry, so they are "
            f"reported as usage-unknown rather than dormant. Supply --reports, or an "
            f"Okta system log, to fill this in.")
    if not catalog:
        warnings.append(
            "No application catalogue supplied, so every app counts as unapproved. "
            "Supply --catalog with your approved list.")
    if not admins:
        warnings.append(
            "No privileged user list supplied, so grants held by admins will not be "
            "flagged. Supply --admins.")

    print(f"wrote {len(all_clients)} applications to {args.out}")
    print(f"  {len(google_items)} Google token rows, {len(okta['grants'])} Okta grant rows")
    print(f"  {len(usage)} with usage telemetry, {len(catalog)} catalogued, {len(admins)} admins")
    for w in warnings:
        print(f"\n  ! {w}", file=sys.stderr)
    print(f"\nnext: python -m tokenledger --fixtures {args.out}")
    return 0


def _write(path: Path, payload: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1)
        fh.write("\n")


if __name__ == "__main__":
    raise SystemExit(main())
