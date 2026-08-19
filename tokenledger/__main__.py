"""Command line entry point.

Run it with no arguments and you get the interactive ledger: a menu and a
ranked list.

    python -m tokenledger

The flags produce the same analysis without the menu, for scripting and
scheduled runs. They also take over automatically when output is piped or
redirected, so a scheduled job never blocks on a prompt nobody is there to
answer.

    python -m tokenledger --report
    python -m tokenledger --explain "App Name"
    python -m tokenledger --json

This tool reads. It holds no credentials, has no HTTP client, and revokes
nothing. Where a report shows revocation commands, they are reference text for
a person who has decided to run them.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import ingest, report
from .scopes import taxonomy
from .signals import FLAGS, assess_all

TENANTS_DIR = Path("tenants")
SAMPLE_NAME = "sample"


def _tenants() -> list[Path]:
    """Collected tenant folders, most recently written first."""
    if not TENANTS_DIR.is_dir():
        return []
    found = [p for p in TENANTS_DIR.iterdir()
             if p.is_dir() and (p / "google_tokens.json").exists()]
    return sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)


def _collectable_exports() -> tuple[Path, list[Path]]:
    """The exports folder, and the files in it that carry OAuth grants."""
    from . import collect

    folder = Path("exports")
    if not folder.is_dir():
        return folder, []
    chosen, _ = collect.scan_exports(folder)
    return folder, [p for k, p in chosen.items() if k in collect.GRANT_SOURCES]


def _exports_are_newer(tenant: Path) -> bool:
    """True when something was downloaded after the last collection.

    Without this the tool would only ever notice new exports on a machine that
    had never collected anything - so the second time you download a report,
    double-clicking would quietly re-open last month's ledger.
    """
    _folder, sources = _collectable_exports()
    if not sources:
        return False
    try:
        collected = tenant.stat().st_mtime
    except OSError:
        return True
    return max(p.stat().st_mtime for p in sources) > collected


def _offer_to_collect(have_existing: bool) -> int:
    """Ask before reading the exports folder. Files arriving is not consent."""
    from . import collect

    folder, sources = _collectable_exports()
    print()
    if have_existing:
        print(f"  {folder} has files newer than the last collection:")
        for p in sources:
            print(f"      {p.name}")
        offer, argv = "Collect them now? [Y/n] ", ["--auto", str(folder)]
    elif sources:
        print("  Nothing collected yet - the tenants folder is empty.")
        print()
        print(f"  There are exports in {folder} that look collectable.")
        offer, argv = "Collect them now? [Y/n] ", ["--auto", str(folder)]
    else:
        print("  Nothing collected yet - the tenants folder is empty.")
        print()
        print("  To use your own data, put an Admin console OAuth log in exports/ and")
        print("  run this again. To try it with example data instead:")
        print("      python -m tokenledger.collect --sample")
        offer, argv = "Build the example tenant now? [Y/n] ", ["--sample"]
    print()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return 2
    try:
        answer = input(f"  {offer}").strip().lower()
    except EOFError:
        return 2
    if answer and not answer.startswith("y"):
        return 2
    print()
    return collect.main(argv)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="tokenledger",
        description="An inventory of OAuth grants in Google Workspace and Okta. "
                    "Reads only. Run with no arguments for the interactive version.")
    p.add_argument("--fixtures", default=None, metavar="DIR",
                   help="a collected tenant folder (default: the newest under tenants/)")
    p.add_argument("--as-of", default=None,
                   help="evaluation date, YYYY-MM-DD (default: today)")
    p.add_argument("--ui", action="store_true", help="force the interactive interface")
    p.add_argument("--report", action="store_true", help="print the ledger as text")
    p.add_argument("--verbose", action="store_true", help="include full detail for every row")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--explain", metavar="APP", help="full detail on one application")
    p.add_argument("--taxonomy", action="store_true", help="print taxonomy coverage and exit")
    p.add_argument("--flags", action="store_true", help="print the condition vocabulary and exit")
    args = p.parse_args(argv)

    if args.flags:
        for name, meaning in FLAGS.items():
            print(f"  {name:<20} {meaning}")
        return 0

    if args.taxonomy:
        t = taxonomy()
        print(f"scope taxonomy v{t.version}: {len(t)} classified scopes")
        for s in t.known_scopes:
            e = t.resolve(s)
            print(f"  tier {e.tier}  {'R' if e.restricted else ' '}  {e.domain:<9} {s}")
        return 0

    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()

    source = Path(args.fixtures) if args.fixtures else None
    if source is None:
        found = _tenants()
        if not found or _exports_are_newer(found[0]):
            rc = _offer_to_collect(bool(found))
            if rc != 0 and not found:
                return rc
            found = _tenants() or found
        source = found[0]

    try:
        grants = ingest.load_tenant(source)
    except FileNotFoundError as exc:
        print(f"tokenledger: cannot read tenant export: {exc}", file=sys.stderr)
        return 2

    assessments = assess_all(grants, as_of)

    # Interactive unless a specific output was asked for, and only when there
    # is a terminal on the other end to be interactive with.
    wants_text = any([args.report, args.verbose, args.json, args.explain])
    if args.ui or (not wants_text and sys.stdout.isatty()):
        from . import ui
        return ui.run(assessments, as_of, _source_label(source))

    if args.explain:
        needle = args.explain.lower()
        hits = [a for a in assessments if needle in a.grant.app_name.lower()]
        if not hits:
            print(f"tokenledger: no application matching {args.explain!r}", file=sys.stderr)
            return 1
        for a in hits:
            print(report.grant_block(a, as_of, verbose=True))
        return 0

    if args.json:
        print(report.render_json(assessments, as_of))
        return 0

    if _is_sample(source):
        print("  NOTE: example data for a fictional company. None of this is yours.")
        print("  Built from samples/. Collect your own with:")
        print("    python -m tokenledger.collect --admin-csv exports/oauth-log.csv --out tenants/work")
        print()
    print(report.render(assessments, as_of, verbose=args.verbose))
    return 0


def _is_sample(source: Path) -> bool:
    return Path(source).name == SAMPLE_NAME


def _source_label(source: Path) -> str:
    from .ui import SAMPLE_LABEL

    return SAMPLE_LABEL if _is_sample(source) else Path(source).name


if __name__ == "__main__":
    raise SystemExit(main())
