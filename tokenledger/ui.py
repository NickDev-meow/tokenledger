"""Interactive console interface.

The flag-driven CLI is fine once you know the flags, which is a bad property
for a tool somebody opens twice a year. This is the same analysis behind a
menu: numbers pick things, `b` goes back, `q` quits.

The tool reads. It ranks applications by score, reports the conditions it
observed, and shows what revoking one would call - as text, for a person who
has decided to. There is no credential handling and no HTTP client anywhere in
the package.
"""

from __future__ import annotations

import os
import shutil
import sys
from datetime import date
from pathlib import Path

from . import ingest, report
from .model import Assessment
from .scopes import taxonomy
from .signals import FLAGS, FLAG_ORDER, revocation_commands

# ---------------------------------------------------------------- colour

RESET, BOLD, DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"
RED, YELLOW, CYAN, GREEN, GREY, WHITE = (
    "\x1b[91m", "\x1b[93m", "\x1b[36m", "\x1b[32m", "\x1b[90m", "\x1b[97m")

BAND_COLOUR = {"critical": RED, "high": YELLOW, "moderate": CYAN, "low": GREEN}

# Shown instead of a folder name when the bundled example tenant is loaded.
# "fixtures" is a word for programmers; somebody opening this for the first
# time needs to be told, on the screen they are looking at, that none of this
# is their data.
SAMPLE_LABEL = "SAMPLE DATA"


def _prepare_stdout() -> bool:
    """Make the console take UTF-8, and report whether it actually did.

    A fresh cmd.exe is code page 850 or 437 and cannot encode a box-drawing
    character at all - printing one raises UnicodeEncodeError and takes the
    whole tool down. So: ask Windows for UTF-8, ask Python to re-encode its
    stdout, then test rather than assume, and fall back to ASCII if the test
    fails. errors="replace" is the belt to that braces: a stray character in a
    vendor name must never crash a review.
    """
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    encoding = getattr(sys.stdout, "encoding", "") or "ascii"
    try:
        "─█".encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _enable_ansi() -> bool:
    """Turn on virtual terminal processing so Windows consoles render colour."""
    if not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        # 7 is STD_OUTPUT_HANDLE; 0x0004 is ENABLE_VIRTUAL_TERMINAL_PROCESSING.
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


class Screen:
    def __init__(self) -> None:
        self.colour = _enable_ansi()
        self.unicode = _prepare_stdout()
        self.hbar = "─" if self.unicode else "-"
        self.block = "█" if self.unicode else "#"

    @property
    def width(self) -> int:
        return min(shutil.get_terminal_size((100, 30)).columns, 100)

    def c(self, text: str, *codes: str) -> str:
        if not self.colour or not codes:
            return text
        return "".join(codes) + text + RESET

    def clear(self) -> None:
        # Redirected output has no screen to clear, and shelling out to cls
        # from a test or a pipe is just noise.
        if not sys.stdout.isatty():
            return
        if self.colour:
            sys.stdout.write("\x1b[2J\x1b[H")
        else:
            os.system("cls" if os.name == "nt" else "clear")

    def rule(self, char: str | None = None) -> None:
        print(self.c((char or self.hbar) * self.width, GREY))

    def title(self, text: str, subtitle: str = "") -> None:
        self.clear()
        print()
        print("  " + self.c(text, BOLD, WHITE) +
              ("  " + self.c(subtitle, GREY) if subtitle else ""))
        self.rule()

    def pause(self) -> None:
        print()
        try:
            input(self.c("  press enter to go back ", GREY))
        except EOFError:
            pass

    def ask(self, prompt: str) -> str:
        try:
            return input(self.c(prompt, BOLD, WHITE)).strip()
        except EOFError:
            return ""


def wrap(text: str, width: int, indent: str = "") -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(indent + cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(indent + cur)
    return lines


# ---------------------------------------------------------------- views

def summary_screen(s: Screen, items: list[Assessment], as_of: date,
                   source: str) -> None:
    s.title("OAUTH GRANT LEDGER", f"{source}   as of {as_of.isoformat()}")

    users = len({u for a in items for u in a.grant.users})
    print()
    if source == SAMPLE_LABEL:
        print(s.c("   Example data for a fictional company. None of this is yours.", YELLOW))
        print(s.c("   Menu option 5 loads a tenant you have collected.", GREY))
        print()
    print(f"   {s.c(str(len(items)), BOLD, WHITE)} applications hold live tokens "
          f"across {s.c(str(users), BOLD, WHITE)} users")
    print()

    total = max(len(items), 1)
    for band in ("critical", "high", "moderate", "low"):
        n = sum(1 for a in items if a.band == band)
        bar = s.block * max(int(round(n / total * 24)), 1 if n else 0)
        colour = BAND_COLOUR[band]
        print(f"   {s.c(band.ljust(10), colour)} {s.c(f'{n:>3}', BOLD, colour)}  "
              f"{s.c(bar, colour)}")
    print()


def menu_screen(s: Screen, items: list[Assessment], as_of: date, source: str) -> str:
    summary_screen(s, items, as_of, source)
    s.rule()
    print()
    entries = [
        ("1", f"Open the ranked list ({len(items)})"),
        ("2", "What the conditions mean"),
        ("3", "Scope taxonomy"),
        ("4", "Save report to a file"),
        ("5", "Load a different tenant"),
    ]
    for key, label in entries:
        print(f"   {s.c(key, BOLD, WHITE)}  {label}")
    print(f"   {s.c('/', BOLD, WHITE)}  {s.c('search by name', GREY)}")
    print(f"   {s.c('q', BOLD, WHITE)}  {s.c('quit', GREY)}")
    print()
    print(s.c("   This tool only reads. It holds no credentials and revokes nothing.", GREY))
    print()
    return s.ask("   > ").lower()


def list_screen(s: Screen, items: list[Assessment], as_of: date, heading: str) -> None:
    while True:
        s.title(heading, f"{len(items)} application(s), ranked by score")
        if not items:
            print()
            print(s.c("   Nothing matches.", GREY))
            s.pause()
            return

        print()
        print(s.c("     #  SCORE  APPLICATION                 USERS  LAST USED   CONDITIONS",
                  GREY))
        print()
        for i, a in enumerate(items, 1):
            colour = BAND_COLOUR[a.band]
            flags = " ".join(a.flags[:3])
            if len(a.flags) > 3:
                flags += f" +{len(a.flags) - 3}"
            print(f"   {i:>3}  {s.c(f'{a.score:>5}', BOLD, colour)}  "
                  f"{a.grant.app_name[:25].ljust(27)}"
                  f"{a.grant.user_count:>5}  "
                  f"{report.last_used_text(a, as_of).ljust(10)}  {s.c(flags, GREY)}")
        print()
        choice = s.ask("   number to open, b to go back > ").lower()
        if choice in ("b", "q", ""):
            return
        if choice.isdigit() and 1 <= int(choice) <= len(items):
            detail_screen(s, items[int(choice) - 1], as_of)


def detail_screen(s: Screen, a: Assessment, as_of: date) -> None:
    g = a.grant
    colour = BAND_COLOUR[a.band]
    s.title(g.app_name, f"{a.band.upper()}  score {a.score}")

    print()
    print(f"   {s.c('Publisher  ', GREY)}{g.publisher} "
          f"{s.c('<' + (g.publisher_domain or 'no domain') + '>', GREY)}")
    print(f"   {s.c('Consented  ', GREY)}{g.user_count} users"
          f"{s.c(f'  ({len(g.privileged_users)} privileged)', RED) if g.privileged_users else ''}")
    print(f"   {s.c('Last used  ', GREY)}{report.last_used_text(a, as_of)}")
    entry = ingest.catalog_entry(g)
    print(f"   {s.c('Catalogue  ', GREY)}"
          f"{'owned by ' + entry.get('owner', 'unknown') if entry else 'no entry'}")
    print()
    print(f"   {s.c('Conditions', GREY)}")
    for flag in a.flags:
        print(f"     {s.c(flag.ljust(20), CYAN)} {s.c(FLAGS[flag], GREY)}")
    print()

    s.rule()
    print("  " + s.c("SCOPES", BOLD, WHITE))
    print()
    for sc in a.resolved_scopes:
        tier_colour = (RED if sc.tier >= 5 else YELLOW if sc.tier >= 4
                       else CYAN if sc.tier >= 3 else GREY)
        marks = ("R" if sc.restricted else " ") + ("?" if sc.inferred else " ")
        print(f"   {s.c(f'tier {sc.tier}', BOLD, tier_colour)} {s.c(marks, GREY)} "
              f"{sc.label[:32].ljust(34)} {s.c(sc.scope, GREY)}")
    print()

    s.rule()
    print("  " + s.c("FINDINGS", BOLD, WHITE))
    print()
    for f in a.top_findings:
        sign = "+" if f.score > 0 else ""
        pts = s.c(f"{sign}{f.score:>3}", BOLD, RED if f.score > 0 else GREEN)
        print(f"   [{pts}] {s.c(f.id, GREY)}  {f.title}")
        for line in wrap(f.detail, s.width - 12, "         "):
            print(s.c(line, GREY))
        for ev in f.evidence[:4]:
            print(s.c(f"         > {ev}", DIM, GREY))
        print()

    s.rule()
    print("  " + s.c("REVOKING THIS", BOLD, WHITE) +
          s.c("   for a person who has decided to", GREY))
    print()
    for cmd in revocation_commands(a):
        print(f"   {s.c(cmd, CYAN)}")
    print()
    print(s.c("   tokenledger does not run these. It has no credentials and no", GREY))
    print(s.c("   write path; this is reference text to copy if you choose to.", GREY))

    s.pause()


def flags_screen(s: Screen, shown: list[Assessment]) -> None:
    s.title("CONDITIONS", "what each one records, and how many applications have it")
    tally: dict[str, int] = {}
    for a in shown:
        for f in a.flags:
            tally[f] = tally.get(f, 0) + 1
    print()
    for flag in FLAG_ORDER:
        n = tally.get(flag, 0)
        colour = WHITE if n else GREY
        print(f"   {s.c(f'{n:>3}', BOLD, colour)}  {s.c(flag.ljust(20), CYAN if n else GREY)} "
              f"{s.c(FLAGS[flag], GREY)}")
    print()
    print(s.c("   Conditions are observations, not rankings. Whether one outweighs", GREY))
    print(s.c("   another depends on context this tool does not have.", GREY))
    s.pause()


def taxonomy_screen(s: Screen) -> None:
    t = taxonomy()
    s.title("SCOPE TAXONOMY", f"v{t.version}   {len(t)} classified scopes")
    print()
    entries = [t.resolve(x) for x in t.known_scopes]
    for tier in (5, 4, 3, 2, 1, 0):
        at_tier = [e for e in entries if e.tier == tier]
        if not at_tier:
            continue
        colour = RED if tier >= 5 else YELLOW if tier >= 4 else CYAN if tier >= 3 else GREY
        print(f"   {s.c(f'TIER {tier}', BOLD, colour)}  {s.c(t.tiers[str(tier)], GREY)}")
        for e in at_tier:
            print(f"      {s.c('R' if e.restricted else ' ', RED)} {e.label[:32].ljust(34)} "
                  f"{s.c(e.scope, GREY)}")
        print()
    s.pause()


REPORTS_DIR = "reports"
TENANTS_DIR = "tenants"


def save_screen(s: Screen, items: list[Assessment], as_of: date) -> None:
    folder = Path.cwd() / REPORTS_DIR
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"tokenledger-{as_of.isoformat()}.txt"
    path.write_text(report.render(items, as_of, verbose=True), encoding="utf-8")
    s.title("REPORT SAVED")
    print()
    print(f"   {s.c(str(path), BOLD, WHITE)}")
    print()
    print(s.c("   Full detail, every finding, every piece of evidence.", GREY))
    s.pause()


def search_screen(s: Screen, items: list[Assessment], as_of: date) -> None:
    needle = s.ask("   search > ").lower()
    if not needle:
        return
    hits = [a for a in items if needle in a.grant.app_name.lower()
            or needle in a.grant.publisher.lower()]
    list_screen(s, hits, as_of, f'SEARCH: "{needle}"')


# ---------------------------------------------------------------- loop

def run(items: list[Assessment], as_of: date, source: str) -> int:
    from .signals import assess_all

    s = Screen()

    while True:
        try:
            choice = menu_screen(s, items, as_of, source)
        except KeyboardInterrupt:
            print()
            return 0

        try:
            if choice in ("q", "quit", "exit"):
                s.clear()
                return 0
            if choice == "1":
                list_screen(s, items, as_of, "RANKED BY SCORE")
            elif choice == "2":
                flags_screen(s, items)
            elif choice == "3":
                taxonomy_screen(s)
            elif choice == "4":
                save_screen(s, items, as_of)
            elif choice == "5":
                loaded = _load_prompt(s)
                if loaded is not None:
                    items, source = assess_all(loaded[0], as_of), loaded[1]
            elif choice in ("/", "s", "search"):
                search_screen(s, items, as_of)
        except KeyboardInterrupt:
            continue


def collected_tenants(root: Path | None = None) -> list[Path]:
    """Tenant folders that actually contain something the analyser can read."""
    base = (root or Path.cwd()) / TENANTS_DIR
    if not base.is_dir():
        return []
    return sorted(p for p in base.iterdir()
                  if p.is_dir() and (p / "google_tokens.json").exists())


def _load_prompt(s: Screen) -> tuple[list, str] | None:
    found = collected_tenants()
    s.title("LOAD A TENANT", f"folders in .\\{TENANTS_DIR}, written by the collector")
    print()
    if found:
        for i, path in enumerate(found, 1):
            print(f"   {s.c(str(i), BOLD, WHITE)}  {path.name}")
    else:
        print(s.c(f"   Nothing collected yet. The {TENANTS_DIR} folder is empty.", GREY))
        print(s.c("   Run my-account.bat, or tokenledger.collect, to fill it.", GREY))
    print()
    raw = s.ask("   number, or a path (blank to cancel) > ").strip('"')
    if not raw:
        return None
    if raw.isdigit() and 1 <= int(raw) <= len(found):
        raw = str(found[int(raw) - 1])
    try:
        grants = ingest.load_tenant(raw)
    except (FileNotFoundError, NotADirectoryError, KeyError, ValueError) as exc:
        print()
        print(s.c(f"   could not read that: {exc}", RED))
        s.pause()
        return None
    return grants, Path(raw).name
