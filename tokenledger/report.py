"""Render the ledger for a reader.

One list, ranked by score, with the conditions that were true for each row
shown beside it. There is no recommended-action column: the flags are the
observations, and what they add up to depends on context the tool does not
have.

Evidence is quoted verbatim so a reader can disagree with a score without
rerunning anything.
"""

from __future__ import annotations

import json
from datetime import date

from .ingest import catalog_entry
from .model import Assessment, plural
from .signals import FLAGS, revocation_commands

_BAND_MARK = {"critical": "!!", "high": "! ", "moderate": "~ ", "low": "  "}


def _rule(char: str = "-", width: int = 78) -> str:
    return char * width


def _wrap(text: str, width: int = 74, indent: str = "") -> list[str]:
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


def last_used_text(a: Assessment, as_of: date) -> str:
    g = a.grant
    if not g.usage_known:
        return "unknown"
    idle = g.days_idle(as_of)
    if idle is None:
        return "never"
    if g.active_users_30d:
        return f"{g.active_users_30d} active"
    return f"{idle}d ago"


def summary(assessments: list[Assessment], as_of: date) -> str:
    lines: list[str] = []
    users = len({u for a in assessments for u in a.grant.users})
    bands = {b: sum(1 for a in assessments if a.band == b)
             for b in ("critical", "high", "moderate", "low")}

    lines.append(_rule("="))
    lines.append(f"  OAUTH GRANT LEDGER - as of {as_of.isoformat()}")
    lines.append(_rule("="))
    lines.append("")
    lines.append(f"  {len(assessments)} applications hold live tokens, across {users} users.")
    lines.append("")
    lines.append(f"  critical {bands['critical']:>3}    high {bands['high']:>3}    "
                 f"moderate {bands['moderate']:>3}    low {bands['low']:>3}")
    lines.append("")

    # Flag prevalence, so the shape of the tenant is visible before any
    # individual row is read.
    tally: dict[str, int] = {}
    for a in assessments:
        for f in a.flags:
            tally[f] = tally.get(f, 0) + 1
    if tally:
        lines.append("  conditions observed:")
        for flag, n in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"    {n:>3}  {flag:<20} {FLAGS[flag]}")
        lines.append("")
    return "\n".join(lines)


def table(assessments: list[Assessment], as_of: date) -> str:
    lines = [
        _rule("="),
        "  RANKED BY SCORE",
        _rule("="),
        "",
        "    #  SCORE  APPLICATION                  USERS  LAST USED   CONDITIONS",
        "",
    ]
    for i, a in enumerate(assessments, 1):
        flags = " ".join(a.flags[:3])
        if len(a.flags) > 3:
            flags += f" +{len(a.flags) - 3}"
        lines.append(
            f"  {i:>3}  {a.score:>5}  {a.grant.app_name[:26].ljust(28)}"
            f"{a.grant.user_count:>5}  {last_used_text(a, as_of).ljust(10)}  {flags}")
    lines.append("")
    return "\n".join(lines)


def grant_block(a: Assessment, as_of: date, verbose: bool = True) -> str:
    g = a.grant
    lines: list[str] = []
    lines.append(f"{_BAND_MARK[a.band]}{g.app_name}   [{a.score}] {a.band.upper()}")
    lines.append(f"   {g.publisher} <{g.publisher_domain or 'no domain'}>")
    lines.append(f"   {plural(g.user_count, 'user')}"
                 f"{f', {len(g.privileged_users)} privileged' if g.privileged_users else ''}"
                 f", last used {last_used_text(a, as_of)}"
                 f", {'catalogued' if catalog_entry(g) else 'not catalogued'}"
                 f", max tier {a.max_tier}")
    lines.append("")
    lines.append("   conditions:")
    for flag in a.flags:
        lines.append(f"     {flag:<20} {FLAGS[flag]}")
    if not a.flags:
        lines.append("     none recorded")
    lines.append("")

    lines.append("   scopes:")
    for sc in a.resolved_scopes:
        marks = ("R" if sc.restricted else " ") + ("?" if sc.inferred else " ")
        lines.append(f"     tier {sc.tier} {marks} {sc.label[:34].ljust(36)} {sc.scope}")
    lines.append("")

    lines.append("   findings:")
    shown = a.top_findings if verbose else [f for f in a.top_findings if f.score > 0][:4]
    for f in shown:
        sign = "+" if f.score > 0 else ""
        lines.append(f"     [{sign}{f.score:>3}] {f.id}  {f.title}")
        if verbose:
            for line in _wrap(f.detail, width=66, indent="            "):
                lines.append(line)
            for ev in f.evidence[:4]:
                lines.append(f"            > {ev}")
            lines.append("")

    if verbose:
        lines.append("   revoking this would run, for a person who decided to:")
        for cmd in revocation_commands(a):
            lines.append(f"     {cmd}")
        lines.append("     tokenledger does not run these and holds no credentials.")
        lines.append("")
    lines.append("")
    return "\n".join(lines)


def render(assessments: list[Assessment], as_of: date, verbose: bool = False) -> str:
    out = [summary(assessments, as_of), table(assessments, as_of)]
    if verbose:
        out.append(_rule("="))
        out.append("  DETAIL")
        out.append(_rule("="))
        out.append("")
        for a in assessments:
            out.append(grant_block(a, as_of, verbose=True))
    return "\n".join(out)


def render_json(assessments: list[Assessment], as_of: date) -> str:
    return json.dumps({
        "as_of": as_of.isoformat(),
        "count": len(assessments),
        "assessments": [a.to_dict() for a in assessments],
    }, indent=2)
