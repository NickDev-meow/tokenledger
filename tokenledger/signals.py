"""Conditions observed about a grant, and the commands to revoke one.

A flag is a factual condition that held true when the tenant was collected -
"no recorded activity in 180 days", "not present in the catalogue". Flags do
not rank, recommend, or weigh each other. Whether "unapproved" matters more
than "active-use" depends on things this tool cannot see, so it reports both
and stops.

revocation_commands() writes out what revoking a grant would call. It is a
string, printed for a reader. Nothing in this package can execute it: there is
no credential handling and no HTTP client anywhere in the source.
"""

from __future__ import annotations

from datetime import date

from .ingest import catalog_entry, is_consumer_publisher
from .model import Assessment, Grant, Scope
from .scopes import IMPERSONATION_SCOPES, PERSISTENCE_SCOPES
from .scoring import CATALOG_REVIEW_DAYS, STALE_DAYS, assess_findings, band_for, total_score

# The full vocabulary, with the condition each one records. Displayed verbatim
# so nobody has to read the source to find out what a flag means.
FLAGS: dict[str, str] = {
    "never-used": "no recorded activity in the retained audit log",
    "dormant": f"no recorded activity in the last {STALE_DAYS} days",
    "active-use": "observed in use within the last 30 days",
    "usage-unknown": "no usage telemetry was collected for this application",
    "unapproved": "not present in the application catalogue",
    "stale-review": f"catalogue review older than {CATALOG_REVIEW_DAYS} days",
    "unverified": "publisher not verified by the provider",
    "consumer-publisher": "OAuth client registered to a consumer mailbox domain",
    "first-party": "registered in this tenant",
    "privileged-users": "consented to by one or more privileged accounts",
    "admin-scope": "holds a tenant administration scope",
    "persistence-scope": "holds a scope whose configuration outlives the token",
    "impersonation-scope": "can originate mail or chat as the consenting user",
    "broad-scope": "elevated access spanning two or more data domains",
    "inferred-scope": "holds a scope not present in the taxonomy",
}

FLAG_ORDER = list(FLAGS)


def compute_flags(grant: Grant, scopes: list[Scope], as_of: date) -> list[str]:
    found: set[str] = set()

    if not grant.usage_known:
        found.add("usage-unknown")
    else:
        idle = grant.days_idle(as_of)
        if idle is None:
            found.add("never-used")
        elif idle > STALE_DAYS:
            found.add("dormant")
        if grant.active_users_30d > 0:
            found.add("active-use")

    entry = catalog_entry(grant)
    if entry is None:
        found.add("unapproved")
    elif entry.get("last_review"):
        age = (as_of - date.fromisoformat(entry["last_review"])).days
        if age > CATALOG_REVIEW_DAYS:
            found.add("stale-review")

    if grant.internal:
        found.add("first-party")
    else:
        if not grant.verified_publisher:
            found.add("unverified")
        if is_consumer_publisher(grant):
            found.add("consumer-publisher")

    if grant.privileged_users:
        found.add("privileged-users")

    if any(s.domain == "admin" and s.access == "admin" for s in scopes):
        found.add("admin-scope")
    if any(sc in PERSISTENCE_SCOPES for sc in grant.scopes):
        found.add("persistence-scope")
    if any(sc in IMPERSONATION_SCOPES for sc in grant.scopes):
        found.add("impersonation-scope")
    if len({s.domain for s in scopes if s.tier >= 3}) >= 2:
        found.add("broad-scope")
    if any(s.inferred for s in scopes):
        found.add("inferred-scope")

    return [f for f in FLAG_ORDER if f in found]


def assess(grant: Grant, as_of: date) -> Assessment:
    scopes, findings = assess_findings(grant, as_of)
    score = total_score(findings)
    return Assessment(
        grant=grant,
        resolved_scopes=scopes,
        findings=findings,
        score=score,
        band=band_for(score),
        flags=compute_flags(grant, scopes, as_of),
    )


def assess_all(grants: list[Grant], as_of: date) -> list[Assessment]:
    out = [assess(g, as_of) for g in grants]
    out.sort(key=lambda a: (-a.score, a.grant.app_name.lower()))
    return out


# --------------------------------------------------------------------------

MAX_SHOWN_USERS = 6


def revocation_commands(a: Assessment) -> list[str]:
    """What revoking this grant would call, one line per consenting user.

    Printed as reference, not run. Revocation is per user because that is how
    both providers model it: the grant belongs to the person who consented, so
    removing an application from a tenant means removing every user's token.
    """
    lines: list[str] = []
    users = a.grant.users[:MAX_SHOWN_USERS]
    for user in users:
        if a.grant.provider == "google":
            lines.append(f"gam user {user} delete token clientid {a.grant.app_id}")
        else:
            lines.append(f"DELETE /api/v1/users/{user}/clients/{a.grant.app_id}/grants")
    remaining = a.grant.user_count - len(users)
    if remaining > 0:
        lines.append(f"... and the same for {remaining} more user(s)")
    return lines
