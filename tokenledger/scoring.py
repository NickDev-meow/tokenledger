"""Turn a Grant into Findings, and Findings into a score.

The score estimates exposure: how much access an application holds, over how
many people, with how much assurance about who is on the other end. It is a
sorting key for a queue of finite attention, not a verdict. A high score can be
entirely expected - a backup tool or an SSPM platform will sit near the top of
any tenant, correctly.

Every rule emits a Finding carrying its own points and its own evidence, so a
score can always be read backwards into the observations that produced it.
Findings describe what an application can do and what was observed about it.
What to do next is the reader's call.
"""

from __future__ import annotations

import math
from datetime import date

from .ingest import catalog_entry, is_consumer_publisher
from .model import Finding, Grant, Scope, plural
from .scopes import IMPERSONATION_SCOPES, PERSISTENCE_SCOPES, taxonomy

# Points contributed by the single most privileged scope an app holds. Exposure
# is bounded by the most capable thing an application can do, not the average
# of its permissions, so this curve is steep at the top end.
TIER_POINTS = {0: 0, 1: 2, 2: 6, 3: 14, 4: 30, 5: 50}

STALE_DAYS = 180
CATALOG_REVIEW_DAYS = 365


def assess_findings(grant: Grant, as_of: date) -> tuple[list[Scope], list[Finding]]:
    scopes = taxonomy().resolve_all(grant.scopes)
    findings: list[Finding] = []

    findings.extend(_scope_findings(grant, scopes))
    findings.extend(_publisher_findings(grant))
    findings.extend(_usage_findings(grant, as_of))
    findings.extend(_blast_findings(grant))
    findings.extend(_governance_findings(grant, as_of))

    return scopes, findings


# --------------------------------------------------------------------------
# scope: what the application is permitted to do
# --------------------------------------------------------------------------

def _scope_findings(grant: Grant, scopes: list[Scope]) -> list[Finding]:
    out: list[Finding] = []
    if not scopes:
        return out

    worst = scopes[0]  # resolve_all sorts by descending tier
    sev = {0: "info", 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}[worst.tier]
    out.append(Finding(
        id="TL-SCOPE-001",
        title=f"Holds tier-{worst.tier} scope: {worst.label}",
        category="scope",
        severity=sev,
        score=TIER_POINTS[worst.tier],
        detail=worst.notes or f"Most privileged scope held: {worst.access} access to {worst.domain}.",
        evidence=[worst.scope],
        confidence="low" if worst.inferred else "high",
    ))

    broad = {s.domain for s in scopes if s.tier >= 3}
    if len(broad) >= 2:
        out.append(Finding(
            id="TL-SCOPE-002",
            title=f"Elevated access spans {len(broad)} data domains",
            category="scope",
            severity="high" if len(broad) >= 3 else "medium",
            score=min(6 * (len(broad) - 1), 18),
            detail="Access to more than one data domain allows records from each to be correlated.",
            evidence=sorted(broad),
        ))

    restricted = [s for s in scopes if s.restricted]
    if len(restricted) > 1:
        out.append(Finding(
            id="TL-SCOPE-003",
            title=f"{len(restricted)} restricted scopes granted",
            category="scope",
            severity="medium",
            score=min(3 * (len(restricted) - 1), 12),
            detail="Restricted scopes are the ones the provider gates behind additional vendor review before an application may request them.",
            evidence=[s.scope for s in restricted[:6]],
        ))

    impersonation = [s for s in scopes if s.scope in IMPERSONATION_SCOPES]
    if impersonation:
        out.append(Finding(
            id="TL-SCOPE-004",
            title="Can originate messages as the user",
            category="scope",
            severity="high",
            score=10,
            detail="Mail or chat sent through this grant originates from the user's own account. It authenticates as that user, so SPF, DKIM and DMARC pass, and internal messages do not traverse the mail gateway.",
            evidence=[s.scope for s in impersonation],
        ))

    persistence = [s for s in scopes if s.scope in PERSISTENCE_SCOPES]
    if persistence:
        out.append(Finding(
            id="TL-SCOPE-005",
            title="Holds a persistence-capable scope",
            category="scope",
            severity="critical",
            score=15,
            detail="Configuration written through this scope remains in place after the token is revoked: forwarding addresses, mailbox delegates, enrolled factors and added signing keys all outlive the grant.",
            evidence=[s.scope for s in persistence],
        ))

    inferred = [s for s in scopes if s.inferred]
    if inferred:
        out.append(Finding(
            id="TL-SCOPE-006",
            title=f"{plural(len(inferred), 'scope')} not in taxonomy, risk inferred",
            category="scope",
            severity="low",
            score=0,  # a gap in our data is not an observation about the app
            detail="Resolved by pattern rule rather than a classified taxonomy entry. Adding it to data/scopes.json makes the next run exact.",
            evidence=[f"{s.scope} ({s.inference_reason})" for s in inferred],
            confidence="low",
        ))

    return out


# --------------------------------------------------------------------------
# publisher: who is on the other end of the token
# --------------------------------------------------------------------------

def _publisher_findings(grant: Grant) -> list[Finding]:
    out: list[Finding] = []

    if grant.internal:
        out.append(Finding(
            id="TL-PUB-001",
            title="First-party application",
            category="publisher",
            severity="info",
            score=-20,
            detail="Registered in this tenant rather than by an external vendor. The token does not leave the organisation.",
            evidence=[grant.publisher],
        ))
        return out

    if not grant.verified_publisher:
        out.append(Finding(
            id="TL-PUB-002",
            title="Unverified publisher",
            category="publisher",
            severity="high",
            score=12,
            detail="The provider has not verified the identity of the party that registered this OAuth client, and the consent screen carries no assurance about it.",
            evidence=[f"{grant.publisher} <{grant.publisher_domain or 'no domain'}>"],
        ))
    else:
        out.append(Finding(
            id="TL-PUB-003",
            title="Verified publisher",
            category="publisher",
            severity="info",
            score=-6,
            detail="Publisher identity has been verified by the provider.",
            evidence=[grant.publisher],
        ))

    if is_consumer_publisher(grant):
        out.append(Finding(
            id="TL-PUB-004",
            title="Publisher registered to a consumer mailbox",
            category="publisher",
            severity="critical",
            score=10,
            detail="The OAuth client is registered to a consumer mailbox domain rather than an organisational one.",
            evidence=[grant.publisher_domain],
        ))

    return out


# --------------------------------------------------------------------------
# usage: what the audit log recorded
# --------------------------------------------------------------------------

def _network_evidence(grant: Grant) -> list[str]:
    """Where the calls came from, phrased as an observation."""
    if not grant.source_ips:
        return []
    shown = ", ".join(grant.source_ips)
    more = grant.source_ip_count - len(grant.source_ips)
    tail = f" (+{more} more)" if more > 0 else ""
    return [f"seen from {plural(grant.source_ip_count, 'address', 'es')}: {shown}{tail}"]


def _usage_findings(grant: Grant, as_of: date) -> list[Finding]:
    out: list[Finding] = []

    if not grant.usage_known:
        # Report the gap and score nothing. An uninstrumented tenant would
        # otherwise read as a tenant full of abandoned applications.
        return [Finding(
            id="TL-USE-004",
            title="No usage telemetry collected",
            category="usage",
            severity="low",
            score=0,
            detail="No usage source was configured for this application, so time since last activity cannot be assessed. Token activity from the Admin Reports API or the Okta system log fills this in.",
            evidence=["no usage source configured for this application"],
            confidence="low",
        )]

    idle = grant.days_idle(as_of)

    if idle is None:
        out.append(Finding(
            id="TL-USE-001",
            title="No recorded use, ever",
            category="usage",
            severity="high",
            score=14,
            detail="Consent was granted, but no activity by this application appears in the retained audit log.",
            evidence=["no API activity in retained audit log"],
        ))
    elif idle > STALE_DAYS:
        out.append(Finding(
            id="TL-USE-002",
            title=f"Idle for {idle} days",
            category="usage",
            severity="medium",
            score=10,
            detail="The token remains valid and the access remains live. No activity has been recorded since the date below.",
            evidence=[f"last observed use {grant.last_used.isoformat()}"]
                     + _network_evidence(grant),
        ))
    elif grant.active_users_30d > 0:
        people = "1 person" if grant.active_users_30d == 1 else f"{grant.active_users_30d} people"
        out.append(Finding(
            id="TL-USE-003",
            title=f"Actively used by {people} in the last 30 days",
            category="usage",
            severity="info",
            score=-8,
            detail="Recorded in use recently, which indicates a current dependency on this application.",
            evidence=[f"last observed use {grant.last_used.isoformat()}"]
                     + _network_evidence(grant),
        ))

    return out


# --------------------------------------------------------------------------
# blast: how many people, and which people
# --------------------------------------------------------------------------

def _blast_findings(grant: Grant) -> list[Finding]:
    out: list[Finding] = []
    n = grant.user_count

    if n > 1:
        # Log scale: the difference between 1 user and 20 is larger than the
        # difference between 200 and 400. Past a point, scope tier dominates.
        points = min(int(round(8 * math.log10(n))), 20)
        out.append(Finding(
            id="TL-BLAST-001",
            title=f"{plural(n, 'user')} consented",
            category="blast",
            severity="medium" if n >= 25 else "low",
            score=points,
            detail="Each consenting user contributes the data reachable from their own account to what this application can access.",
            evidence=grant.users[:5] + ([f"...and {n - 5} more"] if n > 5 else []),
        ))

    if grant.privileged_users:
        out.append(Finding(
            id="TL-BLAST-002",
            title=f"{plural(len(grant.privileged_users), 'privileged user')} consented",
            category="blast",
            severity="critical",
            score=15,
            detail="Privileged accounts can reach data and configuration that ordinary accounts cannot, so a grant held by one covers more than the same grant held by a standard user.",
            evidence=grant.privileged_users[:5],
        ))

    return out


# --------------------------------------------------------------------------
# governance: what the application catalogue records
# --------------------------------------------------------------------------

def _governance_findings(grant: Grant, as_of: date) -> list[Finding]:
    out: list[Finding] = []
    entry = catalog_entry(grant)

    if entry is None:
        out.append(Finding(
            id="TL-GOV-001",
            title="Not in the approved application catalogue",
            category="governance",
            severity="medium",
            score=8,
            detail="No catalogue entry exists, so there is no recorded owner, review date, or data classification for this application.",
            evidence=[f"{grant.app_name} ({grant.app_id})"],
        ))
        return out

    out.append(Finding(
        id="TL-GOV-002",
        title="Approved in the application catalogue",
        category="governance",
        severity="info",
        score=-25,
        detail=f"Catalogue entry present, owned by {entry.get('owner', 'unknown')}.",
        evidence=[f"approved {entry.get('approved_on', 'unknown')}, classification {entry.get('data_classification', 'unset')}"],
    ))

    last_review = entry.get("last_review")
    if last_review:
        age = (as_of - date.fromisoformat(last_review)).days
        if age > CATALOG_REVIEW_DAYS:
            out.append(Finding(
                id="TL-GOV-003",
                title=f"Catalogue review is {age} days old",
                category="governance",
                severity="low",
                score=8,
                detail="Applications can add scopes between reviews, so the approval on file may not describe the access the application currently holds.",
                evidence=[f"last reviewed {last_review}"],
            ))

    return out


# --------------------------------------------------------------------------

def total_score(findings: list[Finding]) -> int:
    """Sum, floored at zero.

    Credits can offset points but never produce a negative total: an
    application with confirmed-benign signals should be able to reach zero, not
    to rank below one that holds no notable scopes at all.
    """
    return max(0, sum(f.score for f in findings))


def band_for(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "moderate"
    return "low"
