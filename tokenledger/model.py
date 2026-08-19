"""Core data model: what a grant is, and what we observed about it.

Deliberately mirrors phishtriage/findings.py. A Finding is one atomic
observation with evidence attached; a scoring pass turns a pile of Findings
into a number. Keeping those steps separate is what makes the output
auditable - every point in a score traces back to a named rule and a quoted
piece of evidence.

The tool stops at observation. It does not decide what to do about a grant,
and it does not carry a verdict field, because the reader has context it does
not: who owns the vendor, what the contract says, what shipped last week.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import date
from typing import Any

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# What a finding is about. Narrow on purpose: if a new rule does not fit one of
# these, the rule is probably measuring two things at once.
CATEGORIES = [
    "scope",       # what the app is permitted to do
    "publisher",   # who is on the other end of the token
    "usage",       # whether it has been observed in use
    "blast",       # how many people, and which people, consented
    "governance",  # whether it appears in the application catalogue
]


def plural(n: int, word: str, suffix: str = "s") -> str:
    """Count and noun, agreeing. Findings get read aloud in meetings."""
    return f"{n} {word}" if n == 1 else f"{n} {word}{suffix}"


@dataclass(frozen=True)
class Scope:
    """One OAuth scope, resolved against the taxonomy in data/scopes.json.

    `inferred` is True when the scope was not in the taxonomy and a pattern
    rule was used instead. Inferred scopes still score, and every report says
    which ones they are: an unknown scope is a gap in our data, not a fact
    about the application.
    """

    scope: str
    provider: str
    label: str
    domain: str
    access: str          # read | write | full | admin
    tier: int            # 0-5, see data/scopes.json
    restricted: bool
    notes: str = ""
    inferred: bool = False
    inference_reason: str = ""

@dataclass
class Grant:
    """A third-party application holding tokens in the tenant.

    One Grant is one app, aggregated across every user who consented. Both
    Google and Okta return per-user rows; the aggregation happens in ingest.
    """

    app_id: str
    app_name: str
    provider: str                       # google | okta
    publisher: str
    publisher_domain: str
    scopes: list[str]
    users: list[str] = field(default_factory=list)
    privileged_users: list[str] = field(default_factory=list)
    verified_publisher: bool = False
    internal: bool = False              # registered in this tenant
    first_seen: date | None = None
    last_used: date | None = None       # None means never observed in use
    active_users_30d: int = 0
    # Addresses the application was seen calling from. Evidence for a reviewer,
    # never scored - see collect.MAX_IPS_KEPT.
    source_ips: list[str] = field(default_factory=list)
    source_ip_count: int = 0
    # Whether usage telemetry was collected for this app at all. "We looked and
    # saw nothing" and "we never looked" are different facts, and conflating
    # them makes every app in an un-instrumented tenant look abandoned.
    usage_known: bool = True

    @property
    def user_count(self) -> int:
        return len(self.users)

    def days_idle(self, as_of: date) -> int | None:
        if self.last_used is None:
            return None
        return (as_of - self.last_used).days

@dataclass
class Finding:
    """One observation about a grant.

    Negative scores are allowed and are how confirmed-benign signals are
    credited: a verified publisher, a catalogue entry, observed active use. A
    model that can only add points ranks Slack alongside an abandoned PDF
    converter.
    """

    id: str                             # TL-<CAT>-<NNN>, stable across wording changes
    title: str
    category: str
    severity: str
    score: int
    detail: str
    evidence: list[str] = field(default_factory=list)
    confidence: str = "medium"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.index(self.severity)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Assessment:
    """Everything observed about one grant. No recommendation attached."""

    grant: Grant
    resolved_scopes: list[Scope]
    findings: list[Finding]
    score: int
    band: str                           # low | moderate | high | critical
    flags: list[str] = field(default_factory=list)

    @property
    def top_findings(self) -> list[Finding]:
        # Ordered by points, not by severity label: the score is what the
        # reader is looking at, and a +30 sitting under a +15 because of a
        # severity tie reads as a bug.
        return sorted(self.findings, key=lambda f: (-f.score, -f.severity_rank))

    @property
    def max_tier(self) -> int:
        return max((s.tier for s in self.resolved_scopes), default=0)

    def to_dict(self) -> dict[str, Any]:
        g = asdict(self.grant)
        g["first_seen"] = self.grant.first_seen.isoformat() if self.grant.first_seen else None
        g["last_used"] = self.grant.last_used.isoformat() if self.grant.last_used else None
        return {
            "grant": g,
            "score": self.score,
            "band": self.band,
            "flags": self.flags,
            "max_tier": self.max_tier,
            "scopes": [asdict(s) for s in self.resolved_scopes],
            "findings": [f.to_dict() for f in self.findings],
        }
