"""Loader and resolver for the scope taxonomy in data/scopes.json.

The taxonomy is the interpretive part of this tool. Google and Okta both
report that an app holds `.../auth/gmail.settings.sharing`; neither states that
the scope can install a mail forwarding rule which remains after the token is
revoked. That mapping lives here, in data rather than in code, so it can be
reviewed and diffed by someone who is not editing Python.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .model import Scope

DATA_DIR = Path(__file__).parent / "data"

# Scopes whose effects persist after the token is gone. Revoking the grant does
# not undo configuration written through them.
PERSISTENCE_SCOPES = {
    "https://www.googleapis.com/auth/gmail.settings.sharing",
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/admin.directory.user",
    "https://www.googleapis.com/auth/admin.directory.user.security",
    "https://www.googleapis.com/auth/admin.directory.rolemanagement",
    "okta.apps.manage",
    "okta.policies.manage",
    "okta.factors.manage",
    "okta.trustedOrigins.manage",
    "okta.authorizationServers.manage",
    "okta.eventHooks.manage",
    "okta.roles.manage",
}

# Scopes that let the application originate content from the user's own
# account, so the resulting messages authenticate as that user.
IMPERSONATION_SCOPES = {
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://mail.google.com/",
    "https://www.googleapis.com/auth/chat.messages",
}


class Taxonomy:
    def __init__(self, raw: dict) -> None:
        self.version: str = raw["version"]
        self.tiers: dict[str, str] = raw["tiers"]
        self._rules: list[dict] = raw["inference_rules"]
        self._by_scope: dict[str, Scope] = {}
        for entry in raw["scopes"]:
            self._by_scope[entry["scope"]] = Scope(
                scope=entry["scope"],
                provider=entry["provider"],
                label=entry["label"],
                domain=entry["domain"],
                access=entry["access"],
                tier=entry["tier"],
                restricted=entry["restricted"],
                notes=entry.get("notes", ""),
            )

    def __len__(self) -> int:
        return len(self._by_scope)

    @property
    def known_scopes(self) -> list[str]:
        return sorted(self._by_scope)

    def resolve(self, scope: str) -> Scope:
        """Return the taxonomy entry for `scope`, inferring one if unknown.

        Inference exists because vendors ship new scopes faster than any list
        is maintained. An unknown scope scored as zero would be silently
        wrong; an inferred score is approximate and says so.
        """
        hit = self._by_scope.get(scope)
        if hit is not None:
            return hit

        lowered = scope.lower()
        for rule in self._rules:
            contains = rule.get("contains")
            suffix = rule.get("suffix")
            if contains and contains not in lowered:
                continue
            if suffix and not lowered.endswith(suffix):
                continue
            return Scope(
                scope=scope,
                provider=_guess_provider(scope),
                label=f"Unrecognised scope ({scope.rsplit('/', 1)[-1]})",
                domain=rule["domain"],
                access="admin" if rule["tier"] >= 5 else "write",
                tier=rule["tier"],
                restricted=rule["tier"] >= 4,
                inferred=True,
                inference_reason=rule["why"],
            )

        # No rule matched. Scored as elevated rather than zero, and reported
        # as an explicit gap for someone to classify.
        return Scope(
            scope=scope,
            provider=_guess_provider(scope),
            label=f"Unclassified scope ({scope.rsplit('/', 1)[-1]})",
            domain="unknown",
            access="write",
            tier=3,
            restricted=False,
            inferred=True,
            inference_reason="not in taxonomy and matched no pattern rule",
        )

    def resolve_all(self, scopes: list[str]) -> list[Scope]:
        seen: set[str] = set()
        out: list[Scope] = []
        for s in scopes:
            if s in seen:
                continue
            seen.add(s)
            out.append(self.resolve(s))
        return sorted(out, key=lambda s: (-s.tier, s.scope))


def _guess_provider(scope: str) -> str:
    if scope.startswith("okta."):
        return "okta"
    if "googleapis.com" in scope or scope.startswith("https://mail.google.com"):
        return "google"
    return "oidc"


@lru_cache(maxsize=1)
def taxonomy() -> Taxonomy:
    with open(DATA_DIR / "scopes.json", encoding="utf-8") as fh:
        return Taxonomy(json.load(fh))
