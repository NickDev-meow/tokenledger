"""Read grant exports and normalise them into Grant objects.

Both providers hand you the same data in an inconvenient shape. Google's
`admin.directory.tokens.list` is a per-user call: to see your tenant you fan
out across every user and get back one row per user per app. Okta splits it,
with app metadata on `/api/v1/apps` and consents on
`/api/v1/users/{id}/grants`. Neither tells you when the token was last used -
that lives in the audit log - and neither knows whether anyone approved the
app, which lives in whatever your IT team calls its app catalogue.

So ingest does three things: flatten, aggregate by application, and join in
the two enrichments - usage and catalogue - that the provider does not supply.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

from .model import Grant

# Consumer mailbox providers. An OAuth client registered to one of these was
# registered by an individual rather than by an organisation.
CONSUMER_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "proton.me", "protonmail.com", "icloud.com", "aol.com",
    "mail.ru", "yandex.ru", "qq.com", "163.com",
}


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).date()


def _load(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_tenant(fixture_dir: str | Path) -> list[Grant]:
    """Load every grant in the tenant from a fixture directory.

    The directory layout matches what you would land in a bucket from a nightly
    collection job, one file per source system, so the same parser works
    against live API output with only the fetch swapped out.
    """
    d = Path(fixture_dir)
    catalog = _load(d / "app_catalog.json")
    usage = _load(d / "usage.json")
    directory = _load(d / "directory.json")

    privileged = set(directory.get("privileged_users", []))
    approved = {entry["client_id"]: entry for entry in catalog["approved_apps"]}

    grants: list[Grant] = []
    grants.extend(_from_google(_load(d / "google_tokens.json"), privileged))
    grants.extend(_from_okta(_load(d / "okta_grants.json"), privileged))

    for g in grants:
        seen = usage.get(g.app_id)
        g.usage_known = seen is not None
        seen = seen or {}
        g.last_used = _parse_date(seen.get("last_used"))
        g.active_users_30d = seen.get("active_users_30d", 0)
        g.source_ips = seen.get("source_ips", [])
        g.source_ip_count = seen.get("source_ip_count", 0)
        g.first_seen = _parse_date(seen.get("first_seen"))
        entry = approved.get(g.app_id)
        if entry:
            # Carried on the grant so scoring does not need the catalogue too.
            g.catalog_entry = entry  # type: ignore[attr-defined]

    grants.sort(key=lambda g: g.app_name.lower())
    return grants


def _from_google(payload: dict, privileged: set[str]) -> list[Grant]:
    """Aggregate Google's per-user token rows into one Grant per client id."""
    by_client: dict[str, Grant] = {}
    for row in payload["items"]:
        client_id = row["clientId"]
        grant = by_client.get(client_id)
        if grant is None:
            publisher = row.get("publisher", row["displayText"])
            grant = Grant(
                app_id=client_id,
                app_name=row["displayText"],
                provider="google",
                publisher=publisher,
                publisher_domain=row.get("publisherDomain", ""),
                scopes=[],
                verified_publisher=row.get("verifiedPublisher", False),
                internal=row.get("internal", False),
            )
            by_client[client_id] = grant

        user = row["userEmail"]
        if user not in grant.users:
            grant.users.append(user)
        if user in privileged and user not in grant.privileged_users:
            grant.privileged_users.append(user)
        # Users consent at different times and can hold different scope sets
        # for the same app. The union is what the app can do in our tenant.
        for scope in row["scopes"]:
            if scope not in grant.scopes:
                grant.scopes.append(scope)

    return list(by_client.values())


def _from_okta(payload: dict, privileged: set[str]) -> list[Grant]:
    """Join Okta app metadata to per-user grant records."""
    apps = {a["clientId"]: a for a in payload["apps"]}
    by_client: dict[str, Grant] = {}

    for row in payload["grants"]:
        client_id = row["clientId"]
        meta = apps.get(client_id, {})
        grant = by_client.get(client_id)
        if grant is None:
            grant = Grant(
                app_id=client_id,
                app_name=meta.get("label", client_id),
                provider="okta",
                publisher=meta.get("publisher", "unknown"),
                publisher_domain=meta.get("publisherDomain", ""),
                scopes=[],
                verified_publisher=meta.get("verifiedPublisher", False),
                internal=meta.get("internal", False),
            )
            by_client[client_id] = grant

        user = row["userEmail"]
        if user not in grant.users:
            grant.users.append(user)
        if user in privileged and user not in grant.privileged_users:
            grant.privileged_users.append(user)
        if row["scopeId"] not in grant.scopes:
            grant.scopes.append(row["scopeId"])

    return list(by_client.values())


def is_consumer_publisher(grant: Grant) -> bool:
    return grant.publisher_domain.lower() in CONSUMER_DOMAINS


def catalog_entry(grant: Grant) -> dict | None:
    return getattr(grant, "catalog_entry", None)
