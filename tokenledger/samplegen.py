"""Build the example files in ../samples.

The example tenant used to ship as the five JSON files the analyser reads,
which meant it never touched the collector: the demo everyone looked at proved
nothing about the code path real data takes. So this writes what an
administrator would actually download - an Admin console OAuth log, an Okta
grant dump, and the three lists nobody's API returns - and the sample tenant is
built from those by the same collector run you would use yourself.

    python -m tokenledger.samplegen

The seed is fixed, so regenerating is reproducible: diff the output and the
only changes should be ones you meant. The company is invented. Real product
names appear descriptively; every application whose point is that it is
untrustworthy has a made-up name.
"""

from __future__ import annotations

import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
TENANT = "altofoods.com"
AS_OF = date(2026, 8, 18)
SEED = 7

FIRST = [
    "amara", "ben", "chidi", "dana", "elif", "farid", "gita", "hana", "ines",
    "jonas", "kira", "liam", "mei", "noor", "omar", "priya", "quinn", "rosa",
    "sam", "tomas", "uma", "vik", "wren", "xiu", "yusuf", "zara", "ada",
    "bruno", "clara", "dmitri", "esther", "felix", "greta", "hugo", "iris",
    "jae", "kofi", "lena", "marco", "nina", "oscar", "paloma", "rafa", "sena",
]
LAST = [
    "adeyemi", "brandt", "calder", "duarte", "eriksen", "fontaine", "guzman",
    "halvorsen", "ibrahim", "jensen", "kowalski", "lindqvist", "moreau",
    "nakamura", "okonkwo", "petrov", "rasmussen", "silva", "tanaka", "ustinov",
    "vargas", "whitfield", "yilmaz", "zielinski",
]

G = "https://www.googleapis.com/auth/"

# Each entry is one application. `users` is how many people consented; `idle`
# is days since it was last seen doing anything, None meaning never observed.
APPS: list[dict] = [
    dict(name="Slack", cid="slack-prod.apps.googleusercontent.com", pub="Slack Technologies",
         dom="slack.com", verified=True, users=212, idle=0, active=198,
         scopes=["openid", "email", "profile", G + "userinfo.email"],
         catalog=("IT Collaboration", "2023-02-14", "2026-03-30", "internal")),
    dict(name="Zoom", cid="zoom-workspace.apps.googleusercontent.com", pub="Zoom Video Communications",
         dom="zoom.us", verified=True, users=189, idle=0, active=160,
         scopes=[G + "calendar", G + "calendar.events", G + "contacts.readonly",
                 G + "userinfo.email"],
         catalog=("IT Collaboration", "2023-01-09", "2026-02-11", "internal")),
    dict(name="Atlassian Jira Cloud", cid="jira-cloud.apps.googleusercontent.com", pub="Atlassian",
         dom="atlassian.com", verified=True, users=96, idle=1, active=88,
         scopes=["openid", "email", "profile"],
         catalog=("Engineering Ops", "2023-06-20", "2026-06-02", "internal")),
    dict(name="Asana", cid="asana-int.apps.googleusercontent.com", pub="Asana Inc",
         dom="asana.com", verified=True, users=74, idle=1, active=61,
         scopes=["openid", "email", "profile", G + "drive.file", G + "calendar.events"],
         catalog=("PMO", "2024-04-18", "2026-04-22", "internal")),
    dict(name="Calendly", cid="calendly.apps.googleusercontent.com", pub="Calendly LLC",
         dom="calendly.com", verified=True, users=51, idle=0, active=40,
         scopes=[G + "calendar", G + "calendar.events"],
         catalog=("IT Collaboration", "2023-08-01", "2025-01-15", "internal")),
    dict(name="Loom", cid="loom-rec.apps.googleusercontent.com", pub="Loom Inc",
         dom="loom.com", verified=True, users=44, idle=2, active=35,
         scopes=[G + "drive.file", "openid", "email"],
         catalog=("IT Collaboration", "2024-09-12", "2026-05-19", "internal")),
    dict(name="DocuSign", cid="docusign.apps.googleusercontent.com", pub="DocuSign Inc",
         dom="docusign.com", verified=True, users=29, idle=6, active=12,
         scopes=[G + "drive.file", "openid", "email"],
         catalog=("Legal", "2023-03-27", "2024-11-02", "confidential")),
    dict(name="Lucidchart", cid="lucid.apps.googleusercontent.com", pub="Lucid Software",
         dom="lucid.co", verified=True, users=21, idle=4, active=14,
         scopes=[G + "drive.file", "openid", "email"],
         catalog=("Engineering Ops", "2024-02-06", "2026-01-28", "internal")),

    # Security and IT tooling: very wide scopes, entirely legitimate.
    dict(name="BetterCloud", cid="bettercloud-sspm.apps.googleusercontent.com", pub="BetterCloud",
         dom="bettercloud.com", verified=True, users=1, idle=0, active=1, service=True,
         scopes=[G + "admin.directory.user", G + "admin.directory.group",
                 G + "gmail.settings.sharing", G + "drive",
                 G + "admin.reports.audit.readonly"],
         catalog=("Enterprise Security", "2025-03-04", "2026-07-14", "restricted")),
    dict(name="Vanta", cid="vanta-compliance.apps.googleusercontent.com", pub="Vanta Inc",
         dom="vanta.com", verified=True, users=1, idle=0, active=1, service=True,
         scopes=[G + "admin.directory.user.readonly", G + "admin.reports.audit.readonly",
                 G + "admin.directory.device.mobile"],
         catalog=("GRC", "2025-06-11", "2026-06-11", "restricted")),
    dict(name="altofoods-offboarding-bot", cid="offboarding-bot.apps.googleusercontent.com",
         pub="Alto Foods IT", dom=TENANT, verified=True, internal=True, users=1, idle=0,
         active=1, service=True,
         scopes=[G + "admin.directory.user", G + "gmail.settings.sharing", G + "drive"],
         catalog=("IT Automation", "2025-01-20", "2026-05-05", "restricted")),

    # Shadow IT with real adoption.
    dict(name="Meeting Notes AI", cid="mtgnotes-ai.apps.googleusercontent.com",
         pub="MeetingNotes AI Ltd", dom="meetingnotes.ai", verified=False, users=43,
         idle=1, active=37,
         scopes=[G + "calendar.readonly", G + "gmail.readonly", G + "drive.readonly",
                 G + "chat.messages.readonly", G + "meetings.space.readonly"]),
    dict(name="Notion", cid="notion-so.apps.googleusercontent.com", pub="Notion Labs",
         dom="notion.so", verified=True, users=38, idle=1, active=30,
         scopes=["openid", "email", "profile", G + "drive.readonly"]),
    dict(name="WriteAssist", cid="writeassist.apps.googleusercontent.com", pub="WriteAssist Inc",
         dom="writeassist-app.com", verified=False, users=27, idle=3, active=19,
         scopes=[G + "documents", G + "drive.file"]),
    dict(name="Zapier", cid="zapier-int.apps.googleusercontent.com", pub="Zapier Inc",
         dom="zapier.com", verified=True, users=9, idle=0, active=6,
         scopes=[G + "gmail.modify", G + "drive", G + "spreadsheets", G + "calendar.events"]),
    dict(name="Superhuman", cid="superhuman.apps.googleusercontent.com", pub="Superhuman Labs",
         dom="superhuman.com", verified=True, users=5, idle=0, active=5,
         scopes=["https://mail.google.com/", G + "contacts.readonly"]),
    dict(name="Trello", cid="trello.apps.googleusercontent.com", pub="Atlassian",
         dom="atlassian.com", verified=True, users=12, idle=61, active=3,
         scopes=["openid", "email", "profile"]),

    # Dormant and unapproved.
    dict(name="Expense Snap", cid="expensesnap.apps.googleusercontent.com", pub="ExpenseSnap Ltd",
         dom="expensesnap.io", verified=True, users=14, idle=210, active=0,
         scopes=[G + "gmail.readonly", G + "drive.file"]),
    dict(name="TabSaver Pro", cid="tabsaver.apps.googleusercontent.com", pub="TabSaver",
         dom="tabsaver.pro", verified=False, users=17, idle=260, active=0,
         scopes=[G + "drive.readonly", G + "gmail.metadata"]),
    dict(name="eSign Now", cid="esignnow.apps.googleusercontent.com", pub="eSignNow",
         dom="esignnow-app.com", verified=False, users=8, idle=240, active=0,
         scopes=[G + "drive", G + "documents"]),
    dict(name="PDF Wizard Pro", cid="pdfwizard.apps.googleusercontent.com", pub="PDF Wizard Tools",
         dom="pdfwizard-tools.io", verified=False, users=6, idle=412, active=0,
         scopes=[G + "drive", G + "drive.readonly"]),
    dict(name="HR Analytics Connector", cid="hranalytics.apps.googleusercontent.com",
         pub="HR Analytics Connect", dom="hranalytics-connect.com", verified=False,
         users=1, idle=305, active=0,
         scopes=[G + "admin.directory.user.readonly", G + "admin.reports.audit.readonly",
                 G + "directory.readonly"]),
    dict(name="Free Invoice Maker", cid="freeinvoice.apps.googleusercontent.com",
         pub="Invoice Maker", dom="freeinvoice-maker.net", verified=False, users=2,
         idle=None, active=0,
         scopes=[G + "drive", G + "gmail.send"]),

    # The one that should stop a reader cold.
    dict(name="Smart CRM Sync", cid="smartcrmsync.apps.googleusercontent.com",
         pub="D. Karpov", dom="gmail.com", verified=False, users=3, idle=44, active=0,
         privileged=1,
         scopes=[G + "gmail.readonly", G + "gmail.send", G + "contacts", G + "drive.readonly"]),

    # Okta.
    dict(name="Terraform Okta Provider", cid="0oa1terraformprov", provider="okta",
         pub="Alto Foods Platform", dom=TENANT, verified=True, internal=True, users=1,
         idle=0, active=1, service=True,
         scopes=["okta.apps.manage", "okta.groups.manage", "okta.policies.manage",
                 "okta.users.manage"],
         catalog=("Platform Engineering", "2025-02-17", "2026-04-09", "restricted")),
    dict(name="Vanta Okta Connector", cid="0oa1vantaokta", provider="okta", pub="Vanta Inc",
         dom="vanta.com", verified=True, users=1, idle=0, active=1, service=True,
         scopes=["okta.users.read", "okta.logs.read", "okta.apps.read"],
         catalog=("GRC", "2025-06-11", "2026-06-11", "restricted")),
    dict(name="Workflow Buddy", cid="0oa1workflowbuddy", provider="okta",
         pub="Workflow Buddy", dom="workflowbuddy.app", verified=False, users=2,
         idle=150, active=0,
         scopes=["okta.users.read", "okta.groups.manage", "okta.eventHooks.manage"]),
    dict(name="Postman (personal token)", cid="0oa1postmantoken", provider="okta",
         pub="unknown", dom="", verified=False, users=1, idle=380, active=0,
         scopes=["okta.users.manage", "okta.groups.read", "okta.logs.read"]),
]


def build_users(rng: random.Random, n: int) -> list[str]:
    seen: set[str] = set()
    while len(seen) < n:
        seen.add(f"{rng.choice(FIRST)}.{rng.choice(LAST)}@{TENANT}")
    return sorted(seen)


def _stamp(when: date, rng: random.Random) -> str:
    """Format a date the way the Admin console does, not the way JSON does."""
    hour = rng.randint(7, 19)
    ampm = "AM" if hour < 12 else "PM"
    display = hour if hour <= 12 else hour - 12
    return (f"{when.strftime('%b')} {when.day:02d}, {when.year}, "
            f"{display}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d} {ampm} GMT+2")


def main() -> None:
    rng = random.Random(SEED)
    SAMPLES.mkdir(parents=True, exist_ok=True)

    users = build_users(rng, 240)
    privileged = sorted(rng.sample(users, 6))
    service_accounts = [f"svc-{i}@{TENANT}" for i in range(1, 9)]

    log_rows: list[list[str]] = []
    okta_apps: list[dict] = []
    okta_grants: list[dict] = []
    publishers: list[list[str]] = []
    catalog: list[list[str]] = []

    for i, app in enumerate(APPS):
        provider = app.get("provider", "google")
        n = app["users"]

        if app.get("service"):
            holders = [service_accounts[i % len(service_accounts)]]
        else:
            pool = [u for u in users if u not in privileged]
            holders = sorted(rng.sample(pool, n - app.get("privileged", 0)))
            holders += sorted(rng.sample(privileged, app.get("privileged", 0)))

        consent_start = AS_OF - timedelta(days=rng.randint(200, 900))
        last_used = None if app["idle"] is None else AS_OF - timedelta(days=app["idle"])
        # A vendor calls Google's API from its own servers, so activity rows
        # share a small set of addresses regardless of who consented.
        vendor_ips = [f"34.{rng.randint(64, 127)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
                      for _ in range(rng.randint(1, 3))]
        active_holders = holders[:app["active"]]

        publishers.append([app["cid"], app["pub"], app["dom"],
                           str(app["verified"]).lower(), str(app.get("internal", False)).lower()])
        if app.get("catalog"):
            owner, approved_on, last_review, classification = app["catalog"]
            catalog.append([app["cid"], app["name"], owner, approved_on,
                            last_review, classification])

        if provider == "okta":
            okta_apps.append({
                "id": app["cid"], "clientId": app["cid"], "label": app["name"],
                "status": "ACTIVE", "signOnMode": "OPENID_CONNECT",
            })
            for u in holders:
                consented = consent_start + timedelta(days=rng.randint(0, 120))
                for scope in app["scopes"]:
                    okta_grants.append({
                        "id": f"oag{abs(hash((app['cid'], u, scope))) % 10**11:011d}",
                        "status": "ACTIVE", "clientId": app["cid"],
                        "userId": f"00u{abs(hash(u)) % 10**14:014d}",
                        "userEmail": u, "scopeId": scope, "source": "END_USER",
                        "created": consented.isoformat() + "T09:14:02.000Z",
                    })
            continue

        scope_cell = ",".join(app["scopes"])
        for u in holders:
            consented = consent_start + timedelta(days=rng.randint(0, 120))
            log_rows.append([_stamp(consented, rng), "Authorize", u, app["name"],
                             app["cid"], scope_cell,
                             f"81.2.69.{rng.randint(1, 254)}"])

        if last_used is not None:
            # One row pinning the most recent call, then one per active user
            # inside the 30-day window so the active count is derivable.
            log_rows.append([_stamp(last_used, rng), "Activity", holders[0], app["name"],
                             app["cid"], app["scopes"][0], rng.choice(vendor_ips)])
            for u in active_holders:
                when = AS_OF - timedelta(days=rng.randint(0, 29))
                log_rows.append([_stamp(when, rng), "Activity", u, app["name"],
                                 app["cid"], rng.choice(app["scopes"]),
                                 rng.choice(vendor_ips)])

    rng.shuffle(log_rows)

    with open(SAMPLES / "sample-oauth-log.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Date", "Event", "User", "Application Name", "Client ID",
                    "Scope", "IP Address"])
        w.writerows(log_rows)

    _write_csv("sample-publishers.csv",
               ["client_id", "publisher", "publisher_domain", "verified", "internal"],
               publishers)
    _write_csv("sample-catalog.csv",
               ["client_id", "name", "owner", "approved_on", "last_review",
                "data_classification"], catalog)
    _write_csv("sample-admins.csv", ["primaryEmail", "role"],
               [[u, "SUPER_ADMIN"] for u in privileged])

    with open(SAMPLES / "sample-okta-apps.json", "w", encoding="utf-8") as fh:
        json.dump(okta_apps, fh, indent=1)
    with open(SAMPLES / "sample-okta-grants.json", "w", encoding="utf-8") as fh:
        json.dump(okta_grants, fh, indent=1)

    print(f"wrote {SAMPLES}")
    print(f"  sample-oauth-log.csv      {len(log_rows)} rows")
    print(f"  sample-okta-grants.json   {len(okta_grants)} grants, {len(okta_apps)} apps")
    print(f"  sample-publishers.csv     {len(publishers)} applications")
    print(f"  sample-catalog.csv        {len(catalog)} approved")
    print(f"  sample-admins.csv         {len(privileged)} admins")


def _write_csv(name: str, header: list[str], rows: list[list[str]]) -> None:
    with open(SAMPLES / name, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


if __name__ == "__main__":
    main()
