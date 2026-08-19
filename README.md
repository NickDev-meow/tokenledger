# tokenledger

An inventory of the OAuth grants living in a Google Workspace or Okta tenant,
ranked by how much access each one holds, with the conditions observed about
each one recorded beside it.

**It only reads.** It holds no credentials, has no HTTP client, and revokes
nothing. There is a test that fails the build if anything in the package ever
imports one.

## Running it

**Double-click `tokenledger.bat`.** On a first run there is nothing collected
yet, so it offers to build an example tenant from the fake exports in
`samples\` — one keypress — and opens that. From a terminal:

```bash
python -m tokenledger
```

The example is built by the ordinary collector, the same call you would run on
your own export:

```bash
python -m tokenledger.collect --sample
```

To point it at real data — your Workspace, or your own personal account — see
[Getting real data in](#getting-real-data-in).

## The problem

Someone installs a PDF converter, clicks through a consent screen asking to
"see, edit, create and delete all of your Google Drive files", and forgets it
exists. The application now holds a refresh token to that person's entire
Drive. It survives password resets. It survives MFA. It does not appear in any
sign-in report. Repeat across a few thousand employees and a few years.

Both Google and Okta will export the list. Neither ranks it, and neither joins
it to whether anyone still uses the application or whether anybody ever
approved it. So the list grows, nobody reads it, and the answer to "what does
that app have access to?" is a person squinting at scope URLs.

## What it does, and what it doesn't

1. **Aggregates.** Google's `admin.directory.tokens.list` is a per-user call,
   and Okta records one grant per scope per user. Both return rows; you need
   applications. Ingest flattens 904 token rows into 28 applications and takes
   the union of scopes across users, because different people consented to
   different versions of the same app.
2. **Classifies.** Every scope resolves against
   [`data/scopes.json`](tokenledger/data/scopes.json) — a taxonomy of 58 Google
   and Okta scopes rated 0–5 by the breadth of access they grant. Unknown
   scopes fall back to pattern rules and are reported as inferred, so a scope
   nobody has classified yet scores as elevated rather than silently zero.
3. **Scores.** Rules emit findings; findings carry points and evidence.
   Confirmed-benign signals score negative: a verified publisher, a catalogue
   entry, observed active use.
4. **Flags.** Records the conditions that were true at collection time —
   `dormant`, `unapproved`, `privileged-users`, `persistence-scope`.

It stops there. There is no verdict column and no recommended action, because
whether `unapproved` outweighs `active-use` depends on who owns the vendor,
what the contract says, and what shipped last week — none of which this tool
can see. The score is a sorting key for finite attention, not a judgement. A
backup tool or an SSPM platform will sit near the top of any tenant, correctly.

## The interface

One menu, one list. Numbers pick things, `b` goes back, `q` quits.

```
  OAUTH GRANT LEDGER  fixtures   as of 2026-08-18
─────────────────────────────────────────────────────────────────────────

   28 applications hold live tokens across 238 users

   critical     6  ██████
   high         7  ███████
   moderate     3  ███
   low         12  ████████████

─────────────────────────────────────────────────────────────────────────

   1  Open the ranked list (28)
   2  What the conditions mean
   3  Scope taxonomy
   4  Save report to a file
   5  Look at my own account
   6  Load a different tenant
   /  search
   q  quit

   This tool only reads. It holds no credentials and revokes nothing.
```

The list is one ranking, with the observed conditions on each row:

```
     #  SCORE  APPLICATION                 USERS  LAST USED   CONDITIONS

     1    110  Smart CRM Sync                  3  44d ago     unapproved unverified consumer-publisher +3
     2    105  Free Invoice Maker              2  never       never-used unapproved unverified +2
     3     93  Workflow Buddy                  2  150d ago    unapproved unverified admin-scope +1
     7     77  Zapier                          9  6 active    active-use unapproved impersonation-scope +1
     8     76  Meeting Notes AI               43  37 active   active-use unapproved unverified +2
    13     50  BetterCloud                     1  1 active    active-use admin-scope persistence-scope +1
```

Open a row and you get the full evidence trail: every scope with its tier,
every finding with its points and the strings it was derived from, and — at the
bottom — the commands revoking it *would* run, as reference text for a person
who has decided to. tokenledger does not run them.

```
   REVOKING THIS   for a person who has decided to

   gam user liam.ustinov@altofoods.com delete token clientid pdfwizard.apps...
   gam user greta.tanaka@altofoods.com delete token clientid pdfwizard.apps...

   tokenledger does not run these. It has no credentials and no
   write path; this is reference text to copy if you choose to.
```

## Conditions

`python -m tokenledger --flags` prints the vocabulary. Every one records a fact
that held true at collection time:

| Condition | Records |
|---|---|
| `never-used` | no recorded activity in the retained audit log |
| `dormant` | no recorded activity in the last 180 days |
| `active-use` | observed in use within the last 30 days |
| `usage-unknown` | no usage telemetry was collected for this application |
| `unapproved` | not present in the application catalogue |
| `stale-review` | catalogue review older than 365 days |
| `unverified` | publisher not verified by the provider |
| `consumer-publisher` | OAuth client registered to a consumer mailbox domain |
| `first-party` | registered in this tenant |
| `privileged-users` | consented to by one or more privileged accounts |
| `admin-scope` | holds a tenant administration scope |
| `persistence-scope` | holds a scope whose configuration outlives the token |
| `impersonation-scope` | can originate mail or chat as the consenting user |
| `broad-scope` | elevated access spanning two or more data domains |
| `inferred-scope` | holds a scope not present in the taxonomy |

`persistence-scope` is the one worth knowing about:
`gmail.settings.sharing` writes forwarding addresses and mailbox delegates, and
that configuration remains in place after the token is revoked.

## Getting real data in

**If you administer a Google Workspace**, that is three steps:

1. **admin.google.com → Reporting → Audit and investigation → OAuth log events**
2. Add the **Client ID** and **Scopes** columns to the view, set the date range
   as wide as it goes, and **Download results → CSV**
3. Drop the file in `exports\` and run the tool

It recognises files by what is inside them rather than by name, so
`oauth-log (3).csv` is fine, and it offers to collect anything it finds. The
column step matters: the export contains the columns currently *displayed*, not
every column the console holds.

**For a personal account** with no admin console behind it, there is nothing to
export, so you type what <https://myaccount.google.com/connections> shows you:

```bash
python -m tokenledger.collect --manual-template my-apps.csv
```

That writes a CSV carrying its own instructions — including the consent-screen
wording translated into scope names, and the one line to run when you have
filled it in.

**For a large tenant**, the console export caps out at a few hundred thousand
rows. GAM is a free command-line tool Workspace admins use for bulk
administration:

```bash
gam all users print tokens > exports/tokens.csv
gam print admins > exports/admins.csv
python -m tokenledger.collect --gam-tokens exports/tokens.csv --admins exports/admins.csv --out tenants/work
```

Okta is the same shape: `/api/v1/apps` for the catalogue and
`/api/v1/users/{id}/grants` per user. Both providers paginate and this does not
follow the cursors, so a large tenant needs a loop.

### Two optional files

Neither is available from any API, and the collector says how the output is
skewed if you skip them. Drop either in `exports\`.

- **`publishers.csv`** — `client_id,publisher,publisher_domain,verified,internal`.
  Without it every vendor reads `unverified`.
- **`catalog.csv`** — `client_id,name,owner,approved_on,last_review,data_classification`.
  Your approved-application list. Without it every application reads `unapproved`.

### One check worth running

```bash
python -m tokenledger.collect --inspect exports/oauth-log.csv
```

Shows the columns matched, timestamps parsed and date range, and writes nothing.
The failure it catches is the quiet one: a date format it cannot read makes
every application look `never-used`. That date range is also the limit of what
"never used" can mean — Google retains OAuth events for a window, not forever,
so an app last used two years ago and one that never ran are the same row.

## Scripting

The flags produce the same analysis without the menu, and take over
automatically when output is piped, so a scheduled job never blocks on a
prompt.

```
python -m tokenledger --report
python -m tokenledger --verbose
python -m tokenledger --explain "Zapier"
python -m tokenledger --json
python -m tokenledger --flags
python -m tokenledger --taxonomy
python -m tokenledger.collect --inspect FILE.csv
```

## Testing

```bash
python -m pytest tests/ -q
```

149 tests. What they are actually holding in place:

- Every test except the flag tests builds its tenant by **running the
  collector** over `samples/`, so a break in the real ingestion path fails the
  suite rather than hiding behind a fixture. `test_collect.py` closes the loop:
  it renders the sample tenant back out as export files, feeds them through,
  and checks the analyser reaches the same conclusions.
- **`test_the_package_has_no_way_to_execute_anything`** greps the source for
  HTTP clients and credential libraries. The read-only claim at the top of this
  README is enforced, not asserted.
- **`test_findings_describe_rather_than_advise`** fails the build if a finding
  slips into second person. Advice creeps back in through phrasing, so the rule
  is mechanical rather than a matter of review.
- The **Admin console** tests cover header wording drift, eight timestamp
  formats, revoked grants and retention windows. They exist because a dry run
  against a realistic localised export found two real bugs:
  `"Aug 14, 2026, 9:14:02 AM GMT+2"` parsed to nothing, so every application
  read as never-used, and rows with unreadable dates were dropped before their
  revocations could be recorded.

Two things worth doing by hand:

```bash
python -m tokenledger --as-of 2027-02-01
```

Time travel — watch applications cross the dormancy threshold. And point it at
a tenant with the usage and catalogue files emptied: every application should
pick up `usage-unknown`, and none should report `dormant` or `never-used`.
"We looked and saw nothing" and "we never looked" are different facts, and
conflating them makes an uninstrumented tenant read as a tenant full of
abandoned applications.

## Where everything goes

```
tokenledger/               <- the project folder, where the .bat files live
  exports/                 WHAT YOU DOWNLOAD  (input, you put files here)
                           oauth-log.csv from the Admin console, plus
                           publishers.csv and catalog.csv you write yourself
  samples/                 FAKE EXPORTS, so the tool has something to show
                           before you have collected anything
  tenants/                 WHAT THE TOOL WRITES  (output, never hand-edited)
    sample/                built by: collect --sample
    work/                  built by: collect --admin-csv ... --out tenants/work
  reports/                 saved text reports (created when you save one)

  tokenledger/             the code
    data/scopes.json       the scope taxonomy
    samplegen.py           writes samples/ - fixed seed, reproducible
    ...
  tests/
```

Each of `exports/`, `samples/` and `tenants/` has a `README.txt` in it
repeating what belongs there, for whoever opens the folder in six months.

The rule: **`exports` is what you download, `tenants` is what the tool writes.**
Running the ledger with no folder given opens the newest tenant, and offers to
build one from `exports/` if there is nothing yet.

`exports/` will contain a list of who at your company uses which applications.
Treat the folder the way you would treat any other directory export.

The sample deliberately has **no Okta system log**, so the Okta applications in
it come out `usage-unknown` rather than `dormant`. That is what a real
collection without that source looks like, and an earlier version of this
project got it wrong by hand-writing usage figures no collection would produce.

## Scope and honesty

- The sample tenant is fictional. Real product names appear descriptively;
  invented names are used for every application where the point is that the
  application is untrustworthy.
- Nothing here has been run against a real tenant. The collector parses the
  shapes the exports produce and the round-trip test proves it round-trips, but
  that is not the same as having been used in anger.
- Pagination is not handled. Exports above one page need a loop; on a large
  tenant that is the first thing to write.
- The scope taxonomy is a judgement call, not a standard. It is in JSON and
  versioned specifically so it can be argued with.
