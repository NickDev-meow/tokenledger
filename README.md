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

Three ways, depending on what you have access to. All of them end the same way:
a folder under `tenants\` that the ledger opens.

### 1. Google Admin console — no tools to install

If you administer a Google Workspace, this is the whole job. The console keeps
an audit log of every OAuth consent and every subsequent call, which answers
both questions at once: who granted what, and whether anything has touched it
since.

1. Open **admin.google.com**
2. **Reporting → Audit and investigation → OAuth log events**
3. Set the date range as wide as it goes
4. **Download results → CSV**, and put the file in `exports\`

Then just run the tool. It notices what is in `exports/` and offers to collect
it:

```
  Nothing collected yet - the tenants folder is empty.

  There are exports in exports that look collectable.

  Collect them now? [Y/n]
```

Files are recognised by **what is inside them**, not by filename, so
`oauth-log (3).csv` works and anything unrecognised is listed and skipped:

```
  exports:
    admin-log     oauth-log.csv
    admins        admins.csv
    catalog       catalog.csv
    okta-grants   okta-grants.json
    publishers    publishers.csv
```

The explicit form, for scripting:

```bash
python -m tokenledger.collect --auto
```

Or name the files yourself:

```bash
python -m tokenledger.collect --admin-csv exports/oauth-log.csv --out tenants/work
```

That is it. No installs, no credentials, no command-line tooling beyond the one
line above.

Before trusting anything built from a new export, ask the parser what it sees:

```bash
python -m tokenledger.collect --inspect exports/oauth-log.csv
```

```
  COLUMNS THE PARSER FOUND
    ok   when    -> Date
    ok   event   -> Event
    ok   user    -> User (required)
    ok   client  -> Client ID (required)
    ok   scopes  -> Scope

  IGNORED COLUMNS: IP Address

  DATES: 3 of 3 parsed
    window 2026-02-27 to 2026-08-14

  RESULT: 2 applications, 3 users
```

It writes nothing. If a column is missing or the timestamps are in a format it
has not seen, it says so there rather than in a ledger you have already started
believing.

**Check the columns before you download.** The export contains the columns the
console is currently *displaying*, not every column it holds. Add **Client ID**
and **Scopes** to the view first, or the file will arrive without them. The
parser matches columns by meaning rather than exact header text — `Actor email`
and `User` both work — and it refuses the file outright, naming what was
missing, rather than producing an empty ledger.

**The export is a window, not a history.** Google keeps OAuth token events for
a limited period, so "no recorded activity" is only a fact inside the range you
exported. An application last used two years ago and one that has genuinely
never run are indistinguishable, and both land as `never-used`. The collector
prints the span it found and warns when it is shorter than the 180-day
dormancy threshold:

```
! This export covers 2026-02-27 to 2026-08-14 (168 days). Applications with no
  activity in that window are reported as never-used, but the audit log is not
  archival - anything older simply is not in the file.

! The window is shorter than the 180-day dormancy threshold, so 'dormant'
  cannot be distinguished from 'recently consented'.
```

If a user's most recent event for an application is a revoke, that user is
dropped: the token is already gone, and reporting it would be a phantom row.

### 2. Hand-entry — for an account with no admin console

A personal Gmail has no admin console behind it, so there is nothing to export.
You type what the settings page shows you instead.

```bash
python -m tokenledger.collect --manual-template my-apps.csv
```

That writes a CSV with instructions in it. Open
<https://myaccount.google.com/connections>, add a row per application, delete
the two examples, and:

```bash
python -m tokenledger.collect --manual my-apps.csv --user you@example.com --out tenants/mine
```

The consent screens show prose rather than scope names, so the template carries
the translation:

```
# WHAT THE PAGE SAYS                                             ->  WHAT TO TYPE
#   See, edit, create and delete all of your Google Drive files  ->  drive
#   See and download all your Google Drive files                 ->  drive.readonly
#   Read, compose and send emails from your Gmail account        ->  gmail.modify
#   View events on all your calendars                            ->  calendar.readonly
```

Leave `last_used` blank if the page does not say — the ledger marks the
application `usage-unknown` rather than guessing.

This exercises the taxonomy, the scoring and the conditions against grants you
really hold. It does not exercise collection, because there is nothing to
collect from.

### 3. GAM and the APIs — for large tenants

**GAM** is a free third-party command-line tool that Workspace admins install
to script bulk administration. **curl** is a command that fetches a URL and
saves the response. Neither is required for anything above; they are here
because the Admin console export is capped at a few hundred thousand rows, and
a big tenant with a long retention window can exceed that.

```bash
gam all users print tokens > exports/tokens.csv
```

```bash
gam print admins > exports/admins.csv
```

```bash
curl -s -H "Authorization: SSWS $OKTA_TOKEN" "https://$ORG.okta.com/api/v1/apps?limit=200" > exports/okta-apps.json
```

```bash
python -m tokenledger.collect --gam-tokens exports/tokens.csv --admins exports/admins.csv --out tenants/work
```

Okta grants are per-user (`/api/v1/users/{id}/grants`), so that one needs a loop
over your user list. Both providers paginate — follow the `nextPageToken` and
`Link: rel="next"` headers.

### Two things no API will give you

Supply these as CSV in `exports\` and pass them to any of the three routes:

- `publishers.csv` — `client_id,publisher,publisher_domain,verified,internal`.
  Google shows publisher verification on the consent screen but does not expose
  it anywhere machine-readable. Anything missing counts as unverified, which
  raises the score of every unlisted vendor.
- `catalog.csv` — `client_id,name,owner,approved_on,last_review,data_classification`.
  Your approved application list, in whatever form IT already keeps it. Without
  it every application reads as `unapproved`.

The collector prints a warning for each input you left out and states how it
skews the output. Read those before reading the ledger.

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

149 tests. The ones worth knowing about:

- **Flags** run against constructed grants rather than the sample tenant, so
  regenerating the sample cannot quietly weaken them.
- Every other test builds its tenant by **running the collector** over
  `samples/`, so a break in the real ingestion path fails the suite instead of
  hiding behind a fixture that skipped it.
- **`test_collect.py`** renders the sample tenant back out as real export files,
  feeds them through the collector, and checks the analyser reaches the same
  conclusions. That round trip is the only thing that proves the parsers match
  the shapes they claim to parse.
- **`test_ui.py`** drives the menu with scripted keystrokes, including garbage
  input.
- **`test_the_package_has_no_way_to_execute_anything`** greps the source for
  HTTP clients and credential libraries. The read-only claim on the front of
  this README is enforced, not asserted.
- **`test_findings_describe_rather_than_advise`** fails the build if any
  finding or scope note slips into second person. Advice creeps back in through
  phrasing, so the rule is mechanical rather than a matter of review.
- **`test_every_cheatsheet_scope_is_in_the_taxonomy`** checks the hand-entry
  translation table actually resolves. It caught a real bug: `mail.google.com`
  is `https://mail.google.com/`, and the trailing slash defeated the matcher.
- The **Admin console** tests cover header wording drift, eight timestamp
  formats, revoked grants, retention windows, and what happens when you feed it
  the wrong CSV entirely. They exist because a dry run against a realistic
  localised export found two real bugs: `"Aug 14, 2026, 9:14:02 AM GMT+2"`
  parsed to nothing, so every application read as never-used, and rows with
  unreadable dates were skipped before their revocations could be recorded.

Other ways to poke at it:

```bash
python -m tokenledger --as-of 2027-02-01
```

Time travel: watch applications cross the dormancy threshold.

**The degraded-data check.** Point it at a tenant with the usage and catalogue
files emptied. Every application should pick up `usage-unknown` and none should
report `dormant` or `never-used` — "we looked and saw nothing" and "we never
looked" are different facts, and conflating them makes an uninstrumented tenant
read as a tenant full of abandoned applications.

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

Each of `exports/`, `tenants/` and `reports/` has a `README.txt` in it
repeating what belongs there, for whoever opens the folder six months from now.

`exports/` will contain a list of who at your company uses which applications.
Treat the folder the way you would treat any other directory export.

The sample deliberately has **no Okta system log**, so the Okta applications in
it come out `usage-unknown` rather than `dormant`. That is what a real
collection without that source looks like, and an earlier version of this
project got it wrong by hand-writing usage figures no collection would produce.

## How this was built

Written with AI assistance, and checked before being trusted.
[VERIFICATION.md](VERIFICATION.md) is the record of what that checking found:
seven defects in generated code, three of which produced correct-looking output
while being wrong. Two of them were found by running the tool against a
realistic reconstruction of a real export rather than against the fixtures the
same process had produced.

The suite also holds three decisions in place that a generator drifts away
from: that the package can never execute anything, that findings describe
rather than advise, and that a redirected run never blocks on a prompt.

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
