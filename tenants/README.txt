TENANTS  ->  things the TOOL writes.  This folder is OUTPUT.

You do not put anything here by hand and you do not edit what is here. The
collector writes it, and the ledger reads it back.

    python -m tokenledger.collect --admin-csv exports/oauth-log.csv --out tenants/work

That creates tenants\work\ holding the five files the analyser reads:

  google_tokens.json   one row per user per application
  okta_grants.json     the same for Okta
  usage.json           last used, active users, source addresses
  app_catalog.json     your approved list, if you supplied one
  directory.json       your admins, if you supplied them

One folder per tenant. Name them however you like - work, clientA, mine.
Every folder in here appears in the ledger's 'Load a different tenant' menu,
so you pick by number instead of typing a path.

Running the ledger with no folder given opens the newest one in here.

To try the tool without a tenant of your own:

    python -m tokenledger.collect --sample

which builds tenants\sample from the fake exports in ..\samples.
