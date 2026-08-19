SAMPLES  ->  example exports, so you can try the tool with no tenant.

These are fake files in the shape of real ones: a Google Admin console OAuth
log, an Okta grant dump, and the three lists no API returns. The company is
invented.

Build a tenant from them:

    python -m tokenledger.collect --sample

That writes tenants\sample\ and it runs the ordinary collector - the same
call you would use on your own export. Nothing here is a shortcut around the
code path real data takes.

  sample-oauth-log.csv      1638 rows, console-style timestamps
  sample-okta-apps.json     Okta application records
  sample-okta-grants.json   one grant per scope per user
  sample-publishers.csv     which vendors are verified
  sample-catalog.csv        the approved application list
  sample-admins.csv         the privileged accounts

Note there is no Okta system log here, so the Okta applications come out
"usage-unknown" rather than dormant. That is what a real collection without
that source would show.

Regenerate with:  python -m tokenledger.samplegen   (fixed seed, reproducible)
