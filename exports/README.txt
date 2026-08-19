EXPORTS  ->  what you export out of Google or Okta.  This folder is INPUT.

Whatever comes off a Google or Okta screen lands here. Nothing reads it
automatically; you point the collector at it and the collector writes its
output to ..	enants.

START HERE - no tools to install:

  oauth-log.csv
      admin.google.com > Reporting > Audit and investigation
      > OAuth log events > Download results > CSV

      Add the Client ID and Scopes columns to the view BEFORE downloading.
      The export contains only the columns on screen.

  Then just run the tool. It notices files in here and offers to collect
  them:

      tokenledger.bat

  Or do it explicitly:

      python -m tokenledger.collect --auto

  Files are recognised by what is inside them, not by name, so "oauth-log
  (3).csv" is fine. Anything it cannot place is listed as "not recognised"
  and skipped.

  To check one file before trusting it:

      python -m tokenledger.collect --inspect exports/oauth-log.csv

WORTH ADDING - no API returns these, so you write them by hand:

  publishers.csv
      client_id,publisher,publisher_domain,verified,internal
      Which vendors are verified. Without it everything reads as unverified.

  catalog.csv
      client_id,name,owner,approved_on,last_review,data_classification
      Your approved application list. Without it everything reads as
      unapproved.

ONLY FOR LARGE TENANTS, where the console export hits its row cap:

  tokens.csv            gam all users print tokens
  admins.csv            gam print admins
  token-activity.json   Admin Reports API, applications/token
  okta-apps.json        /api/v1/apps
  okta-grants.json      /api/v1/users/{id}/grants, concatenated

  GAM is a free command-line tool Workspace admins install to script bulk
  administration. You do not need it for the console route above.

These files list who at your company uses which applications. Treat this
folder the way you would treat any other directory export.
