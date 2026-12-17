# Signing a second Google identity into the cloud browser

Written 2026-12-17 after clearing this gate once, so nobody rediscovers it at 5am.
Applies to any Google account whose recovery mailbox is one we hold.

## What the gate actually is

A provider that offers only Google SSO multiplies accounts only as far as the
Google identities we can sign in as. A plus-address cannot be presented as a
Google identity, so the number of accounts on such a provider equals the number
of Google accounts the browser can hold a live session for.

The browser's saving config keeps those sessions. Sign in on a browser that does
not save and the session dies with the lease.

## The route, in order

1. Acquire a lease with `--save-cookies` on the config whose guidance says it is
   signed in, and open `https://accounts.google.com/AddSession`. AddSession adds
   an account without signing the others out; the accounts land as u/0, u/1, ...
2. Identify which vault entry holds the address before filling a password. The
   entry names are not reliable for this: several are named for a project. Fill
   `key=username` into the "Email or phone" field with `tools vault fill` and read
   the value back from the page. Known mappings as of 2026-12-17:
   - "Zero Track Google login" = kerollussoleman2@gmail.com
   - "Google login for GitHub" = tawfiksoleman77@gmail.com
   - "The Mechanism Google login" = abentawfiksoliman@gmail.com
   - "Google AI VRP test account aivrpresearch" = aivrpresearch@gmail.com
3. Click Next, then fill `key=password` from the same entry into "Enter your
   password". Never ask for the value and never try to read it.
4. Google will ask for 2-step verification. **Do not take the passkey path**: if
   the page offers "Use your passkey to confirm it's really you" or sits on
   "Complete sign-in using your passkey", it will not complete in the cloud
   browser. Choose "Try another way" once.
5. Choose **"Get a verification code at <masked address>@gmail.com"**. That
   address is the account's recovery mailbox and it is one of ours - for
   kerollussoleman2 it is tawfiksoleman77@gmail.com.
6. Read the code from Gmail (`from:noreply@google.com newer_than:1d`, subject
   "Google Verification Code"; the body says "Your Google verification code is:
   NNNNNN"), enter it, click Next. Codes expire in minutes, so read then enter in
   the same pass.
7. Land on myaccount.google.com. Release the lease so the cookies save. The
   identity is now in that config's profile and appears in every later
   account chooser on it.

## What to tell anyone using the identity

- Prefer GitHub SSO where a provider offers it: the browser already holds that
  session and it costs nothing. Google is second, and now holds two identities.
- At any Google prompt, take the email-code route, not the passkey and not the
  phone prompt. The phone prompt goes to the user's own devices and cannot be
  tapped by an agent.
- Name new vault logins with the address in the label. Entries named for a
  project cost four minutes of guessing at the account chooser.
