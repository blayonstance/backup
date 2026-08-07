# Admin credential needs to be reset

## What happened
On 2026-07-09, during a session testing the `/api/admin/setup` endpoint, Claude
called it via `curl` with a placeholder credential to verify the route worked:

```
username: admin
password: testpassword123
email: sanderstatiana13@gmail.com
```

`/api/admin/setup` only allows account creation once — it's gated by
`adminExists()` in `backend/admin.js`. Because no follow-up reset happened,
that test call became the permanent live admin account. The password hash
currently in `backend/data/admin.json` is the bcrypt hash of `testpassword123`,
not a real password the user chose.

## Current state
- Login works right now with `admin` / `testpassword123`.
- There is no password-change/reset route yet — only initial setup
  (`POST /api/admin/setup`, blocked once an admin exists).

## What to do
Pick one:
1. Delete `backend/data/admin.json` and go through the app's setup UI to
   create a fresh admin account with a real username/password.
2. Ask Claude to write a one-off script to set a specific password directly
   (user provides the password, Claude does not choose one).

Either way, do not leave `testpassword123` as the live credential.

## Status
Not yet resolved as of 2026-07-11. Revisit when the user says to go through
this file.
