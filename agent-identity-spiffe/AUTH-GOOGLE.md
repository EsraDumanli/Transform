# Google Sign-in for the Portal

**Why:** replace typed names ("unverified name") with a verified Google account. Approvals, revocations and delegation grants are then recorded under the person who actually signed in, and grants are always for that person (`principal_verified: true`).

## Decisions

| # | Question | Decision |
|---|---|---|
| A1 | Who may sign in | **Only Google accounts on a local allowlist** (`.data/allowed-users.json`, git-ignored, because emails are personal data). Anyone else is refused, even with a valid Google login. |
| A2 | Roles | **Admins + users.** Admins approve agents, devices, builds and revocations, and run scans. Users can view everything, create grants **for themselves**, and withdraw **their own** grants. |
| A3 | Grant principal | **Always the signed-in, verified account.** A typed name is ignored in Google mode. |
| A4 | Not configured | **Typed-name mode, as before** (`--approver`, marked "unverified"). |

## One-time setup (in your Google account)

Google requires an OAuth client created in **your** Google Cloud account. Nobody else can create it for you. Menu names in the Google Cloud Console change from time to time, so follow the closest match.

1. Open https://console.cloud.google.com and **create a project**, e.g. "agent-identity-portal".
2. **OAuth consent screen** (also called "Google Auth Platform → Branding / Audience"):
   - user type **External**,
   - app name of your choice, and your email as the support contact,
   - publishing status **Testing**,
   - under **Test users**, add your Google account. While in Testing, only listed test users can sign in at all.
3. **Create an OAuth client:**
   - go to Credentials (or Clients) → **Create OAuth client ID**,
   - application type **Web application**,
   - **Authorized redirect URI:** `http://localhost:8765/auth/callback`, exactly. Not `127.0.0.1`, and no trailing slash.
4. **Copy the Client ID and Client secret.** Never commit them or paste them in chat.
5. **In the Terminal window where you start the portal:**
   ```bash
   export GOOGLE_CLIENT_ID="<client id>"
   ```
   ```bash
   export GOOGLE_CLIENT_SECRET="<client secret>"
   ```
6. **Create the allowlist** (in `agent-identity-spiffe/`):
   ```bash
   mkdir -p .data && cp examples/allowed-users.example.json .data/allowed-users.json
   ```
   Edit `.data/allowed-users.json`: put your Google email in `"admins"`, and other people (if any) in `"users"`.
7. **Install the Google library** (once):
   ```bash
   pip install -e ".[google]"
   ```
8. **Start the portal without a name.** Your login provides it:
   ```bash
   CONFIG=examples/laptop.config.json ./scripts/portal.sh
   ```
   It prints `Google sign-in: ON (…)`. Open **http://localhost:8765** and click **Sign in with Google**.

If the two `GOOGLE_*` variables aren't set, the portal says `Google sign-in: off (…)` and uses typed-name mode (A4).

## How it works

- **Flow:** OpenID Connect **authorization code flow with PKCE** (S256). It asks only for `openid email profile`.
- **Checks on every sign-in:**
  - `state` (stops forged logins; single use, 10 minutes),
  - `nonce` (stops replay),
  - the ID token is verified with Google's `google-auth` library: signature, audience = your client ID, issuer, expiry,
  - `email_verified` must be true,
  - the email must be on the allowlist.
- **Session:** a random ID in an `HttpOnly; SameSite=Lax` cookie, kept in memory, lasting `session_minutes` (60 by default). Restarting the portal signs everyone out. There's no `Secure` flag, because the portal is plain http on localhost only.
- **localhost vs 127.0.0.1:** the sign-in cookie must be set on the same host Google returns to, so a login started at `127.0.0.1` is redirected to `localhost` first.
- **Tool policy:** the new tool `portal.auth.google` lists the Google endpoints the portal may reach (`origins`). Without it, sign-in is blocked.
- **Trace:** sign-in successes and failures are traced with the reason. Every action records the signed-in email as `actor`. Tokens, codes and the client secret are never written.

## Limits to be aware of

- **The identity server trusts the portal for verification.** The portal checks the Google login, then tells the server `principal_verified: true` using the admin token. Anyone holding the admin token could make the same claim, so protect the token. Having the server verify Google tokens itself would remove this trust, at the cost of giving the server network access to Google.
- **Sessions live in memory:** one portal process, no shared session store.
- **Allowlist changes need a restart** of the portal.
