# User management, LDAP and Microsoft Entra ID

LanLens ships with one local administrator. Three independent feature flags in
**Settings → Features & advanced → Access & sign-in** add more:

| Feature | What it enables |
| --- | --- |
| User management | Create, edit, deactivate and reactivate local accounts and assign roles. |
| LDAP / Active Directory | Directory users sign in with their directory password. |
| Microsoft Entra ID | A “Sign in with Microsoft” button (OpenID Connect). |

While a flag is off, its settings, API routes and sign-in path are not exposed
(the API answers `404`), and existing directory sessions of that provider stop
working. Local accounts are not affected.

## Roles

| Role | Can do |
| --- | --- |
| Administrator | Everything, including settings, credentials, backups, API tokens, users and sign-in configuration. |
| Operator | Read everything that is not administrative, edit inventory (devices, services, segments, dashboards) and start scans. |
| Viewer | Read-only. May still mark devices as viewed, mark notifications read and change their own password. |

Roles are enforced by the backend for every request, including scoped API
tokens, which act with their owner's role. Deactivation and role changes take
effect immediately for existing sessions.

## Local administrator fallback

- Local accounts always sign in with their LanLens password; their user names
  are never looked up in LDAP, so a directory account cannot take over a local one.
- The last active local administrator cannot be deactivated or demoted, and you
  cannot deactivate yourself.
- For emergencies, `docker exec -it lanlens reset-password` resets the `admin`
  password and also restores that account as an active local administrator.

## LDAP / Active Directory

1. Enable **LDAP / Active Directory** in Features and save.
2. Open **Users & sign-in** and enter:
   - **Server URL** – prefer `ldaps://dc.example.com`; use `ldap://` only with StartTLS.
   - **Service account DN / password** – a read-only account allowed to search users.
   - **User search base** and **User filter** – `{username}` is replaced with the
     escaped sign-in name, e.g. `(&(objectClass=person)(sAMAccountName={username}))`.
   - **Group → role mapping** with group DNs. The highest matching role wins.
     Optionally choose a role for users without a matching group; otherwise they are denied.
   - **Resolve nested groups** uses the Active Directory in-chain matching rule.
   - An optional PEM **CA certificate** for internal certificate authorities.
3. Run **Test** – ideally with a test user to verify sign-in and the mapped role.
4. Switch **Sign-in enabled** on and save. Saving is refused unless the last
   successful test covered exactly these settings; any later change needs a new test.

Directory accounts are created at their first sign-in. Their role is
re-evaluated from the groups at every sign-in; passwords are managed in the directory.

## Microsoft Entra ID

1. In Entra ID, register an application for **this organization only**
   (single tenant). Add a **Web** redirect URI such as
   `https://lanlens.example.com/api/auth/entra/callback` (include a reverse-proxy
   base path if you use one).
2. Create a client secret.
3. Under **Token configuration**, add the **groups** claim for ID tokens
   (security groups, as object IDs) – or define **app roles** and assign users or
   groups to them. If a user is in too many groups, Entra omits the groups claim;
   use app roles or a default role in that case.
4. In LanLens enable **Microsoft Entra ID** in Features, then enter the tenant ID
   (or verified domain), application (client) ID, client secret, redirect URI and
   the group object ID / app role value → role mapping or a default role.
5. Click **Test sign-in with Microsoft**. The test uses the values in the form,
   validates the ID token and shows the mapped role without creating an account.
6. Check the role, switch **Sign-in enabled** on and save.

To change an active mapping, leave sign-in enabled, edit the mapping and test
again. Normal sign-ins continue using the saved settings while you test.
A successful test only applies to the exact settings tested, including the
default role and client secret. Changing the activation switch alone does
not invalidate it. Save to apply the tested settings. If the test fails or
you cancel at Microsoft, you can retry or choose **Discard draft**.

Each administrator has one encrypted test draft. It expires after 15 minutes
and is invalidated if the saved configuration changes. Starting a new draft
replaces that administrator’s previous draft. The browser receives only the
draft ID and non-secret settings.

LanLens uses the authorization code flow with PKCE, a nonce and a short-lived
signed state cookie, and validates the ID token signature, issuer, audience,
expiry and nonce. Accounts are linked to the Entra object ID; a recycled user
name with a new object ID is not linked to the old account.

## Secrets and audit log

The LDAP service-account password and the Entra client secret are stored
encrypted with the application `SECRET_KEY` and are never returned by the API –
responses only report whether a secret is configured. Leave the field empty to
keep the stored secret.

**Users & sign-in → Access audit log** records user creation, role changes,
deactivation, reactivation, password resets, directory account provisioning,
feature flag changes, sign-in configuration changes and tests. Secret values are
never written to the log; only whether a secret was changed.
