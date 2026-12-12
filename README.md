# Doorman

A Jellyfin plugin for signing in with OpenID Connect. It replaces the archived [jellyfin-plugin-sso](https://github.com/9p4/jellyfin-plugin-sso).

- **Web and mobile browsers:** a "Sign in with …" button on the Jellyfin login page.
- **TV apps:** sign in from your phone.
  - **Quick Connect bridge** for apps that support Quick Connect (Swiftfin, the Android TV / Fire TV / Roku apps). The TV shows a code; you open `/Doorman/Device` on your phone, sign in, and enter the code.
  - **App passwords** for apps that only take a username and password (Infuse and most third-party apps). Sign in at `/Doorman/Passwords`, create a password for that device, and type it into the app. Each password can be revoked on its own.
- **Groups:** decide who may sign in, who is an administrator, and which libraries each person sees. Re-applied at every sign-in.
- Any provider that supports OIDC discovery. Presets for Authentik, Authelia, Keycloak, Pocket ID, Microsoft Entra ID and Google.

Requires Jellyfin **12.4** or later.

**Status:** early release, in use on one server. It has not had an independent security review yet. Reviews and issue reports are welcome.

| Login page | Sign in a TV from your phone | App passwords |
|---|---|---|
| ![Login page with a Sign in with Authentik button](docs/screenshots/login.png) | ![Device page with a Quick Connect code](docs/screenshots/device.png) | ![App password created for Infuse](docs/screenshots/passwords.png) |

![Doorman settings in the Jellyfin dashboard](docs/screenshots/admin.png)

## Install

1. Dashboard > Plugins > Repositories > add
   `https://raw.githubusercontent.com/PresWiFi/jellyfin-plugin-doorman/main/manifest.json`
2. Catalog > Doorman > Install, then restart Jellyfin.
3. Dashboard > Doorman.

Manual install: unzip a release into `<jellyfin data>/plugins/Doorman_<version>/` and restart.

## Set up a provider

1. In Dashboard > Doorman, copy the **redirect URI**. It looks like `https://jellyfin.example.com/Doorman/Callback/{id}`; replace `{id}` with the provider ID you'll use, e.g. `authentik`.
2. If Jellyfin is behind a reverse proxy, set **Public server URL** so the redirect URI uses your public address.
3. Create a client at your identity provider (see below), then pick a preset under **Add from preset** and fill in the issuer, client ID and secret. Click **Test issuer**.
4. Save. The sign-in button appears on the login page.

### Authentik

1. Applications > Providers > Create > OAuth2/OpenID Provider.
   - Client type: Confidential. Redirect URIs: `Strict` + the redirect URI from step 1.
   - Signing key: any certificate (RS256). Scopes: keep `openid`, `profile`, `email`.
2. Applications > Create, using that provider. Bind the groups or users that should have access.
3. In Doorman: Issuer = the provider's **OpenID Configuration Issuer** (`https://auth.example.com/application/o/<slug>/`). Groups come in the `profile` scope as `groups`.

### Others

| Provider | Issuer | Notes |
|---|---|---|
| Authelia | `https://auth.example.com` | Client with `require_pkce: true`, scopes `openid profile email groups`. |
| Keycloak | `https://kc.example.com/realms/<realm>` | Confidential client, standard flow. Add a Group Membership mapper (claim `groups`, full path off), or use `realm_access.roles` as the groups claim. |
| Pocket ID | `https://id.example.com` | Scopes `openid profile email groups`. |
| Entra ID | `https://login.microsoftonline.com/<tenant>/v2.0` | Web app registration with a secret. Groups come as object IDs (enable the groups claim), or use app roles with claim `roles`. |
| Google | `https://accounts.google.com` | Username claim `email`. No groups; leave group settings empty. |

Doorman uses the authorization code flow with PKCE (S256), and checks the ID token's signature (RS/PS/ES 256–512, or HS with the client secret), issuer, audience, expiry and nonce.

## How accounts are matched

On each sign-in, Doorman looks up the identity by provider and the IdP's `sub` claim.

- **Known identity:** signs in to the linked Jellyfin user.
- **New identity, and a Jellyfin user with the same name exists** (from the username claim, default `preferred_username`): links to that user if it has no other link yet. If that user is an **administrator**, another admin must approve the link under Dashboard > Doorman > Waiting for approval. This stops anyone who can register that username at the IdP from taking over an admin account.
- **Otherwise:** creates a new Jellyfin user (if "Create Jellyfin users on first sign-in" is on).

Two things to know:

- Linking by username trusts the IdP's usernames. If people can register themselves at your IdP and pick any username, turn off "Link to an existing user with the same name" and link accounts another way (approve, or let Doorman create new users).
- Links are stored under the provider ID. Changing a provider's ID means everyone links again on their next sign-in.

Linked users are moved to the **Doorman** authentication provider. For them, the Jellyfin password box accepts only their app passwords. By default administrators keep their local password, so you can still sign in if the IdP is down.

### Groups

Per provider:

- **Allowed groups:** if set, only members can sign in. When a linked user signs in without an allowed group, Doorman disables their account and revokes their app passwords (if "Disable users who lose access" is on). It re-enables them if they get access back.
- **Admin groups:** if set, membership decides administrator rights. Doorman never removes the last administrator.
- **Library access:** "Groups that get every library", libraries for everyone, and per-group library mappings.

Settings come from the ID token, plus the userinfo endpoint if that's enabled. Dotted claim paths such as `realm_access.roles` work.

## TV and other devices

**Quick Connect (Swiftfin, official TV apps):** turn on Quick Connect in Dashboard > General. On the TV, choose Quick Connect; on a phone, open `https://jellyfin.example.com/Doorman/Device`, sign in, and enter the code.

**App passwords (Infuse etc.):** open `https://jellyfin.example.com/Doorman/Passwords` on a phone, sign in, name the device and create a password. Enter your Jellyfin username and that password in the app.

- Passwords look like `k7wq-3fxm-pa9t-hc2e`. Case and dashes don't matter.
- Doorman stores only a SHA-256 hash. The page shows the password once.
- Each user can revoke their own passwords. Admins can revoke all of a user's passwords under Linked accounts.
- After 10 failed attempts in 15 minutes, app-password sign-in for that user is blocked for the rest of the window.
- You can set a lifetime in days (default: no expiry).
- App passwords only work for users on the Doorman provider. Administrators who keep their local password use that instead.

## Moving from jellyfin-plugin-sso

Dashboard > Doorman > **Import providers** reads the old plugin's `SSO-Auth.xml` and adds its OpenID providers, **disabled**, with their group, admin and folder settings. Check them, enable them, and register the new redirect URI (`/Doorman/Callback/<id>`) at your IdP. SAML and Live TV role settings are not imported.

The old plugin linked accounts by username, not by `sub`. Its links can be imported too, but they only match if your IdP's `sub` equals the old username. Otherwise users are linked by username on their first sign-in, which gives the same result.

## Moving from LDAP

1. Install Doorman next to the LDAP plugin and set up the provider.
2. Have each user sign in once with SSO. Doorman links them by username. They stay on LDAP, so their password still works in TV apps.
3. When you're ready to drop LDAP, turn on **Move users from other sign-in plugins to Doorman**. Each user moves off LDAP at their next SSO sign-in.
4. TV apps: sign them in again with Quick Connect or an app password.
5. Once nobody uses LDAP any more, remove the LDAP plugin.

## Login page

Doorman adds its buttons above your login disclaimer when the branding is sent to Jellyfin Web and the apps built on it (Jellyfin Media Player/Desktop, Android, iOS). Native apps such as Swiftfin show the disclaimer as plain text, so they get your disclaimer plus a plain-text hint ("On a TV: choose Quick Connect, then enter the code at …/Doorman/Device"). Change or empty the hint under **Hint for TV apps**. The stored disclaimer is never modified. The button styles go into Custom CSS between `/* doorman:start */` and `/* doorman:end */`. Untick "Add sign-in buttons to the login page" to remove both. "Hide the user list and Manual login button" only changes the page; the password API still works for apps.

## Data

- Settings, including client secrets, are in `plugins/configurations/Jellyfin.Plugin.Doorman.xml`. Only admins can read them through the API.
- Identity links, app password hashes and pending approvals are in `<data>/plugins/Jellyfin.Plugin.Doorman/doorman.json`, which stays put across upgrades. If that file is damaged, Doorman sets it aside and starts empty: users get linked again on their next sign-in.
- Sign-in state and one-time tickets are kept in memory for at most 10 minutes. The Doorman pages use a signed, HttpOnly cookie that lasts 15 minutes.

## Troubleshooting

- **"Could not complete sign-in":** the server log names the reason (issuer mismatch, bad secret, PKCE, clock skew over 2 minutes).
- **Redirect URI mismatch at the IdP:** set Public server URL, or make your proxy forward `X-Forwarded-Proto`/`Host` and add it to Jellyfin's known proxies.
- **Quick Connect code not found:** codes expire after a few minutes. Start again on the TV.
- **App password rejected for an admin:** admins keep their local password by default. See "Administrators keep their local password".

## Development

```sh
dotnet test Jellyfin.Plugin.Doorman.Tests          # unit tests
dotnet build Jellyfin.Plugin.Doorman -c Release    # plugin DLL in bin/Release/net10.0/

# End-to-end against a throwaway Jellyfin 12.4 (portable build from repo.jellyfin.org) and a mock IdP.
# Runs the startup wizard, so never point it at a real server.
tests/run-all.sh <jellyfin-dir> <scratch-dir> [ffmpeg]
# Optional browser checks: set NODE_PATH (dir containing playwright-core) and CHROME (chromium binary).
```

`tests/mock_idp.py` is a minimal OpenID provider used only by the tests (RS256, ES256 or HS256). `tests/screenshots.mjs` regenerates the README screenshots after an e2e run.

Releases: push a tag `vX.Y.Z`. The workflow builds, attaches the zip to a GitHub release and adds it to `manifest.json`.

## License

GPL-2.0-only, the same license as Jellyfin.
