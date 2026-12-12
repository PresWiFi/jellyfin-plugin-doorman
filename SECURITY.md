# Security

Doorman handles sign-in for Jellyfin, so security reports get priority.

## Reporting a vulnerability

Use GitHub's private reporting: **Security > Report a vulnerability** on this repository. Don't open a public issue for a vulnerability.

Include the Doorman and Jellyfin versions, your identity provider, and steps to reproduce. You'll get a reply within a week.

## Supported versions

Only the latest release gets fixes.

## Scope

In scope: the OIDC flow (state, nonce, PKCE, token validation), account linking and provisioning, app passwords, the Quick Connect bridge, the session cookie, and the admin API.

Out of scope: vulnerabilities in Jellyfin itself or in your identity provider. Report those upstream.
