# Changelog

## Unreleased

First public release.

### If you ran an earlier build

- OIDC endpoints now come from the provider's discovery document. The default scopes are `openid profile email`. If your provider only sends roles when asked, add that scope to `oidc.scopes`.
- `oidc.admin_role` is required.
- A bearer token from your identity provider must have been issued to `oidc.client_id`.
- Set `hostname`. The SMTP banner, EHLO and Message-ID use it, and it defaults to the machine's hostname, which is a random ID in a container.
- A refused `POST /send` now returns JSON with status 403 instead of plain text.
- `GET /admin/queue` and `/admin/queue/jobs` use snake_case keys and no longer return message content.
- `admin usage` and `admin list-audit` take the database as `-db file`. `admin list-clients` takes `-config file`.
- The console has neutral branding unless `brand` is set.

### Fixed

- The SMTP relay ignored a client's `allowed_from` list.
- A deleted client's key kept working until a restart, without its `allowed_from` limits.
- Allow and deny rules changed through the admin API had no effect until a restart.
- OIDC without `admin_role` made every user of the identity provider an admin.
- The relay listed every envelope recipient in the To header, which exposed Bcc recipients.
- The relay dropped attachments, folded subjects, Reply-To, Cc and other headers, and sent HTML-only mail as plain text.
- An oversized SMTP message left the session reading the rest of it as commands.
- A long line without a line ending could use unlimited memory before login.
- Quotas reset on every restart.
- `send_at` was ignored, and the message sent at once, when the queue was off.
- The audit log could name the wrong provider, and left out failed queue deliveries.
- `admin add-client` printed a key without saving it.
- Admin changes were not saved when the config path came from `SMTP_ROUTER_CONFIG`, and a failed save was reported as success.
- Saving the config wrote the admin token from the environment to disk.
- STARTTLS providers with no port used 465 instead of 587.
- A stalled SMTP provider could block a queue worker forever.
- The router ignored SIGTERM in a container, so stopping it cut off sends in progress.

### Added

- STARTTLS on the SMTP relay.
- Any OpenID Connect provider with discovery works, with a configurable `roles_claim`, PKCE and nonce checks.
- Console requests use an HttpOnly session cookie. The page no longer contains an access token or loads fonts from a third party.
- Messages carry a Message-ID, encoded subjects and correct transfer encodings.
- Permanent failures aren't retried, and SMTP clients get a 5xx reply for them.
- Webhooks are sent in the background and include `event`, `timestamp` and `request_id`.
- `retention_days`, `health -url`, a `version` command, and arm64 images.
