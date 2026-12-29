# smtp-router

[![ci](https://github.com/thomasteoh/smtp-router/actions/workflows/ci.yml/badge.svg)](https://github.com/thomasteoh/smtp-router/actions/workflows/ci.yml)

One place for your applications to send email through. They connect to smtp-router over HTTP or SMTP, each with its own key. The router checks who may send as which address, applies daily and monthly quotas, and passes the message to an upstream provider.

You keep provider credentials in one file instead of in every app. When you change providers, you change them once.

```
 app ── HTTP JSON ──┐                                   ┌── SMTP provider
                    ├─ key ─ rules ─ quota ─ provider ──┤
 app ── SMTP ───────┘                 │                 └── HTTP API provider
                              audit log, webhooks
```

It's a single Go binary that stores its data in SQLite.

## What it doesn't do

It has no mailboxes or IMAP, doesn't receive inbound mail, and doesn't filter spam or sign with DKIM. Your provider should do the signing. It runs as one process, so there's no clustering.

## Quick start

You need Go 1.26 or later.

```sh
go install github.com/thomasteoh/smtp-router/cmd/smtp-router@latest
curl -o config.json https://raw.githubusercontent.com/thomasteoh/smtp-router/main/config.json.example
```

Edit `config.json`: set `admin_token` to a long random string (`openssl rand -hex 32`), then fill in your provider, account and allowlist. Remove the example webhook. Then create a key for your app and start the router.

```sh
smtp-router admin add-client -config config.json my-app    # prints the key once
smtp-router serve -config config.json -smtp-addr :2525
```

Send a message:

```sh
curl http://127.0.0.1:8080/send -H 'X-API-Key: <key>' -d '{
  "from": "alerts@example.com",
  "to": ["someone@example.org"],
  "subject": "Hello",
  "body": "It works."
}'
```

## Run it in a container

Images for amd64 and arm64 are at `ghcr.io/thomasteoh/smtp-router`. The included `compose.yaml` runs one behind localhost ports:

```sh
mkdir config data
cp config.json.example config/config.json    # then edit it
echo "SMTP_ROUTER_ADMIN_TOKEN=$(openssl rand -hex 32)" > .env
docker compose up -d
```

`config` and `data` must belong to the user the container runs as. That's 1000 unless you set `PUID` and `PGID`. Set `hostname` in the config too, because a container's own hostname is a random ID.

The HTTP port has no TLS. Put a reverse proxy in front of it before you expose it.

## Send over HTTP

`POST /send` with the client's key in `X-API-Key`. The body can be up to 35 MB.

| Field | |
| --- | --- |
| `from` | required, must match a configured account |
| `to` | required, a list. Every recipient sees it |
| `subject`, `body`, `html` | give `body`, `html` or both |
| `attachments` | list of `filename`, `content_type`, `content_b64`. Add `content_id` for an image the HTML refers to |
| `provider` | use this provider instead of the account's own |
| `request_id` | your reference, copied to the audit log and webhooks. Generated if missing |
| `priority`, `send_at` | [queue](#queue) only |

The reply is JSON with `status`, `request_id`, `provider` and `error`. Errors in the request itself come back as plain text.

| Code | Meaning |
| --- | --- |
| 200 | `delivered`: the provider accepted it |
| 202 | `accepted`: queued, with a `job_id` |
| 400, 413 | the request is invalid or too large |
| 401 | unknown key |
| 403 | `denied`: this client or sender isn't allowed |
| 429 | `rate_limited`: the account's quota is used up |
| 500 | `error`: the provider refused it or couldn't be reached |
| 503 | the queue is full |

## Send over SMTP

Start the relay with `-smtp-addr`. In your app, set the username to the client name and the password to its key. The relay supports AUTH PLAIN and LOGIN, up to 100 recipients and 25 MB per message.

**Encryption.** Without a certificate the relay is plain text, which is only acceptable on a private network. With `-smtp-tls-cert` and `-smtp-tls-key` it offers STARTTLS and refuses logins until the client uses it. It reads the files for each connection, so a renewed certificate needs no restart. Implicit TLS, usually on port 465, isn't supported.

**What happens to the message.** The router rebuilds each message instead of passing it through. It keeps text, HTML, attachments, inline images, To, Cc, Reply-To, Date, Message-ID, threading headers, `List-*` and `X-*`. It drops everything else, including Bcc. The From address always becomes the envelope sender. Rebuilding breaks S/MIME, PGP and existing DKIM signatures.

A 4xx reply means try again later, a 5xx means don't. SMTP mail is always sent while the client waits, even with the queue on.

## Configuration

`config.json.example` shows a full file. The admin API and console write changes back to it.

| Key | |
| --- | --- |
| `hostname` | name used in EHLO, the SMTP banner and Message-ID. Defaults to the machine's hostname |
| `admin_token` | required, for the admin API |
| `providers` | see below |
| `accounts` | addresses you send from, each with a `provider` or `allocation`, and a `rate` |
| `allowlist`, `denylist` | senders as `a@example.com`, `*@example.com` or `example.com`. The denylist wins, and an empty allowlist refuses everyone |
| `clients` | hashed keys, added with `admin add-client` or the console. `allowed_from` limits which addresses a client can use |
| `default_rate` | quota for accounts without a `rate` |
| `webhooks`, `oidc`, `queue`, `brand` | see the sections below |
| `retention_days` | delete audit rows and finished jobs after this many days, at least 31. 0 keeps them |

These environment variables override the file and are never written to it: `SMTP_ROUTER_ADMIN_TOKEN`, `SMTP_ROUTER_HOSTNAME`, `SMTP_ROUTER_DEFAULT_DAY`, `SMTP_ROUTER_DEFAULT_MONTH`, and `SMTP_ROUTER_BRAND_` followed by `NAME`, `COLOUR`, `ACCENT`, `PAPER`, `INK`, `LOGO`, `LOGO_URL` or `TAGLINE`. `SMTP_ROUTER_CONFIG` gives the path of the file.

### Providers

An `smtp` provider needs `host`. Set `starttls` for port 587 or `tls` for port 465, and put the login in `auth` as `user:password`. The router won't send a password over an unencrypted connection unless the provider is on localhost.

An `api` provider gets a JSON `POST` at `url` with `token` as a bearer token. The body has `from`, `from_name`, `to`, `subject`, `body`, `html`, `headers` and `attachments`. This is the router's own format, so most commercial APIs need a small adapter. Any 2xx reply counts as delivered. For relayed mail, `to` holds every recipient including Bcc ones, and `headers` holds the To and Cc lines to show.

### Quotas

Each account has a `day` and a `month` limit, counted in UTC. 0 means no limit for that window, and leaving out both uses `default_rate`. One message counts once however many recipients it has. A failed attempt counts too. On startup the router restores the counts from the audit log.

### Several providers for one account

Replace `provider` with `allocation` to share an account's mail between providers:

```json
"allocation": [{ "name": "primary", "weight": 3 }, { "name": "backup", "weight": 1 }]
```

That sends three messages through `primary` for each one through `backup`. It spreads load, but it isn't failover: if a provider is down, its share fails.

### Queue

With `queue.enabled`, `POST /send` stores the message, answers 202, and workers deliver it. A message over quota waits instead of being refused.

`priority` puts a message ahead of lower ones, and `send_at` (RFC 3339) holds it until then. A failed delivery is tried up to `max_retries` times in total. The delay starts at `retry_base` seconds and doubles up to 10 minutes. A permanent refusal isn't retried.

If the router is killed in the middle of a delivery, it sends that message again after a restart. A duplicate is possible.

### Webhooks

The router posts JSON to each endpoint subscribed to an event. The events are `delivered`, `rate_limited`, `denied` and `error`.

```json
{ "event": "delivered", "timestamp": "2030-01-01T00:00:00Z", "request_id": "…",
  "client": "my-app", "from": "alerts@example.com", "provider": "primary" }
```

`X-Smtp-Router-Signature` is the hex HMAC-SHA256 of the body, keyed with the webhook's `secret`. Check it before you trust the request. Webhooks aren't retried. The audit log is the complete record.

## Admin console

The console runs at `/` once you configure an OpenID Connect provider that supports discovery.

```json
"oidc": {
  "issuer": "https://idp.example.com",
  "client_id": "smtp-router",
  "client_secret": "…",
  "redirect_url": "https://mail.example.com/callback",
  "admin_role": "mail-admin",
  "roles_claim": "realm_access.roles",
  "scopes": ["openid", "profile", "email"]
}
```

Register `https://mail.example.com/callback` as the redirect URL and `https://mail.example.com/logout` as the post-logout URL.

The ID token must carry `admin_role` in the claim named by `roles_claim`. That can be a list, a string, or an object keyed by role, and a dotted path reaches nested claims. Without `roles_claim` the router looks in `roles` and `urn:zitadel:iam:org:project:roles`. Some providers only include roles if you turn that on for the client or request an extra scope.

`brand` changes the console's `name`, `tagline`, `colour`, `accent`, `paper`, `ink` and logo (`logo_enabled`, `logo_url`).

## Admin API

Send `Authorization: Bearer <admin token>`. A JWT access token from your OIDC provider also works if it was issued to `client_id` and carries the role.

| Endpoint | |
| --- | --- |
| `GET`, `POST /admin/providers` | list, or add and replace |
| `DELETE /admin/providers/{name}` | refused while an account uses it |
| `POST /admin/providers/{name}/test` | send a test message, optionally to `{"to": "…"}` |
| `GET`, `POST /admin/accounts`, `DELETE /admin/accounts/{from}` | |
| `GET`, `POST /admin/clients`, `DELETE /admin/clients/{name}` | `POST` returns the key once. For an existing client it replaces the key |
| `GET`, `POST`, `DELETE /admin/rules` | `{"action": "allow", "rule": "*@example.com"}` |
| `GET /admin/audit?n=100` | latest sends |
| `GET /admin/usage` | quota used by each account |
| `GET /admin/queue`, `GET /admin/queue/jobs?status=dead&n=50` | |
| `DELETE /admin/queue/jobs/{id}` | cancel a queued job |

`/healthz`, `/readyz` and `/metrics` (Prometheus format) need no login. Block them at your proxy if that matters to you.

The `smtp-router admin` command adds and lists clients and reads the audit log. It edits files directly, so restart the router after `add-client`.

## Security

[SECURITY.md](SECURITY.md) covers the security model and how to report a problem. [CONTRIBUTING.md](CONTRIBUTING.md) covers development.

## Licence

[Apache 2.0](LICENSE)
