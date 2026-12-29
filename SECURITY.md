# Security policy

## Supported versions

Fixes go into `main` and the next release. Older releases don't get patches.

## Report a vulnerability

Please don't open a public issue. Use **Report a vulnerability** on the repository's Security tab, which opens a private advisory with the maintainers.

Include the affected version, what an attacker can do, and the steps to reproduce it. A suggested fix is welcome too.

## Security model

**Who can send.** `POST /send` and the SMTP relay need a client API key. The router stores only the SHA-256 hash of each key. Keys are 256 random bits, so a fast hash is enough. A client with `allowed_from` set can only send from those addresses. The sender must also match the allowlist, not match the denylist, and have an account. An empty allowlist refuses everything.

**Who can administer.** The admin API accepts the admin token, a console session, or a token from your OpenID Connect provider that was issued to this client and carries `admin_role`. The router won't start without an admin token, or with OIDC configured and no `admin_role`. Console sessions last 12 hours and live in memory, so a restart ends them. Removing someone's role at the identity provider doesn't end a session that's already open.

**What is stored.** `config.json` holds provider credentials, webhook secrets and the OIDC client secret in plain text, with file mode 0600. The audit database holds sender addresses, client names and upstream error messages, which can quote recipient addresses. It doesn't hold message content. With the queue enabled, the queue database holds the content of each message until the job finishes, then deletes it.

**What is in the clear.** The HTTP listener has no TLS, so put a reverse proxy in front of it. The SMTP relay is unencrypted unless you give it a certificate, in which case it refuses logins before STARTTLS.

**What is open.** `/healthz`, `/readyz` and `/metrics` need no login. The metrics are totals without addresses or client names.
