# Contributing

Bug fixes and security hardening are always welcome. For a new feature, open an issue first so we can agree that it fits. The README lists what the router deliberately doesn't do.

## Set up

You need the Go version in `go.mod` or later. There's no C code and nothing else to install.

```sh
make test    # tests with the race detector
make lint    # gofmt, vet, staticcheck, gosec
make build   # ./smtp-router
```

## Where things are

| Path | What it does |
| --- | --- |
| `cmd/smtp-router` | flags and command dispatch |
| `internal/cli` | wiring, startup and shutdown, admin commands |
| `internal/server` | HTTP API and the send pipeline |
| `internal/smtprelay` | SMTP listener and message parsing |
| `internal/provider` | delivery to SMTP and API upstreams |
| `internal/queue` | persistent queue and workers |
| `internal/rules`, `internal/ratelimit`, `internal/auth` | sender rules, quotas, client keys |
| `internal/oidc`, `internal/portal`, `web` | admin login and console |
| `internal/audit`, `internal/webhook` | send log and notifications |

HTTP and SMTP must follow the same policy. Permission checks belong in `Server.authorise`, which both of them call.

## Pull requests

- Add a test that fails without your fix.
- Never log or store message content outside the queue.
- Use `example.com` addresses in tests and docs.
- Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org), such as `fix: refuse empty recipients`.
- Note user-visible changes in `CHANGELOG.md`.

Contributions are licensed under Apache 2.0, like the rest of the project. Be civil and assume good faith.
