# Admin UI

Hookmux stores every webhook it accepts in a database, along with what it did with it. The admin UI at `/admin` lists them, newest first, and can retry any of them.

## Statuses

| Status    | Meaning                                                                     |
|-----------|-----------------------------------------------------------------------------|
| `success` | At least one route matched and all actions succeeded. A `noop` route counts. |
| `fail`    | At least one route matched and at least one action failed: the destination was unreachable or responded with `400` or above, the body transform failed, or the command failed. |
| `unknown` | No route matched, which includes failed signature verification.              |

A webhook appears in the list once all its actions have finished. If hookmux stops before then, it is shown as `fail` after the restart.

The list shows an event and a short description where they can be determined, from event headers (Forgejo, Gitea, GitHub, GitLab) and common JSON fields such as the repository, branch, pull request title or alert names. For bodies over 256 KiB only the headers are used. If nothing is recognised, the request method and URL are shown instead.

Each webhook's page shows the request method and URL, the sender's address, the incoming headers and body, and for every action the outgoing headers and body and the response. For commands it shows stdin, the combined output and the exit code. At most 1 MiB of each response or output is kept.

## Retrying

Retrying matches the stored request against the **current** routes and runs every action of every route that matches, including actions that succeeded before. The webhook keeps its place in the list and takes the status of the latest attempt; deliveries of earlier attempts stay visible.

Signatures are verified again, but timestamps are checked against the time the webhook was first received.

## Login

The admin UI is only served when OIDC login is configured. Register a client with the redirect URI `<public-url>/admin/callback`, then set:

```
PUBLIC_URL=https://hooks.example.com
OIDC_ISSUER=https://auth.example.com
OIDC_CLIENT_ID=hookmux
OIDC_CLIENT_SECRET=...
OIDC_ALLOWED_GROUP=hookmux
```

Only members of the allowed group may log in; the provider has to return a `groups` claim in the ID token or userinfo response. Sessions last 12 hours and are lost when hookmux restarts.

While the admin UI is enabled, webhooks can't be posted to `/admin/logout` or `/admin/webhooks/<id>/retry`.

## Storage

`--database` selects where webhooks are stored:

- **SQLite** (default): a file path, such as `hookmux.db`. In a container, put it on a volume (for example `DATABASE=/db/hookmux.db`), or it is lost when the container is replaced.
- **Postgres**: a URL such as `postgres://user:password@host/hookmux`, or a `host=... dbname=...` connection string. Run only one hookmux per database: on startup it marks all unfinished webhooks as failed.

The schema is created and migrated on startup.

Headers often carry signatures or tokens, including those configured on forward actions, and they are stored as they are. Treat the database as sensitive; a SQLite file is created with mode `0600`.

Webhooks older than `--retention` are deleted hourly, whatever their status. Failing to store a webhook is logged and doesn't affect its handling or the `202 accepted` response.

## Container secrets

The container image loads every file in `/run/secrets` into the environment variable of the same name, so `DATABASE` or `OIDC_CLIENT_SECRET` can be supplied as secrets.

## Testing

`go test ./...` uses SQLite. Set `POSTGRES_TEST_DSN` to a `postgres://` URL to run the same tests against Postgres.
