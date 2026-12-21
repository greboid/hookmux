# Routing configuration

Routes live in the YAML file given by `--config`. See [`config.example.yml`](../config.example.yml) for a complete example.

```yaml
routes:
  - name: github-pushes
    match: '.repository != null and .event == "push"'
    forward:
      - url: https://ci.example.com/hooks/github
        method: POST
        headers:
          X-Webhook-Token: super-secret-token
        body: '{event: .event, repo: .repository.name}'
    exec:
      - command: ["/usr/local/bin/notify", "--channel", "ops"]
```

Each route supports:

| Field      | Required | Description                                                                                             |
|------------|----------|---------------------------------------------------------------------------------------------------------|
| `name`     | no       | Human-readable name used in logs and the `HOOKMUX_ROUTE` environment variable.                           |
| `match`    | no       | A jq expression evaluated against the parsed JSON payload. The route matches if it returns anything other than `false` or `null`. Omit it to match every webhook. See [matching](matching.md). |
| `matchpath`| no       | One or more URL path prefixes the request path must match (see [matching](matching.md)). Accepts a single string or a list. Omit it to match any path. |
| `verify`   | no       | Signature verification for incoming webhooks. The route only matches requests whose signature validates (see [verification](verify.md)). |
| `forward`  | no       | Zero or more HTTP(S) deliveries (see below).                                                             |
| `exec`     | no       | Zero or more commands to run (see below).                                                                |
| `noop`     | no       | Set to `true` to make the route do nothing: matched webhooks are accepted and discarded. Useful for explicitly ignoring events. |

 A route must have at least one `forward` or `exec` action, or `noop: true`. **Every** matching route fires, and all of a route's actions run concurrently — so you can fan a single webhook out to many destinations, and a payload that matches several routes is delivered to all of them.

## Forward actions

| Field     | Required | Description                                                                                     |
|-----------|----------|-------------------------------------------------------------------------------------------------|
| `url`     | yes      | Destination URL. Both `http://` and `https://` are supported.                                    |
| `fanout`  | no       | Resolve the URL hostname on each webhook and deliver to every distinct IP address concurrently. Defaults to `false`. |
| `method`  | no       | HTTP method, defaults to `POST`.                                                                 |
| `headers` | no       | Extra headers to set, e.g. authentication tokens. They override the defaults described below.    |
| `body`    | no       | A jq expression that transforms the payload; the result is sent as JSON. Without it the raw request body is forwarded unchanged. |

Forwarded requests are `POST`ed with the original `Content-Type` (unless overridden), a `User-Agent` of `hookmux`, the caller's address in `X-Forwarded-For`, and an `X-Hookmux-Route` header naming the route.

When the body is forwarded unchanged (no `body` transform), the standard webhook signature, event and delivery headers are also passed through — `X-Hub-Signature`/`X-Hub-Signature-256`/`X-GitHub-Event`/`X-GitHub-Delivery`, the `X-Forgejo-*` and `X-Gitea-*` equivalents. This lets the destination re-verify the sender's original signature; it would be invalid after a `body` transform, so in that case these headers are dropped. Configured `headers` override any passed-through header.

### DNS fanout

```yaml
forward:
  - url: https://workers.example.com/webhook
    fanout: true
```

A fanout action resolves its hostname for each received or retried webhook. Each distinct IPv4 or IPv6 address receives the same payload and headers, with the original HTTP Host and TLS hostname preserved. Deliveries connect directly to the resolved addresses and share the configured action timeout. Redirects to a different host or port fail. An unsuccessful DNS lookup is recorded as a failed delivery. Each address has its own recorded delivery, and any failed delivery marks the webhook attempt as failed; retrying resolves the hostname again and runs all matching actions.

## Exec actions

| Field     | Required | Description                                     |
|-----------|----------|-------------------------------------------------|
| `command` | yes      | The command and its arguments, as a YAML array. |

The raw webhook body is piped to the command's stdin, `HOOKMUX_ROUTE` is set to the route name in its environment, and a non-zero exit code is logged as an error.

## Secrets from the environment or files

Any string value can be loaded from an environment variable with the `!env` tag, or from a file with the `!file` tag, so secrets don't have to be stored in the config file (for example, they can be kept in a SOPS-encrypted env file or mounted as container secrets).

```yaml
routes:
  - name: github-pushes
    verify:
      type: github
      secret: !env GITHUB_WEBHOOK_SECRET
    forward:
      - url: https://ci.example.com/hooks/github
        headers:
          X-Webhook-Token: !file /run/secrets/ci-token
```

- `!env NAME` uses the value of environment variable `NAME`. An unset variable is a config error; a variable set to an empty string is allowed.
- `!file PATH` uses the file's contents with trailing newlines removed. Relative paths are resolved against the directory containing the config file. A missing or unreadable file is a config error.

Values are substituted once, when the config is loaded.
