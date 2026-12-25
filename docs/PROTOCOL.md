# Protocol

All bodies are JSON. Keys are raw Ed25519 keys, encoded base64url without
padding.

## Signed requests

Hosts and admins sign their requests with three headers:

| Header         | Value                                          |
|----------------|------------------------------------------------|
| `RA-Key-Id`    | `host:<name>` or `admin:<index>`               |
| `RA-Timestamp` | Unix seconds; must be within 60 s of the server |
| `RA-Signature` | Ed25519 signature, base64url                   |

The signature covers:

```
"RA1\n" METHOD "\n" PATH_AND_QUERY "\n" TIMESTAMP "\n" base64url(SHA-256(body))
```

State-changing requests also carry a `nonce` (16–64 base64url characters),
remembered for 10 minutes; a reused nonce is rejected with 409.

## Endpoints

| Method | Path                       | Auth   | Purpose |
|--------|----------------------------|--------|---------|
| GET    | `/v1/info`                 | none   | `{name, version, worker_key}` |
| POST   | `/v1/enroll`               | none   | `{name, key, nonce}` → `{id, fingerprint, expires}`; approved on Telegram |
| GET    | `/v1/enroll/<id>?wait=N`   | none   | `{status}`: `pending`, `approved`, `denied`, `expired` |
| POST   | `/v1/access`               | host   | `{service, user, rhost?, tty?, detail?, nonce}` → `{id, expires, window}` |
| GET    | `/v1/access/<id>?wait=N`   | host   | `{status, grant?}`; only the requesting host can read it |
| POST   | `/v1/access/<id>/reused`   | host   | `{rhost?, tty?, detail?, nonce}` → `{status: ok\|revoked}`; a cached window is used again (silent message with Revoke, at most one a minute) |
| GET    | `/v1/admin/state`          | admin  | `{version, config, hosts}` |
| POST   | `/v1/admin/actions`        | admin  | `{action: "set_config", config, nonce}` or `{action: "remove_host", name, nonce}` → `{id}` |
| GET    | `/v1/admin/actions/<id>`   | admin  | `{status}` |
| POST   | `/telegram/webhook`        | secret | Telegram updates (`X-Telegram-Bot-Api-Secret-Token`) |
| *      | `/app/...`                 | app    | the approver app and its API, see [APP.md](APP.md) |
| POST   | `/v1/passkey/register`     | host   | `{label, challenge, rp_id, exclude?, nonce}` → `{id, expires}`; link on Telegram |
| GET    | `/v1/passkey/register/<id>?wait=N` | host | `{status, registration?}` |
| GET    | `/approve/<id>`, `/register/<id>` | none | the passkey pages |
| GET    | `/v1/approve/<id>`         | none   | request details and challenges, for the page |
| POST   | `/v1/approve/<id>`         | none   | `{choice: "window"\|"once", assertion}` |
| GET    | `/v1/register/<id>`        | none   | registration details, for the page |
| POST   | `/v1/register/<id>`        | none   | `{registration: {id, alg, public_key, client_data_json}}` |

`wait` long-polls for up to 25 seconds.

Enrollment is unauthenticated because a new host has no registered key yet;
it is limited to three pending enrollments and always needs approval, with
the key fingerprint shown on both sides.

## Grants

An approved access request returns:

```json
{"payload": "<base64url JSON>", "sig": "<base64url Ed25519 over the payload bytes>"}
```

with payload

```json
{"v":1,"kind":"grant","id":"…","host":"web1","service":"ssh","user":"alice",
 "nonce":"<the request's nonce>","once":false,"iat":1700000000,"exp":1700000900}
```

A host accepts a fresh grant only if the signature verifies with the
server key it pinned at enrollment, and `id`, `nonce`, `host`, `service` and
`user` match its request. It may cache the grant (unless `once`) and reuse
it for the same service, user and remote host (`PAM_RHOST`) until `exp`.

## Configuration

```json
{"lang":"en","request_timeout":60,"default_window":900,"max_window":86400,
 "windows":{"ssh":900,"sudo":900,"web1/sudo":300}}
```

Window lookup: `<host>/<service>`, then `<service>`, then `default_window`;
always capped at `max_window`.

`routes` (optional) maps `<host>`, `user:<user>` or `<host>/user:<user>` to
`{"chat": "<chat id>", "approvers": ["<user id>", …], "required": N}`.
An access request uses the most specific match, else the default approver;
only that route's approvers can decide it, and it is approved once
`required` distinct approvers tapped Allow (any Deny denies).

## Passkeys

An access request from a host with pinned passkeys adds

```json
"passkey": {"rp_id": "ra.example.workers.dev", "required": true,
  "challenges": {"window": "<b64url>", "once": "<b64url>"},
  "credentials": ["<credential id>"]}
```

where each challenge is base64url(SHA-256) over the length-prefixed lines
`request-access passkey v1`, host, service, user, nonce and choice. When
approved through the page, the status answer also carries
`"passkey": {id, client_data_json, authenticator_data, signature}` (all
base64url), which the host verifies against its pinned public keys (SPKI;
ES256, EdDSA or RS256) before accepting the grant. With `required`,
Telegram taps cannot approve and the host refuses grants without a valid
signature. See [PASSKEYS.md](PASSKEYS.md).
