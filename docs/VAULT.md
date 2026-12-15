# Secrets vault

Keep API tokens and passwords on a server without the server being able to
read them: not the user who needs one, not a process running as that user,
not even root. Each use needs the approver's vault password, entered on a
page that opens from Telegram, and the secret goes only to that one request.

```sh
request-access vault run cloudflare -r "update DNS" -- ./update-dns.sh   # gets $CF_TOKEN
request-access vault get github -r "push release" | gh auth login --with-token
request-access vault run github --hold 30m -- git push   # held for this session, see Holds
request-access vault call cloudflare -r "add record" --body rec.json POST /zones/Z/dns_records   # see Calls
```

## How it works

```
 user ──socket──▶ vault agent (root) ──request──▶ Worker ──link──▶ Telegram
   ▲                    │   ▲                        │  ▲               │
   │                    │   └── sealed secret ───────┘  └── sealed ── vault page
   └──── the secret ────┘                                  (vault password)
```

- **The vault key.** `vault init` asks you to create the vault: the page
  generates a P-256 key pair in your browser and encrypts the private key,
  together with the list of **trusted servers** (their Ed25519 host keys),
  with your vault password (PBKDF2-SHA256, 600 000 rounds, AES-256-GCM).
  The Worker stores the public key and that *locked* blob; the server pins
  the public key. Nobody but the page ever holds the private key in the
  clear, and only while it is open. `vault pin` on another server adds it to
  the trusted servers, which again needs the vault password.
- **Storing a secret.** `vault add` encrypts the secret to the pinned public
  key (ECIES: ephemeral P-256 ECDH, HKDF-SHA256, AES-256-GCM, bound to the
  server's and the secret's name) and writes it to
  `/etc/request-access/vault/NAME.json`, together with who may ask for it and
  a commitment: SHA-256 over a random 32-byte salt and the secret, where the
  salt is sealed inside the box. No password is needed to add a secret, and
  the file is useless without the vault password.
- **Using a secret.** `vault run` / `vault get` ask the local agent (a root
  service on a Unix socket). The agent checks the caller's real user id
  against the secret's list, creates a key pair for this request only and
  sends the sealed secret plus that fresh public key to the Worker, signed
  with the server's host key. You get a Telegram message with the secret's
  name, the user, the reason and the command line. On the page, your
  password manager fills in the vault password; the page unlocks the vault
  key, checks the request's signature against the trusted servers inside it
  (so the Worker cannot change the receiving key or what you are shown),
  opens that one secret and seals it to the request's fresh key. The Worker
  hands the sealed result to the agent once and forgets it; the agent opens
  it, checks it against the commitment (so nobody without the vault
  password can slip in another value) and passes the secret to the caller,
  which puts it in the command's environment.

## Holds

A caller can ask the agent to hold a released secret, so that the next uses
in the same session need no new approval:

```sh
request-access vault run github --hold 30m -r "push" -- git push
request-access vault forget [NAME]   # drop your holds now
```

- **The approver decides.** The hold terms (time between uses, and in
  total) are part of the signed request; the page shows them with a box,
  ticked by default. Untick it to release once. The page then seals the
  secret for a hold or for one use, and the agent only holds it if the
  seal says so, so the Worker cannot turn a single release into a hold.
- **Root sets the limits** in `/etc/request-access/config.json`, under
  `vault`: `max_hold` (seconds between uses, default 3600; 0 turns holds
  off) and `max_lease` (seconds in total, default 14400, at most 43200).
  `--hold` above `max_hold` is capped.
- **Only in memory**, in the agent (root), never on disk, and gone when the
  agent stops. A hold ends when it is not used for its idle time, at its
  total time, when the secret file changes, or with `vault forget`.
- **Same user, same secret, same session.** The session is the process
  that started the caller's session: the sshd of an SSH login, or a tool
  (such as a coding agent) that runs every command in a new session. A
  command in another login, or started by another tool, is asked again.
  Callers adopted by the service manager (daemons) are never held.
- **Every reuse is reported**: the agent tells the Worker first, which sends
  you a silent Telegram message with **Revoke**. After Revoke, or if the
  report fails, the agent drops the secret and asks again.

What a hold costs: while it lasts, any process of that user in that session
(or anything that can act as that user, see below) can get the secret
without you typing the password. You see it happen, and can revoke it, but
only after the fact. Use holds for a work session, not for unattended jobs.

## Calls

A secret can also be stored so that it is **never handed out**: the agent
makes the HTTP call itself, with the secret as a bearer token, and the
caller gets only the response. You approve one call, not the secret.

```sh
cat > cf-policy.json <<'EOF'
{"base": "https://api.cloudflare.com/client/v4",
 "allow": ["GET /zones/**", "POST /zones/ZONE_ID/dns_records",
           "PATCH /zones/ZONE_ID/dns_records/*", "DELETE /zones/ZONE_ID/dns_records/*"]}
EOF
request-access vault add cloudflare --users alice --policy cf-policy.json   # token on stdin

request-access vault call cloudflare -r "add demo record" --body - POST /zones/ZONE_ID/dns_records <<'EOF'
{"type": "A", "name": "demo", "content": "192.0.2.1", "ttl": 300}
EOF
```

- **The policy** says where calls go (`base`, https only: over plain http,
  even to this machine, whoever gets the port first would receive the
  secret) and which calls are allowed: `METHOD /path`, where `*` is
  one path segment and a final `**` any number of them. Paths are letters,
  digits and `. _ ~ -` between slashes, plus an optional query; `.` and `..`
  segments are refused. The rules cover method and path only: the query and
  the body are yours to read before you approve.
- **The policy is sealed with the secret**: it is part of the box's
  authenticated data (`secrets-vault secret v2`). Change or drop it in the
  file and the page can no longer open the secret, so nothing is called.
  Such a secret also cannot be released by `vault run` or `vault get`.
- **The approver sees the call**: Telegram shows the method, path and the
  start of the body; the page shows the full URL, the body and the allowed
  rules. The host signs the policy and the call with the request; the page
  checks both against the policy and seals the secret for this call only
  (`secrets-vault call v1`, with the call's hash). The agent opens it only
  for the call it built itself.
- **The agent** checks the call against the policy before it asks you (a
  call outside it never reaches you), follows no redirects, gives up after
  30 seconds, and returns at most 1 MiB of response, with any copy of the
  secret in it replaced by `[REDACTED]` (only exact copies: an API that
  echoes the token encoded would pass it on, so do not allow such calls). `vault call` prints the body and
  fails on an HTTP status of 400 or more.
- **Not yet**: holds for calls (every call is approved), and auth other
  than `Authorization: Bearer`.

What it protects that `vault run` does not: the caller, and every other
process of that user, never holds the secret, so it cannot be copied or
reused for anything you did not see. What it does not: root on the host can
still read the secret from the agent while the call is made (see the threat
model). Re-adding a secret with a tighter policy does not stop root from
putting back the old file with the looser one; rotate the secret too.

## Remember on this device

On the release page, **Remember the vault on this device for 12 h** (ticked
by default) keeps the opened vault in the browser, so the next releases need
your passkey (Face ID, fingerprint, PIN) instead of the vault password.

- **What is kept**, in IndexedDB for the Worker's origin: the vault's
  private key as a non-extractable `CryptoKey` (a script on the page can use
  it there but cannot copy it out), the list of trusted servers and the
  password proof. Nothing is sent anywhere. It expires 12 hours after it was
  saved; **Forget this device** removes it at once.
- **The passkey check is local**: the page asks for a passkey of this site
  with user verification before it releases. The Worker and the servers do
  not see it; it keeps someone holding your unlocked phone from releasing a
  secret with one tap.
- **When the vault changes** (a server trusted or re-pinned later, a new
  vault), the page forgets what it kept and asks for the password again.

What it costs: for those 12 hours, the browser profile holds what the
password unlocks. Whoever can run code in it as this site, or read its
storage from the device, can release secrets without the password. That
includes a replaced Worker script (see the threat model): without this
option it only gets the vault key when you type the password; with it, any
page of the Worker can use the key silently until it expires. Use it only
on your own device.

## Setup

On each server (as root, after `enroll`):

```sh
request-access vault init         # first server: create the vault (link on Telegram)
request-access vault pin --fingerprint SHA256:...   # other servers: pin the same vault
request-access vault install      # install and start request-access-vault.service
```

On the page, let your password manager generate a long password (at least
16 characters; more is better) and save it for the Worker's address. The
page fills in a fixed user name, `secrets-vault`, so the password manager
offers it again on the release page.

**Keep a copy of the password somewhere safe.** Without it, the vault key
cannot be unlocked and every stored secret is lost. There is no recovery.

Then add secrets (the value is read from stdin, without echo on a terminal):

```sh
request-access vault add cloudflare --users alice,@deploy --env CF_TOKEN
request-access vault list
request-access vault remove cloudflare
```

## Threat model

What it protects:

- **Secrets at rest**, against anyone on the server, root included: the
  files hold only ciphertext, and the key to open them exists only on the
  page, unlocked by a password that is never sent anywhere.
- **Use without you knowing**: every release needs your password on the
  page, for that request. The exceptions are a hold you agreed to on the
  page (see Holds), where each use under it is reported to you, and a
  device you let remember the vault, where each release needs your passkey
  (see Remember on this device).
- **The Worker** cannot read a secret, redirect a release to itself, or
  substitute a value: it only sees sealed data, the request is signed by a
  server the vault trusts, and the result must match the commitment.
- **One server's secret** cannot be released as another's: boxes are bound
  to the server's name.

What it does not protect:

- **The page comes from the Worker.** Whoever can replace the Worker script
  can serve a page that captures the vault password, and with it every
  secret. Keep every credential that can deploy to the Worker (a Cloudflare
  token with *Workers Scripts: Edit*, including the one `setup --update`
  uses) off your servers, or in the vault itself. Protect your Cloudflare
  account with a passkey or security key.
- **A released secret** goes to the requesting process (for a call: to the
  agent, which makes the call; see Calls). Root on that server
  at that moment, or another process of the same user, can read it from the
  process's memory or environment. The vault limits *when* and *how often* a
  secret is exposed, not what happens to it after you release it.
- **The command line in the message** is supplied by the caller and is only
  informative; the user name is checked by the agent.
- **Adding a server is trust on first use**: the setup and trust pages show
  the server's key fingerprint; compare it with what `vault init` or
  `vault pin` printed.
- **Unattended jobs** cannot use the vault: someone has to type the
  password. Give those their own narrowly scoped credentials.

## Protocol

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/v1/vault/init` | host | `{nonce}` → `{id, expires}`; setup link on Telegram |
| POST | `/v1/vault/trust` | host | `{nonce}` → `{id, expires}`; link to trust this host |
| GET | `/v1/vault/init/<id>?wait=N`, `/v1/vault/trust/<id>?wait=N` | host | `{status, key?}` |
| GET | `/v1/vault/key` | host | `{key, fingerprint}`, for `vault pin` |
| POST | `/v1/vault/request` | host | `{name, user, reason, detail, box, reply_key, vault_key, nonce, sig, hold?, policy?, call?}` → `{id, expires}` |
| GET | `/v1/vault/request/<id>?wait=N` | host | `{status, sealed?}`; `sealed` is delivered once |
| POST | `/v1/vault/held/<id>` | host | `{reason, detail, nonce}` → `{status: held\|revoked\|expired}`; reports a reuse (silent message with Revoke) |
| GET | `/vault/(setup\|trust\|release)/<id>` | none | the vault page |
| GET | `/v1/vault/page/(setup\|trust\|release)/<id>` | none | data for the page |
| POST | `/v1/vault/page/setup/<id>` | none | `{key, locked, auth: {salt, hash}}` |
| POST | `/v1/vault/page/trust/<id>` | none | `{locked, proof, base}`; `base` is the `iv` of the lock it was made from, refused if the lock changed meanwhile; earlier locks are kept |
| POST | `/v1/vault/page/release/<id>` | none | `{sealed, proof, held?}`; `held` only decides whether the message offers Revoke |

A box is `{v: 1, epk, iv, ct}` (base64url): `epk` is an ephemeral P-256
public key; the AES-256-GCM key is HKDF-SHA256 over the ECDH secret with salt
`epk || recipient public key` and info `secrets-vault v1`. Authenticated
data: `secrets-vault secret v1\n<host>\n<name>` for a stored secret (whose
plaintext is a 32-byte salt followed by the secret) and
`secrets-vault release v1\n<nonce>\n<name>` for a released one, or
`secrets-vault release v2\n<nonce>\n<name>\n<hold>` for one the approver
agreed to let the host hold. A secret with a policy is stored with
`secrets-vault secret v2\n<host>\n<name>\n<policy>` and released for a call
with `secrets-vault call v1\n<nonce>\n<name>\n<base64url(SHA-256(call))>`.

The request signature (Ed25519, host key) covers length-prefixed lines
(`<byte length>:<value>\n`) of `secrets-vault request v1`, host, user,
name, reason, detail, reply key, nonce and base64url(SHA-256(`epk.iv.ct`)).
A request that asks for a hold starts with `secrets-vault request v2` and
has the hold terms, `idle=<seconds>,max=<seconds>`, as a last line. A
request for a call starts with `secrets-vault request v3` and has the policy
and the call as the last two lines, each as the exact JSON sent (`policy` as
stored in the secret's file, `call` as `{"method", "path", "body"?}`).

The locked vault key is `{kdf: "pbkdf2-sha256", iter, salt, iv, ct}`: AES-256-GCM
over the JSON `{"key": <PKCS#8 private key>, "hosts": {<name>: <Ed25519 key>}}`,
with authenticated data `secrets-vault key v1\n<vault public key>`.

Releasing a secret and changing the lock (trusting another server) need
proof of the vault password: at setup the page derives a second PBKDF2 value from it with its
own salt and the Worker keeps only its SHA-256 (`auth`); a trust post must
include that value (`proof`). A leaked link therefore cannot close a
request or overwrite the vault key, and the last 20 locks are kept in any
case. The page data carries the locked key only while a request is open.
