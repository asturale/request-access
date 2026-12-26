# Approver app

The Worker also serves a small web app at `https://<worker>/app/`. It lists
what is waiting for you, with the same buttons as the Telegram messages, and
sends push notifications. It runs on the Worker itself, so it is up whenever
approvals are, and it needs no extra service or setup step.

Telegram keeps working alongside it. A request only fails ("could not reach
the approver") when neither a Telegram message nor a push notification got
through. To run without Telegram, pair at least one device first.

## Pairing a device

1. Open `https://<worker>/app/` on the device (phone or computer) and tap
   **Pair this device**. The browser creates a passkey for the app.
2. The app shows a six-digit code. The same code arrives on Telegram (or in
   the app on a device that is already paired) with **Pair device**.
   Confirm only if the codes match and it is your own device: the device
   will act as whoever confirms it.
3. Sign in with that passkey. A sign-in lasts 30 days after its last use,
   90 days at most.
4. Tap **Turn on notifications**.

A synced passkey (for example in a password manager) signs in on your other
devices too, without pairing them again. The device acts for whoever
confirmed it: an access request is shown to, and can be decided by, the
approvers of its route, like on Telegram.

## What needs what

| Action | Needs |
| --- | --- |
| See what is open, deny, revoke a window or hold | signed in |
| Allow, add a server, confirm a configuration change, pair a device | the app's passkey, every time, signed for that one request and choice |
| Approve for a host that pins passkeys, create a passkey, open or release from the vault | the existing pages (the app links to them); the host or the vault password still decides |

The app's passkey is checked by the Worker, so it is as strong as the Telegram
tap it stands in for. It does not replace the passkeys a host pins
([PASSKEYS.md](PASSKEYS.md)): those signatures are still checked by the host.

## Push notifications

The Worker sends Web Push (RFC 8030) with its own VAPID key (RFC 8292), made
on first use and kept in the Durable Object. Each message is encrypted for the
device (RFC 8291), so the browser's push service (Google, Mozilla, Apple)
only relays ciphertext. A notification carries only the first line of the
request, such as "SSH login on web1"; the details are in the app.

Only the browsers' own push services are accepted as subscription addresses.
Each sign-in keeps one subscription. Signing out, or a sign-in expiring,
removes it. On Android, Chromium-based browsers deliver push through Google
Play services; Brave on a computer needs "Use Google services for push
messaging". When the Worker refuses a subscription the app names the refused
host, and **Send a test notification** shows what the push service answered.
A push counts as delivered once the push service accepts it,
even if the device is off; without Telegram, such a request waits until it
expires instead of failing at once.

## Android app (TWA)

The app can be wrapped in a Trusted Web Activity, for example with
[Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap) (host: your
Worker, start URL `/app/`, notifications on). Android only drops the URL bar
when the site vouches for the app, so tell the Worker the package name and the
SHA-256 fingerprint of the signing certificate:

```sh
request-access setup --update --android-app com.example.requestaccess:AB:CD:...:EF
```

The Worker then serves `/.well-known/assetlinks.json`. The value is kept by
later `--update` runs; to remove it, delete the `ANDROID_APP` secret of the
Worker in the Cloudflare dashboard. Use a signing key only you control: the
file vouches for the whole origin, so Android opens approval and vault links in
any app signed with that key. With notification delegation on, notifications show
under the app's name with their own channel, if the browser supports it.

## API

All under `/app/api/`. POSTs must come from the app's own origin (`Origin`
header) and carry JSON. Sessions are an `HttpOnly`, `SameSite=Strict`
cookie; the Worker stores only its hash.

| Method | Path | Auth | Body → result |
| --- | --- | --- | --- |
| POST | `challenge` | none, or session for `decide` | `{purpose: "login"\|"pair"\|"decide"}` → `{challenge}`; valid 2 minutes, once |
| POST | `pair` | none | `{label, registration: {id, alg, public_key, client_data_json}}` → `{id, code, expires}` |
| POST | `pair/status` | none | `{id}` → `{status}` |
| POST | `login` | passkey | `{assertion}` → sets the session cookie |
| GET | `state` | session | `{label, push_key, open: [...], active: [...]}` |
| POST | `decide` | session (+ passkey unless denying) | `{kind, id, choice, assertion?}` → `{status}`; kind and choice as in the Telegram buttons |
| POST | `push` | session | a `PushSubscription` as JSON |
| POST | `logout` | session | `{}` |

Challenges are stateless (an HMAC over purpose, session, expiry and a
nonce), so asking for one stores nothing. Pending pairings are limited to
three at a time, like enrollments.

## Not included

- No list of paired devices and no way to unpair one yet; a device's sign-in
  ends after 30 idle days, and its passkey stays usable for signing in again.
  Until then, removing an approver from `APPROVER_IDS` (and the routes) is the
  way to cut off their devices.
- Anyone who finds the Worker can ask to pair (three open requests at most,
  like enrollments); nothing happens unless an approver confirms the code.
- The passkey signature counter is not checked (synced passkeys keep it at 0).
