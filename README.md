# AuthForge Python SDK

Official Python SDK for [AuthForge](https://authforge.cc): software licensing with license keys, HWID locking and Ed25519-verified responses.

Uses `cryptography` for Ed25519 verification. Works on Python 3.9+.

## How licensing works

1. **Activate online.** `login()` calls `POST /auth/validate`. The server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL.
2. **Keep the session while the app runs.** By default the app runs on the signed session without contacting AuthForge; a background check re-verifies the signature locally. Near the end of the session the SDK refreshes it with one check-in, and a session that has already run out (the machine slept, or was offline) is renewed with `POST /auth/renew`, so a process that runs for days keeps its license (`auto_renew`, on by default; see [Session renewal](#session-renewal)). The session TTL defaults to 24h; the server clamps requested values to 1h to 7d.
3. **Optionally enable online check-ins.** With `online_heartbeat=True`, the SDK also calls `POST /auth/heartbeat` every `heartbeat_interval` seconds, so a revocation, an expiry or a device reset is picked up within one interval. Check-ins do not detect two copies of the app running on one device ID.

Separately, for machines that can **never** reach the internet, an operator can mint a signed **offline license file (`.authforge`)** in the AuthForge dashboard or Developer API. The SDK verifies it locally with your app public key: see [Offline license files](#offline-license-files-authforge). If the machine can go online **once**, the end user can get that file themselves with `activate_offline()`: see [Self-serve offline activation](#self-serve-offline-activation).

## Features

Everything in this list ships in `authforge.py` today:

- **License validation** via `POST /auth/validate`, returning a signed session payload.
- **Ed25519 signature verification** on every `/auth/validate`, `/auth/heartbeat` and `/auth/renew` response; tampered or unsigned responses are rejected.
- **Key rotation**: `public_key` accepts a single key, a list of keys, or a comma-separated string. The SDK trusts a signature that matches **any** key in the list, so you can roll the server-side signing key without breaking deployed clients.
- **Update windows**: `get_updates_until()` reports the signed end of the license's update window, for apps that charge for major upgrades or sell a year of updates (see [Update windows](#update-windows)).
- **Remote messages and the minimum version**: `on_message` and `get_app_messages()` hand your app the messages you write in the dashboard, and `is_update_required()` says when a copy is older than the oldest version you support (see [Remote messages](#remote-messages-and-the-minimum-version)).
- **Grace period by default**: after one successful activation, the app runs on the signed session without network calls.
- **Session renewal** (`auto_renew`, on by default): one check-in refreshes the session near its end, and `POST /auth/renew` renews one that has run out, so long-running processes keep their license.
- **Online check-ins** (opt-in): periodic `/auth/heartbeat` calls that pick up a revocation, an expiry or a device reset within one interval.
- **Offline license files (`.authforge`)**: `login_from_file()` / `verify_license_file()` verify a cloud-minted, Ed25519-signed file with zero network access for air-gapped machines.
- **Self-serve offline activation**: `activate_offline()` turns a license key into a lifetime, HWID-bound `.authforge` file with one online call, then runs offline from that file.
- **Nonce anti-replay**: a fresh 128-bit nonce is sent with every HTTP attempt, retries included, and the echoed nonce in the signed payload is checked against the attempt that produced the response.
- **Response binding**: a signed `/auth/validate` or `/auth/renew` response is accepted only if it names the HWID and license key this client sent, and a check-in response that names them must name this session's, so a response issued for another device or license cannot be passed off through a proxy.
- **HWID v2**: per-app device id derived from the OS machine id (macOS `IOPlatformUUID`, Linux `/etc/machine-id`, Windows `MachineGuid`), identical across all AuthForge SDKs for the same app and machine. `get_hwid_source()` tells whether the machine id, an override or the legacy fallback is in use, and `login()`, `validate_license()`, a renewal and `activate_offline()` report it to AuthForge.
- **`hwid_override`**: bind to any identity instead of the machine (for example `tg:<id>`, `discord:<id>`).
- **Seat enforcement**: the server binds each HWID into a license's free slots up to `maxHwidSlots`; `hwid_count` / `max_hwid_slots` are surfaced on the result. A shared (unlimited-seat) key skips per-device binding.
- **No process exit by default**: a failed `login()` returns `False` and `get_last_failure()` says why; `exit_on_failure=True` restores the 2.0.1 behaviour of ending the process.
- **Self-ban** (`self_ban()`) for anti-tamper response, both pre-session and post-session. The IP address is blacklisted only when you ask for it.
- **Session TTL** control via `ttl_seconds`, with server-side clamping to `[3600, 604800]`.
- **App variables / license variables** for feature flags and tiered licensing.
- **Automatic retries**: a rate-limited request is retried after 2s and 5s, and a request that got no response at all is sent once more; each attempt carries a fresh nonce.
- **HTTPS only**: an `http://` `api_base_url` is refused unless the host is `127.0.0.1`, `::1` or `localhost`.

## Installation

Install from [PyPI](https://pypi.org/project/authforge-sdk/) as **`authforge-sdk`**. In code, import the **`authforge`** module:

```bash
pip install authforge-sdk
```

**Alternative:** copy `authforge.py` into your project if you need a single-file vendored layout (you must still satisfy the `cryptography` dependency yourself).

## Quick Start

After **`pip install authforge-sdk`** (or vendoring `authforge.py`), use:

```python
import sys

from authforge import AuthForgeClient

client = AuthForgeClient(
    app_id="YOUR_APP_ID",           # from your AuthForge dashboard
    app_secret=None,                # or your app secret, if your app requires it
    public_key="YOUR_PUBLIC_KEY",   # from your AuthForge dashboard
)

license_key = input("Enter license key: ")

if client.login(license_key):
    print("Activated!")
    # Your app logic here. The session renews itself while the app runs, and
    # client.is_authenticated() turns False if it ends (revoked, expired, ...).
else:
    failure = client.get_last_failure()
    code = failure["code"] if failure else "unknown error"
    print(f"Activation failed: {code}")
    # The message, when it says more than the code: which rate limit was hit, why the request failed.
    detail = str(failure["error"]) if failure and failure["error"] else code
    if detail != code:
        print(detail)
    sys.exit(1)
```

To pick up a revocation, an expiry or a device reset within minutes instead of at the end of the session, enable online check-ins:

```python
client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret="YOUR_APP_SECRET",
    public_key="YOUR_PUBLIC_KEY",
    heartbeat_interval=900,   # check in every 15 minutes
    online_heartbeat=True,    # periodic POST /auth/heartbeat
)
```

## Configuration

| Parameter | Type | Default | Description |
|---|---|---|---|
| `app_id` | str | required | Your application ID from the AuthForge dashboard |
| `app_secret` | `str \| None` | required argument; `None` / `""` for no secret | Your application secret from the AuthForge dashboard. Needed only while your app requires its app secret; see [Without the app secret](#without-the-app-secret). Pass `None` for an app that does not require it, and for `login_from_file`-only builds. |
| `public_key` | `str \| Sequence[str]` | required | App Ed25519 public key(s) (base64) from dashboard. Pass one key, a list of keys, or a comma-separated string to trust multiple keys during rotation (see [Key rotation](#key-rotation)). |
| `heartbeat_mode` | `str \| None` | `None` | Deprecated shim (see [Migrating from heartbeat_mode](#migrating-from-heartbeat_mode)). Use `online_heartbeat` instead. |
| `heartbeat_interval` | int | `900` | Seconds between background checks (minimum `10`; default 15 min). Applies to both grace period checks and online check-ins. Keep it below half the session TTL: the constructor warns on stderr when it is not, since sessions may lapse between checks. |
| `api_base_url` | str | `https://auth.authforge.cc` | API endpoint. Must be `https://`; plain `http://` is accepted only for `127.0.0.1`, `::1` or `localhost` (a local test server), anything else raises `ValueError`. |
| `on_failure` | callable | `None` | Callback `(reason: str, exc: Exception \| None)` on auth failure (see [Failure Handling](#failure-handling)) |
| `request_timeout` | int | `15` | HTTP request timeout in seconds |
| `ttl_seconds` | `int \| None` | `None` (server default: 86400) | The session TTL: how long the app keeps running on one signed session. Server clamps to `[3600, 604800]` (1h to 7d); preserved across check-in refreshes and sent with renewals. |
| `hwid_override` | `str \| None` | `None` | Optional custom hardware/subject identifier. When set to a non-empty value, the SDK uses it instead of deriving the HWID from the OS machine id. |
| `online_heartbeat` | bool (keyword-only) | `False` | Enable online check-ins: periodic `POST /auth/heartbeat`, which picks up a revocation, an expiry or a device reset within one interval. |
| `auto_renew` | bool (keyword-only) | `True` | Keep the session while the app runs: refresh it with one check-in near its end and renew a lapsed one with `POST /auth/renew` (see [Session renewal](#session-renewal)). `False` restores 2.0.1: the session ends when its TTL runs out. |
| `exit_on_failure` | bool (keyword-only) | `False` | `True` restores 2.0.1: a failure with no `on_failure`, or whose `on_failure` raises, ends the process with `os._exit(1)`. Off by default: `login()` returns `False` and a background failure ends the session, not the process. |
| `app_version` | `str \| None` (keyword-only) | `None` | The version of your own app, for example `2.4.1`. Sent with `login()`, `validate_license()`, a renewal and `activate_offline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Left out, nothing is sent. |
| `on_message` | `Callable[[AppMessage], None] \| None` (keyword-only) | `None` | Receives each new message you wrote to your users in the dashboard. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `message_state_path` | `str \| None` (keyword-only) | `None` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `message_state_path=""` writes no file, and such a message then comes once per start. |

### Identity-based binding example (Telegram/Discord)

```python
client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret="YOUR_APP_SECRET",
    public_key="YOUR_PUBLIC_KEY",
    hwid_override=f"tg:{telegram_user_id}",  # or f"discord:{discord_user_id}"
)
```

### Key rotation

`public_key` is a trust list. To rotate the server-side signing key without a
flag-day, ship the **new** key alongside the **previous** one; the SDK accepts a
signature that matches any entry:

```python
client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret="YOUR_APP_SECRET",
    public_key=["NEW_PUBLIC_KEY", "PREVIOUS_PUBLIC_KEY"],  # or "NEW,PREVIOUS"
)
```

`client.public_keys` exposes the full trust list; `client.public_key` is the
first (primary) entry.

## Grace period and online check-ins

**Grace period (default).** After a successful activation, the SDK re-verifies the cached signed session payload locally at each `heartbeat_interval`. With `auto_renew` (the default) it keeps the session going: once a fifth of the session is left, or two check-in intervals if that is longer (the last 4.8 hours of the default 24-hour session), it sends one `/auth/heartbeat`, which refreshes the session for a full TTL and keeps your variables. A refresh that fails for a transient reason (network, `rate_limited`, `no_credits`, ...) is not reported and is tried again at the next tick; a definitive answer (`revoked`, `expired`, `hwid_mismatch`, ...) ends the session. A session that runs out anyway is renewed (see [Session renewal](#session-renewal)). With `auto_renew=False` nothing is sent after `login()` and the session ends with `session_expired` when its TTL runs out, as in 2.0.1. The grace period is not persistent offline licensing, and a mid-session revocation is not picked up until the next check-in or renewal.

**Online check-ins (opt-in, `online_heartbeat=True`).** The SDK calls `/auth/heartbeat` every `heartbeat_interval` seconds with a fresh nonce, verifies signature + nonce (and, when the response names an HWID or license key, that they are this session's), and triggers failure on invalid session state. Use this to pick up a revocation, an expiry or a device reset within one interval; check-ins do not detect two copies of the app running on one device ID. A definitive rejection (`revoked`, `hwid_mismatch`, `blocked`, ...) clears the stored session immediately; every other failure (network, `rate_limited`, `system_error`, `no_credits`, unrecognized responses, ...) is transient and keeps it until the session runs out. With `auto_renew`, a check-in answered `session_expired` (an expired token after a long sleep, or one signed with a rotated secret) renews the session in the same tick instead of ending it, and so does a transient failure once the session has run out. See [Background check failures](#background-check-failures). App and license variables arrive with `login()` and renewals; check-in responses do not carry them, and the SDK keeps the values it has.

Tune `ttl_seconds` to set the session TTL (server default 24h, clamped to 1h to 7d).

### Session renewal

A session that has run out (the machine slept or was offline through its end, or a check-in was answered `session_expired`) is renewed with `POST /auth/renew`. The request carries the app id, license key, HWID, a fresh nonce and the session token it renews (and the app secret when the client has one, and `ttl_seconds` and `app_version` when set), and the response is checked like a login response (signature, nonce, HWID and license key). A renewal replaces the session and both variable maps, so variables edited since login arrive with it, and it is silent: nothing reaches `on_failure`. It never takes a seat: a device whose seat was reset, or that is past a lowered seat count, gets `hwid_mismatch` and the session ends; only `login()` can take a free seat.

A definitive answer ends the session with its code. A transient failure keeps the session while it has time left (reported as a transient `heartbeat_failed` with online check-ins, silent in default mode) and the next tick tries again; once the session has run out, it ends with `session_expired`. A server without the route answers 404, which counts as transient, so against an older deployment a session ends at the end of its TTL as before.

**Price.** A renewal costs **1 credit**, like a validate. The default-mode refresh near the end of a session is a check-in, billed like any other (every 10th check-in per license, so 1/10 credit). A default-mode process that runs for days pays one check-in per session lifetime, and a renewal only when it could not refresh in time (offline for the end of the session, a sleep longer than the TTL, a secret rotation). At a zero balance renewals are refused (`no_credits`), so a session that needs one ends with `session_expired`, as it would have without renewal.

**Clocks.** A session's lifetime comes from the signed response itself: `expiresIn` minus the server's `timestamp`, never past the license's own expiry. It is counted from when the response arrived, on both the monotonic and the wall clock, whichever has advanced more. So a local clock that is wrong by a constant amount (a wrong time zone, a dual-boot offset) does not matter, setting the clock back does not stretch a session, and sleep still counts. `is_authenticated()` applies this rule when you call it: it turns `False` as soon as the session has run out, not only at the next background check, and for an offline `.authforge` file once the file's `expiresAt` has passed. A login, check-in or renewal response whose session has no time left is rejected with `session_expired`.

## Offline license files (`.authforge`)

For machines that never connect to the internet, the operator mints a **signed offline license file** in the AuthForge dashboard (License page -> *Mint .authforge file*) or via `POST /v1/licenses/{licenseKey}/offline-files`. The file is a standalone Ed25519-signed document; the SDK verifies it with **only** your app public key and the machine HWID. It never contacts AuthForge and never starts online check-ins. Pass `app_secret=None` (or `""`) so the air-gapped binary does not contain the App Secret.

| | Grace period (default) | Offline license file |
| --- | --- | --- |
| Needs network | Once, at `login()` | Never on the end machine |
| What is verified | Signed *session* from `/auth/validate` | Signed *document* minted in the cloud |
| Lifetime | Session TTL: 1h to 7d, renewed while the app runs (`auto_renew`) | Operator-chosen expiry or lifetime (perpetual licenses only) |
| Revocation | Picked up at the next check-in or renewal | **Not** reachable: the file stays valid until its own expiry |
| Cost | 1 credit per `login()` | 1 credit per mint; verifying is free |

```python
from authforge import AuthForgeClient

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # login_from_file does not use the App Secret; do not ship it in air-gapped builds
    public_key="YOUR_PUBLIC_KEY",
    on_failure=lambda reason, exc: print(reason, exc),
)

# 1. Write an activation request the operator drops into the mint dialog:
client.write_activation_request("machine.authforge-request")

# 2. Later, authorize from the minted file (path or armored text). No network.
if client.login_from_file("license.authforge"):
    info = client.get_offline_license()
    print("Offline license OK until", info["expires_at"] or "forever")
    print(client.get_license_variables())
```

Since 2.0 every AuthForge SDK computes the same HWID for the same app id and machine, but HWIDs collected before upgrading to 2.0 no longer match: collect the HWID again after upgrading. After `login_from_file()`, `get_session_kind()` returns `"offline"` (`"online"` after `login()`, `None` when logged out).

`verify_license_file()` (module function and client method) performs the same checks without touching client state. Failure codes, in check order: `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`. `login_from_file()` reports them through `on_failure("offline_login_failed", exc)` and `get_last_failure()` (code `read_error` when the file cannot be read) and returns `False`; it never calls `os._exit`, even with `exit_on_failure=True`.

File format (version 1): PEM-style armor with informational headers, a base64 JSON payload (`v`, `appId`, `licenseKey`, `jti`, `kid`, `issuedAt`, `expiresAt`, `hwid` policy, optional label/variable snapshots) and a detached Ed25519 signature over the UTF-8 bytes of the base64 payload string - the same contract as `/auth/validate`. See `offline_license_vectors.json` for conformance vectors.

## Without the app secret

Each app has a setting in the AuthForge dashboard, under the app's Settings, General, "App secret requirement":

- **The app requires its app secret** (an app created while new apps still required it, until its owner changes the setting; or an app whose owner chose to require it): pass `app_secret`. A request without it is answered `app_secret_required`.
- **The app does not require it** (every new app): pass `app_secret=None` (or `""`). The client then sends no secret on `login()`, `validate_license()`, a renewal, `self_ban()` and `activate_offline()`, and the build contains nothing secret: the app ID and the public key are not secrets. The server admits a request once its license key is found to be one of the app's, and the SDK checks every answer with the public key as before.

```python
client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # the argument stays; None (or "") means no app secret
    public_key="YOUR_PUBLIC_KEY",
)
```

A client that has an app secret sends it exactly as before, whatever the app's setting, so existing code needs no change.

`app_secret_required` is a definitive failure: retrying cannot help until the client is given the secret or the setting is changed. Its message says so: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. That message is `str(exc)` of the `AuthForgeError` that `on_failure` and `get_last_failure()["error"]` carry and that `activate_offline()` raises, `error` in a `validate_license()` result, and the text of the `ValueError` from `self_ban()`. The code (`exc.code`, `get_last_failure()["code"]`, `code` in a `validate_license()` result) is exactly `app_secret_required`. An AuthForge backend from before this setting answers a request without the secret `bad_request`.

## Self-serve offline activation

A separate mode for apps that sell a one-time license and then run with no network: the end user types the license key once, `activate_offline()` makes **one** online call (`POST /auth/offline/activate`) and gets back a lifetime `.authforge` file bound to this machine's HWID. From then on the app starts with `login_from_file()` and never contacts AuthForge again.

How it differs from air-gapped offline files:

- **It is an online call.** It sends the App Secret when the client has one; an app that requires its app secret refuses the call without it (`app_secret_required`, see [Without the app secret](#without-the-app-secret)). Air-gapped builds that only use `login_from_file()` never need the secret.
- The app owner opts the app in (app settings in the dashboard). Only **perpetual**, **seat-limited** licenses can self-serve; each license can produce files for at most `maxHwidSlots` distinct machines, ever. HWID resets do not free those machine slots.
- **Billing:** a new machine costs the app owner **2 credits**, once. The same machine activating again (reinstall, deleted file) gets the identical file back for **free**. A refused activation costs nothing.
- **A refund or chargeback revokes the license online but cannot reach files already issued.** A lifetime file keeps working on its machine.

```python
import os
import sys

from authforge import AuthForgeClient, AuthForgeError

LICENSE_PATH = os.path.join(os.path.expanduser("~"), ".myapp", "license.authforge")

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # or your app secret, if your app requires it
    public_key="YOUR_PUBLIC_KEY",
    on_failure=lambda reason, exc: None,  # login_from_file reports why it failed here
)

# 1. No network, no credits: run from the file if it is there and valid.
if not (os.path.exists(LICENSE_PATH) and client.login_from_file(LICENSE_PATH)):
    # 2. No file yet, or it fails (e.g. hwid_mismatch after a hardware change).
    key = input("License key: ").strip()
    try:
        client.activate_offline(key, path=LICENSE_PATH)
    except AuthForgeError as exc:
        if exc.code == "offline_activation_limit_reached":
            print("This license is active on its maximum number of machines. Please contact the vendor.")
        elif exc.code in {"invalid_key", "revoked", "expired"}:
            print("That license key is not valid.")
        elif exc.code == "hwid_mismatch":
            print("No free seat on this license for this machine.")
        elif exc.transient:
            print(f"Could not activate right now ({exc.code}). Check your connection and try again.")
        else:
            print(f"Activation failed: {exc.code}")
        sys.exit(1)

print("Licensed:", client.get_license_variables())
```

`activate_offline(license_key, path=None)` returns `True` on success and raises `AuthForgeError` otherwise. It:

1. Sends `appId`, `licenseKey`, the same HWID `login()` sends and a fresh nonce (and `appSecret` when the client has one, and `appVersion` when `app_version` is set), with the same retries as `login()` (`rate_limited` after 2s then 5s, one retry on a network error).
2. Verifies the returned file with your public key(s), app id and this machine's HWID **before** writing anything. A file that fails raises `offline_file_rejected`; the message includes the verifier's reason (`bad_signature`, `wrong_app`, `hwid_mismatch`, ...).
3. If `path` is set, writes the file byte-for-byte and atomically (temp file in the same directory, then rename), creating parent directories.
4. Leaves the client authenticated exactly as `login_from_file()` does: `get_session_kind()` is `"offline"`, variables and `get_offline_license()` are set, no background checks start. `get_offline_license()["replay"]` is `True` when the server returned a file this machine already had.

On any failure nothing is written to `path` (an existing file there is left as it was), the call does not authenticate the client (an existing session is kept), and neither `on_failure` nor `os._exit` is called.

| Code | Kind | Meaning |
| --- | --- | --- |
| `offline_activation_disabled` | fatal | The app has not opted in to self-serve activation |
| `offline_activation_requires_perpetual` | fatal | The license has an expiry; only perpetual licenses can self-serve |
| `offline_activation_requires_seats` | fatal | Unlimited-seat (shared) licenses cannot self-serve |
| `offline_activation_limit_reached` | fatal | Every machine slot on the license is used; the buyer must contact the vendor |
| `offline_file_rejected` | fatal | SDK code: the returned file failed local verification; nothing was written |
| `hwid_mismatch` | fatal | No free seat on the license for this machine (server code, not the verifier's) |
| `file_write_failed` | transient | The verified file could not be written to `path`; activating again is free |
| `invalid_key`, `revoked`, `expired`, `invalid_app`, `app_secret_required`, `no_credits`, `rate_limited`, `unexpected_response`, `network_error`, ... | as everywhere else | Existing codes keep their meaning and classification |

## Update windows

A license can carry `updatesUntil`: the date up to which the customer is entitled to new versions. You set it when you create the license, or a commerce mapping sets it from the purchase and moves it forward on each renewal. The SDK reports the date and decides nothing from it. A license whose window has ended logs in like any other, so what an out-of-window build does is your app's choice: compare the date with the build's own date.

```python
from datetime import datetime

BUILD_DATE = datetime.fromisoformat("2027-02-10T00:00:00+00:00")  # written into the app by your build

if client.login(license_key):
    updates_until = client.get_updates_until()  # ISO 8601 string, or None: the license has no window
    if updates_until is not None:
        window_end = datetime.fromisoformat(updates_until.replace("Z", "+00:00"))
        if BUILD_DATE > window_end:
            # This build is newer than the customer's update window:
            # point them at the renewal, or at the last version they are entitled to.
            ...
```

- `get_updates_until()` reads the latest signed payload: the login, a renewal, and every check-in. With `online_heartbeat=True` a renewed subscription reaches a running app at its next check-in.
- `validate_license()` returns it as `updates_until` on a successful result; the key is absent when the license has no window.
- In an offline file it is the value at the time the file was made (`get_offline_license()["updates_until"]`, also `get_updates_until()`). A later renewal reaches that machine only with a new file.
- `None` means the license has no window, not that it has ended. The usual reading is "no limit".

## Remote messages and the minimum version

Write a message to everyone who runs your app, and set the oldest version you still support, in the dashboard (the app's Settings, Messages) or with the Developer API. The app gets both in the signed answer, so nobody on the way can change them. The SDK only reports them: it shows nothing, blocks nothing and never opens a link. More on [Remote messages](https://docs.authforge.cc/features/remote-messages) and [Minimum version](https://docs.authforge.cc/features/minimum-version).

```python
def show(message):
    # Called from a background thread too: hand it to your UI thread.
    print(message["severity"], message["title"], message["body"], message["link"], sep="\n")

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # or your app secret, if your app requires it
    public_key="YOUR_PUBLIC_KEY",
    app_version="2.4.1",
    on_message=show,
)

if client.login(license_key) and client.is_update_required():
    print(f"Please update to {client.get_latest_app_version() or client.get_min_app_version()} or newer.")
```

- **Show the text as plain text.** `title` and `body` are text, whatever they look like. Never render them as HTML or Markdown.
- `on_message` receives each message once per client: during `login()`, `login_from_file()` and `activate_offline()`, before they return, and from the background check that brings a new one. With `online_heartbeat=True` that is within one check-in interval. Editing a message does not deliver it again. If the callback raises, the SDK writes one line to stderr and goes on; a show-once message is then delivered again at the next start.
- **Show once.** A message marked **Show once** is delivered once on each computer (for each user of it). The SDK remembers its id in a file, which it creates when it delivers the first such message: `%LOCALAPPDATA%\AuthForge\messages` on Windows, `~/Library/Application Support/AuthForge/messages` on macOS, otherwise `$XDG_STATE_HOME/authforge/messages` or `~/.local/state/authforge/messages`, one file per app with nothing but ids in it. You can [choose another file or have none](#the-show-once-file). The SDK never overwrites a file it did not write. Copies of your app that start at the same moment can each receive the message.
- `get_app_messages()` lists the current messages, the delivered ones included, for example for a news page in your app. A message is left out once its end has passed.
- `is_update_required()` compares `app_version` with `get_min_app_version()`, and `is_update_available()` with `get_latest_app_version()`: `True` when your app is older, `False` when it is not, or when you set no such version. The answer is `None` without a session, or when you set one but the version your app gives is missing or is not one to four whole numbers joined by dots (`2.4.1` can be compared, `2.4.1-beta` cannot).
- `validate_license()` delivers no message. An offline file holds the messages and versions from when it was made.

### The show-once file

You do not have to set anything up. To keep the file in your app's own folder, or to leave nothing on the computer, use one setting:

```python
# "options" are the settings you already pass. Your own file:
client = AuthForgeClient(**options, message_state_path=os.path.join(data_dir, "messages.json"))

# No file at all:
client = AuthForgeClient(**options, message_state_path="")
```

With your own file the SDK writes nothing in the default folder; it creates the file, and its folder if it is missing. Without a file, a show-once message is delivered once per start.

## Kill switch and sign out everywhere

Two things you do in the dashboard reach a running copy of your app as a refusal that AuthForge signs:

- **The kill switch** (the app's Settings, Danger zone; also the Developer API and the CLI) switches the app off for everyone who runs it, with an optional message of up to 200 characters for them. While it is on, every `login()`, `validate_license()`, renewal, check-in and `activate_offline()` fails with the code `kill_switch`.
- **Sign out everywhere** on a license ends the sessions that were issued before it. Their next check-in or renewal fails with `signed_out`. The license stays active, and a new `login()` works.

```python
def on_failure(reason, exc):
    code = getattr(exc, "code", None)
    if code == "kill_switch":
        # Your text from the dashboard, or None when you wrote none. Plain text.
        show_notice(exc.kill_switch_message or "This app is not available at the moment.")
        shut_down()  # your decision: the SDK does not end the process
        return
    if code == "signed_out":
        show_login()  # the license is still active
        return
    # every other failure, as before

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # or your app secret, if your app requires it
    public_key="YOUR_PUBLIC_KEY",
    on_failure=on_failure,
)
```

Both codes are definitive (`exc.fatal`). When a check-in or a renewal is refused with one, the session is cleared before `on_failure` runs, and `is_authenticated()` is `False`. A `login()` refused with `kill_switch` starts no session and returns `False`; if the same client still holds an earlier session, the failed login leaves that one as it is, and it ends at its own next check-in or renewal. **The SDK does not close your app**, as with every other failure; only `exit_on_failure=True` ends the process, and only when there is no `on_failure` or it raises. `on_failure` can run on the background thread, so signal your main thread from it (see [Background check failures](#background-check-failures)). `validate_license()` returns the code in `code` and your text in `kill_switch_message` (the key is absent when there is none); `activate_offline()` raises the error; `get_last_failure()["error"]` holds it after a failed `login()` or background check. `str(exc)` is `kill_switch`, followed by `: ` and your text when there is one.

**When it arrives:**

| Mode | The app learns of it |
|---|---|
| Default (grace period) | At the next `login()`, or when the session is refreshed or renewed: at most one session lifetime later (24 hours by default, 1 hour to 7 days with `ttl_seconds`) |
| Online check-ins (`online_heartbeat=True`) | At the next check-in: within one `heartbeat_interval` (15 minutes by default) |
| Offline license file (`login_from_file()`) | Never: the app makes no request |

**What the SDK checks.** It reports `kill_switch` and `signed_out` only from a refusal whose Ed25519 signature verifies with your public key and whose signed content names this app, this license, this device and the nonce of this very request. An answer that looks like one but does not pass (changed on the way, recorded from an earlier request or another device, or the bare code with no signature) is `unexpected_response`, a transient code: it is treated like a failed connection and ends no session. Other refusals (`revoked`, `app_disabled` for a paused app, ...) are not signed by the server yet and are taken as before.

A renewal sends the session token it renews, so that a device that logged in after a sign-out keeps renewing. SDKs before 3.2.0 see the two refusals as `app_disabled` and `session_expired`.

## Migrating from heartbeat_mode

Earlier releases required `heartbeat_mode="LOCAL"` or `"SERVER"`. The argument is now optional and deprecated; it still works but emits a `DeprecationWarning`.

- `heartbeat_mode="LOCAL"` maps to the default behavior (the grace period): just remove the argument.
- `heartbeat_mode="SERVER"` maps to `online_heartbeat=True`.
- If both arguments are set, either one enables online check-ins: `heartbeat_mode="SERVER"` is not overridden by `online_heartbeat=False`.

```python
# Before
client = AuthForgeClient(app_id, app_secret, public_key, heartbeat_mode="SERVER")

# After
client = AuthForgeClient(app_id, app_secret, public_key, online_heartbeat=True)
```

For code that still reads it, `client.heartbeat_mode` remains available and reflects the effective policy (`"SERVER"` when online check-ins are enabled, `"LOCAL"` otherwise).

## Billing

- **1 `login()` or `validate_license()` call = 1 credit** (one `/auth/validate` debit each).
- **1 renewal (`POST /auth/renew`) = 1 credit**, the price of a validate (see [Session renewal](#session-renewal)).
- **10 online check-ins on the same license = 1 credit** (billed every 10th successful `/auth/heartbeat`). Grace period checks are local and free, except the one refresh check-in per session lifetime that `auto_renew` sends, which is billed like any check-in.
- **1 new offline activation (`activate_offline()`) = 2 credits**, charged to the app owner; re-activating the same machine is free. `login_from_file()` is always free.

A desktop app running 6h/day with online check-ins at a 15-minute interval burns ~3-4 credits/day. The server enforces `/auth/heartbeat` at 6 requests/minute per license key, so keep intervals at 10 seconds or higher and pick the interval based on how fast you need revocations to propagate (they always land on the **next** check-in).

## Methods

| Method | Returns | Description |
|---|---|---|
| `login(license_key)` | `bool` | Activates: validates the key online and stores the signed session (`sessionToken`, `expiresIn`, `appVariables`, `licenseVariables`) |
| `validate_license(license_key)` | `ValidateLicenseResult` | Same `/auth/validate` + signatures as `login`; does not store session or start background checks; returns a dict with `valid` / `code` (and `kill_switch_message` when the kill switch refused it with a message) and **never** calls `on_failure` or `os._exit` |
| `self_ban(...)` | `dict` | Requests `/auth/selfban` to blacklist the HWID (and the IP with `blacklist_ip=True`) and optionally revoke (session-authenticated only). Raises `ValueError` on any failure (a network failure as `AuthForgeError` `network_error` / `timeout`); never calls `on_failure` or `os._exit` |
| `login_from_file(path_or_text)` | `bool` | Authorizes from an offline `.authforge` file with no network; never starts background checks; failures go to `on_failure("offline_login_failed", …)` |
| `activate_offline(license_key, path=None)` | `bool` | Self-serve offline activation: one online call returns a lifetime HWID-bound `.authforge` file, verified locally, written atomically to `path` and applied like `login_from_file`. Raises `AuthForgeError` on refusal; never calls `on_failure` or `os._exit` |
| `verify_license_file(path_or_text, *, now=None)` | `VerifyLicenseFileResult` | Verifies a `.authforge` file with this client's app id / keys / HWID without changing state |
| `get_offline_license()` | `dict \| None` | Metadata of the offline file in use (`jti`, `expires_at`, `hwid_policy`, …) |
| `get_session_kind()` | `"online" \| "offline" \| None` | Which kind of session the client holds (`None` when logged out) |
| `get_hwid()` | `str` | The HWID this client sends (or `hwid_override`); customers share it to receive a bound file |
| `get_hwid_source()` | `"machine-id" \| "legacy" \| "override" \| "unavailable"` | Where `get_hwid()` comes from; `"unavailable"` when the machine has no usable device ID and `get_hwid()` is `""` (see [Hardware ID](#hardware-id)) |
| `get_last_failure()` | `LastFailure \| None` | The last failure reported: a dict with `reason` (`login_failed`, `heartbeat_failed` or `offline_login_failed`), `code` and `error` (the exception `on_failure` got). Recorded with or without `on_failure`; a successful `login()` / `login_from_file()` clears it, `logout()` does not |
| `create_activation_request(**kwargs)` | `str` | Unsigned `.authforge-request` for this machine. No network, no secret. Hostname omitted unless `include_machine_name=True` |
| `write_activation_request(path, **kwargs)` | `None` | Writes that file as UTF-8 |
| `logout()` | `None` | Stops background checks and clears all session/auth state |
| `is_authenticated()` | `bool` | True while the online session has time left (by the rule in [Clocks](#session-renewal)) or the offline file has not expired. Never ends the session or calls `on_failure` |
| `get_session_data()` | `dict \| None` | Decoded payload of the latest signed response. After an online check-in that is the check-in payload, which has no `appVariables`, `licenseVariables`, `hwid` or `licenseKey`: read variables with the two getters below |
| `get_updates_until()` | `str \| None` | End of the license's update window (ISO 8601) from the latest signed payload or the offline file; `None` when the license has none. Informational: see [Update windows](#update-windows) |
| `get_app_messages()` | `list[AppMessage]` | The current messages of the app's owner, in the dashboard's order, delivered ones included. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `get_min_app_version()`, `get_latest_app_version()` | `str \| None` | The oldest version of the app still supported and the newest one, as its owner set them |
| `is_update_required()`, `is_update_available()` | `bool \| None` | Whether `app_version` is older than the minimum and than the newest version; `None` when the SDK cannot tell. Only reported |
| `get_app_variables()` | `dict \| None` | App-scoped variables map, as received at login; kept across online check-ins |
| `get_license_variables()` | `dict \| None` | License-scoped variables map, as received at login; kept across online check-ins |

## Failure Handling

If authentication fails (activation rejected, check-in fails, signature mismatch, session ran out, etc.), the SDK calls your `on_failure` callback if one is provided, and records the failure for `get_last_failure()` either way. It never ends your process unless you pass `exit_on_failure=True`:

- A failed `login()` returns `False`; `get_last_failure()["code"]` says why (`invalid_key`, `hwid_mismatch`, `network_error`, ...). Nothing is written to stderr.
- A background failure that ends the session (a definitive check-in answer, a refused renewal, a session that ran out and could not be renewed) clears the session and stops the background checks. Without a callback the SDK writes one line to stderr, `AuthForge: session ended (<code>)`. Check `is_authenticated()` where your app needs a license.
- A transient failure of an online check-in, without a callback, writes `AuthForge: background check failed (<code>); retrying next interval` to stderr and check-ins continue.
- An `on_failure` that raises is ignored.

`exit_on_failure=True` restores 2.0.1 exactly: a failure with no `on_failure`, or whose `on_failure` raises, **calls `os._exit(1)` to terminate the process**. `os._exit` skips all cleanup. `login_from_file()`, `validate_license()`, `activate_offline()` and `self_ban()` never end the process, with or without it.

**`validate_license()`** does not trigger `on_failure` or `os._exit`: check `result["valid"]` and `result["code"]`. The code is the server's error code or an SDK code; a request that got no complete answer is `network_error`, or `timeout` when the time ran out. `result["error"]` is the message, for logs: after a network failure it says what the connection reported (`url_error: ...`). Up to 3.1.0 that text was in `code` as well. When the code is `kill_switch` and you wrote a message for your users, `result["kill_switch_message"]` holds it; the key is absent otherwise.

**Response for another device or license.** `login()` and `validate_license()` require the signed response to name the HWID (or `hwid_override`) and license key they sent. One that names a different device or key, for example a response relayed through a proxy from someone else's license, fails the same way as a bad signature: `login()` calls `on_failure("login_failed", exc)` with an `AuthForgeError` whose `exc.code` is `signature_mismatch`, and `validate_license()` returns `code` `signature_mismatch`. The message is `signature_mismatch: signed response is for a different device or license`.

Recognized server errors (`KNOWN_SERVER_ERRORS`):
`invalid_app`, `app_secret_required`, `invalid_key`, `expired`, `revoked`, `hwid_mismatch`, `no_credits`, `app_burn_cap_reached`, `blocked`, `rate_limited`, `replay_detected`, `app_disabled`, `session_expired`, `revoke_requires_session`, `bad_request`, `malformed_request`, `demo_quota_exceeded`, `system_error`, `kill_switch` and `signed_out` (only from a signed refusal: see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)), and from `activate_offline()`: `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, plus the SDK code `offline_file_rejected`. Codes added to the server later are passed through unchanged.

**`activate_offline()`** does not trigger `on_failure` or `os._exit` either: it raises `AuthForgeError` (see [Self-serve offline activation](#self-serve-offline-activation)).

**`self_ban()`** does not trigger `on_failure` or `os._exit` either: every failure raises, a server rejection as `ValueError(code)` and a network failure as `AuthForgeError` with `exc.code` `network_error` or `timeout`. The server signs no self-ban answer, so one that carries `kill_switch` or `signed_out` is raised as `ValueError("unexpected_response: <code> without a signed refusal")`.

Request retries are automatic inside the internal HTTP layer, and every attempt carries a fresh nonce:
- `rate_limited`, or HTTP 429 with no error code: retry after 2s, then 5s (max 3 attempts total)
- `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` also arrive as HTTP 429 but are never retried immediately; online check-ins try again at the next interval
- no HTTP response at all (connection refused, reset or closed before an answer, timeout): sent once more after 2s. Any HTTP response, an error status or a response cut off in its body included, is final, since the server may already have acted on the request

**A `rate_limited` failure says which limit was hit.** When the server explains the answer, the message of the failure that is reported after the retries reads, for example, `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. That message is `str(exc)` of the `AuthForgeError` that `on_failure` and `get_last_failure()["error"]` carry and that `activate_offline()` raises, `error` in a `validate_license()` result, and the text of the `ValueError` from `self_ban()`. The code stays exactly `rate_limited` in `exc.code`, in `get_last_failure()["code"]` and in `code` of a `validate_license()` result, so compare the code and show the message. The explanation comes from the server's unsigned answer and is for display only: the SDK builds it from its own fixed sentences and two range-checked numbers, decides nothing from it and does not wait on it, so the retries above are unchanged. An older server gives the bare `rate_limited`.

### Background check failures

Background check failures reach `on_failure("heartbeat_failed", exc)`, where `exc` is an `AuthForgeError` (a `ValueError` subclass):

- `exc.code`: the server's error code from the response body, whatever the HTTP status (`revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `rate_limited`, `no_credits`, `system_error`, `malformed_request`, ...), or an SDK code: `network_error`, `timeout`, `http_error_<status>` (non-JSON error body), `invalid_json_response`, `unexpected_response`, `signature_mismatch`, `nonce_mismatch`.
- `exc.transient` / `exc.fatal`: the classification. `is_transient_error(code_or_exc)` is the same check as a function; `DEFINITIVE_ERROR_CODES` is the full list of fatal codes.

A failed check-in only counts as an AuthForge verdict when the body is a JSON object with `"status": "failed"` and a non-empty `error` string. Any other failure body (for example a proxy's JSON, or `{"status": "revoked"}`) is reported as `unexpected_response`, whose message includes the raw `status` and `error`.

| Kind | Codes | What the SDK does |
|---|---|---|
| Fatal | `revoked`, `expired`, `hwid_mismatch` (the HWID is no longer bound to the license, for example after an HWID reset), `blocked` (HWID/IP blacklisted or not whitelisted), `session_expired` (also raised locally when the session runs out and is not renewed), `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required` (the app requires its app secret and the client has none), `signature_mismatch`, `kill_switch` and `signed_out` (see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)), `hwid_override_required` (an SDK code: the machine has no usable device ID and the app passed no `hwid_override`, see [Hardware ID](#hardware-id); no request is sent, and there is no session to end), plus the `activate_offline()`-only codes `offline_activation_*` and `offline_file_rejected` | Clears the stored session (as `logout()` does) and stops background checks **before** calling `on_failure`, so the grace period cannot keep the app running on it. `on_failure` may call `login()` again. With `auto_renew`, a check-in answered `session_expired` renews the session instead (see [Session renewal](#session-renewal)). |
| Transient | Everything else: `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>`, `invalid_json_response`, `unexpected_response`, `nonce_mismatch`, any unrecognized code | Keeps the session and checks in again on the next `heartbeat_interval`. Once the session has run out, a transient failure renews it (`auto_renew`), and is reported as a fatal `session_expired` when there is no renewal or the renewal fails too. |

Transient failures keep checking in whether `on_failure` returns or raises. Without a callback, a transient failure prints `AuthForge: background check failed (<code>); retrying next interval` to stderr and check-ins continue; a fatal one, including the `session_expired` a transient failure becomes once the session has run out, ends the session and prints `AuthForge: session ended (<code>)` (or calls `os._exit(1)` with `exit_on_failure=True`). In default mode the refresh check-in and renewals report no transient failures at all: the next tick tries again. Network failures are reported once, with code `network_error` or `timeout`: as `heartbeat_failed` from check-ins and as `login_failed` from `login()`, never as a separate `network_error` reason. `activate_offline()` and `self_ban()` raise them as `AuthForgeError` instead.

`on_failure` runs on the background heartbeat thread with no SDK lock held, so calling `logout()`, `is_authenticated()` or `login()` from it is safe. A check-in that is still in flight when you call `logout()` or `login()` is discarded: it cannot restore the old session or report a failure for it.

To tolerate short outages but shut down on a definitive answer, have the callback signal your main thread and let the main thread save and exit:

```python
import sys
import threading
from authforge import AuthForgeClient, AuthForgeError

license_lost = threading.Event()

def handle_auth_failure(reason, exc):
    if reason == "heartbeat_failed" and isinstance(exc, AuthForgeError) and exc.transient:
        # Connectivity problem or AuthForge overloaded: keep running. The SDK
        # retries every heartbeat_interval; once the session has run out it
        # renews it, and reports session_expired (fatal) if that fails too.
        print(f"AuthForge check-in failed ({exc.code}), retrying", file=sys.stderr)
        return
    code = exc.code if isinstance(exc, AuthForgeError) else exc
    print(f"License check failed: {reason} ({code})", file=sys.stderr)
    # This can run on the heartbeat thread: signal the main thread instead of exiting here.
    license_lost.set()

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret="YOUR_APP_SECRET",
    public_key="YOUR_PUBLIC_KEY",
    online_heartbeat=True,
    ttl_seconds=3600,  # retry window for transient check-in failures
    on_failure=handle_auth_failure,
)

if not client.login(input("License key: ").strip()):
    sys.exit(1)

while not license_lost.is_set():
    do_one_unit_of_work()  # keep units short so the loop notices the signal quickly

save_user_work()
client.logout()
sys.exit(1)
```

If your main thread is blocked (for example in `input()` or a long `time.sleep()`) rather than looping, call `_thread.interrupt_main()` from the callback instead: it raises `KeyboardInterrupt` on the main thread, so your existing `try` / `finally` cleanup runs. `sys.exit()` inside the callback only ends the heartbeat thread. Calling `os._exit(1)` from the callback is a last resort for when the main thread cannot react at all: it skips `finally` blocks, `atexit` handlers and unflushed file writes, so save the user's work first.

## Self-ban (tamper response)

Use `self_ban()` when anti-tamper checks trigger:

```python
# Post-session (authenticated): defaults to revoke + HWID blacklist.
client.self_ban()

# Pre-session: pass license_key, SDK automatically disables revoke_license.
client.self_ban(license_key="AF-XXXX-XXXX-XXXX")

# Custom flags:
client.self_ban(
    blacklist_hwid=True,
    blacklist_ip=True,   # off by default, see below
    revoke_license=False,
)
```

`blacklist_ip` defaults to `False` (it was `True` up to 2.0.1): one IP address is often shared by an office, a school or a carrier's NAT, and blacklisting it blocks everyone behind it. Pass `blacklist_ip=True` to block the IP as well. The SDK always sends the flag; the server, too, blocks the IP only when a request asks for it.

`self_ban()` automatically chooses mode:
- Uses post-session mode when a session token is available (`session_token` arg or current SDK session).
- Falls back to pre-session mode using `license_key` + nonce (and the app secret when the client has one).
- In pre-session mode, revoke is forced off client-side to avoid unsafe key revocations.
- Every failure raises: a server rejection as `ValueError(code)`, a network failure (after one retry) as `AuthForgeError` with `exc.code` `network_error` or `timeout`. `self_ban()` never calls `on_failure` or `os._exit`, with or without a callback.
- Not available after `login_from_file()`: offline sessions have no server session, so `self_ban()` with no explicit `license_key` / `session_token` raises `ValueError("offline_session")` without contacting the server.

## How It Works

1. **Activate**: `login()` uses `hwid_override` if provided; otherwise it derives the HWID from the OS machine id (see [Hardware ID](#hardware-id)). It then generates a random nonce and sends everything to the AuthForge API. The server validates the license key, binds the HWID, deducts a credit, and returns a signed payload with a TTL. The SDK verifies the Ed25519 signature and nonce to prevent replay attacks, and checks that the payload names the HWID and license key it sent so a response issued for another device or license is rejected.

2. **Background checks**: a daemon thread wakes at the configured interval. By default it enforces the grace period: it re-verifies the stored signature and checks how much of the session is left; with `auto_renew` it also refreshes the session with one check-in near its end and renews it once it has run out. With `online_heartbeat=True`, it sends `/auth/heartbeat` with a fresh nonce at every interval and verifies the response.

3. **Crypto**: `/validate`, `/heartbeat` and `/renew` responses are all signed by AuthForge with your app's Ed25519 private key. The SDK verifies every signed `payload` using your configured `public_key` and rejects tampered responses.

4. **SDK identification**: every request to the AuthForge API carries the header `X-AuthForge-SDK: authforge-python/<version>` (for example `authforge-python/3.0.1`), so AuthForge can see which SDK versions are in use. It contains nothing but the SDK name and version.

## Hardware ID

The HWID (v2, since 2.0) is

`SHA256("authforge-hwid-v2|" + app_id + "|" + machine_id)` as lowercase hex,

where `machine_id` is the operating system's own machine id, trimmed and lowercased:

| OS | Source |
| -- | ------ |
| macOS | `IOPlatformUUID` (`/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`) |
| Linux | `/etc/machine-id`, then `/var/lib/dbus/machine-id` |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view, via `winreg`) |

These ids survive network changes, renames, disk usage and USB devices. Including the app id means two different apps on the same machine get unrelated HWIDs. Every AuthForge SDK computes the same value for the same app id and machine; `hwid_vectors.json` pins this. The HWID is sent with every auth request so the server can enforce per-device license limits.

On macOS the id comes from the `ioreg` command: a failed run (2 s deadline) is tried once more with a 5 s deadline. On Windows and Linux the SDK reads the registry value or the file itself, with no command.

**When the OS id cannot be read.** A client that could not read it at construction decides nothing then. The first call that needs the HWID (`login()`, `validate_license()`, `get_hwid()`, `get_hwid_source()`, `create_activation_request()`, a license file check, `activate_offline()`, `self_ban()`) reads it once more (on macOS one `ioreg` run of up to 5 s) and uses the OS id when that read works: a slow start at logon no longer gives a computer a second HWID. Only when that read fails too (for example a container without `/etc/machine-id`) does the SDK fall back to `legacy:<the pre-2.0 fingerprint of MAC, CPU and disk serial>` as the machine id, which can change with hardware or network changes. It then writes one line to stderr naming the reason, `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID`, and `get_hwid_source()` returns `"legacy"` (otherwise `"machine-id"`, or `"override"` with `hwid_override`). Once decided, the HWID stays the same for the life of the client. Give machines that are on the fallback a `hwid_override`: the fingerprint follows the network adapter, and each container has its own.

The fingerprint is `sha256("mac:<network address>|cpu:<processor name>|disk:<disk input>")`. The disk input is the start of what `wmic diskdrive get serialnumber` prints on Windows and of what `lsblk -ndo SERIAL` prints on Linux (a fixed word when the command prints nothing or cannot run). On macOS it is, since 3.3.0, the volume UUID of the data volume (the volume mounted at `/System/Volumes/Data`; the root volume's where there is none) from `system_profiler SPStorageDataType`, which belongs to the volume and does not change as the disk fills or as other volumes are mounted. Up to 3.2.0 it was the start of that report, which holds the free space of the first volume, so a Mac on the fallback had a new HWID on nearly every start. Such a Mac gets one new HWID with 3.3.0 and keeps it.

**How long the first call can block.** A client that read the OS id at construction never waits later. For one that could not, the first call that needs the HWID does the work: the second read takes no time on Windows and Linux (the registry value, the file) and up to 5 s on macOS (one `ioreg` run). Only when it fails too is the fingerprint read, and its disk command has a deadline: 2 s for `wmic` on Windows and for `lsblk` on Linux, 10 s for the storage report on macOS. A machine that is refused with `hwid_override_required` runs no disk command. In the worst case that is about 2 s on Windows and Linux and about 15 s on macOS, once per client; every later call uses the HWID that was decided.

**Upgrading from 3.2.0: one case changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0: it changes HWID once. On a license with a free seat it takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. A machine on which the machine id cannot be read at the first use either keeps its HWID, with two exceptions: a Mac (above), and a machine that is refused (below).

**A machine without any usable device ID: `hwid_override_required`.** When the OS id cannot be read and Python finds no network address (no interface, or none with an IPv4 address) for the machine either, `uuid.getnode()` returns a random number, and a fingerprint built on it would be a new device on every start: each start would take another seat of the license, or be refused with `hwid_mismatch`. The usual case is a container without `/etc/machine-id` that was started without a network; a container with only an IPv6 address is one too. Since 3.3.0 the SDK does not send such an ID. `get_hwid()` returns `""`, `get_hwid_source()` returns `"unavailable"`, one line on stderr says why, and every call that needs the HWID fails with the code `hwid_override_required` before anything is sent or written:

- `login()` returns `False` (`login_failed`; `get_last_failure()["code"]` is `hwid_override_required`).
- `validate_license()` returns `{"valid": False, "code": "hwid_override_required", ...}`.
- `activate_offline()`, `self_ban()`, `create_activation_request()` and `write_activation_request()` raise `AuthForgeError` with that code.
- `login_from_file()` still accepts a file made for any machine; a file bound to devices fails with `offline_login_failed` and that code. `verify_license_file()` reports `hwid_mismatch` for a bound file, as on any machine that is not in the file's list.

The fix is `hwid_override`: pass an identifier you control (a container or instance name, a customer or seat ID from your own configuration). The message of the error says so and links to <https://docs.authforge.cc/features/hwid-override>. A machine for which Python finds a network address, or with a readable OS id, is not affected, and neither is a client that already passes `hwid_override`.

The override is a new HWID. On such a machine every start sent another HWID before, so the license's seats are held by IDs that no start sends again: on a license with no free seat the first start with the override is refused with `hwid_mismatch`. Reset the license's HWIDs when you roll the override out. From then on each instance keeps its own HWID and holds one seat, so give the license as many seats as it has instances.

**What the SDK reports about the HWID.** `login()`, `validate_license()`, a renewal and `activate_offline()` send, next to the HWID, where it came from: `hwidSource` (`machine-id`, `legacy` or `override`), and with it `hwidRead` (`first`, `retry` or `late`: which read gave the OS id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list such as `timeout` or `no-file`, and whether the fingerprint has a network address: `found` or `none`). No text, path or address is sent. AuthForge records these words in the app's auth log, where the dashboard shows a device on a fallback ID, and decides nothing from them.

**Cloned machines share a machine id.** A disk image cloned without sysprep keeps Windows' `MachineGuid`, VM templates copy `/etc/machine-id`, and a container image with a machine id baked in (or a container that mounts the host's) gives every copy the same id. All those machines then get the same HWID: one seat covers all of them, and an HWID blacklist entry or self-ban for one blocks all of them. Regenerate the id on every clone (sysprep on Windows; on Linux, remove `/etc/machine-id` and run `systemd-machine-id-setup`; do not bake a machine id into container images or mount the host's), or pass a per-instance `hwid_override` with an identifier you control.

The helpers `hwid_from_machine_id`, `normalize_machine_id`, `parse_ioreg_platform_uuid` and `parse_reg_query_machine_guid` are exported for tooling and tests.

For non-device identities (for example Telegram users), pass `hwid_override` such as `tg:<user_id>`.

## Test Vectors

The shared `test_vectors.json` file validates cross-language Ed25519 verification behavior. `offline_license_vectors.json` (generated from a fixed test seed in the Node SDK repo) is the cross-SDK conformance suite for `.authforge` offline license files: good files plus the `bad_signature`, wrong key, `wrong_app`, `expired`, `hwid_mismatch`, `unsupported_version` and `bad_armor` rejects. `self_serve_activation_vectors.json` is the cross-SDK suite for `activate_offline()`: mocked `/auth/offline/activate` responses with the expected written file, session and error code. `hwid_vectors.json` (generated by `authforge-node/generate_hwid_vectors.mjs`) is the cross-SDK suite for HWID v2: derivation, machine id normalization, and the `ioreg` / `reg query` parsers. `session_scenario_vectors.json` (generated by `authforge-node/generate_session_scenario_vectors.mjs`) holds the cross-SDK session scenarios: the default-mode refresh, lost responses, renewal, online check-ins, the clocks, login responses and a client without an app secret; the test suite runs them against a real HTTP server on 127.0.0.1. `app_messages_vectors.json` (from the AuthForge server's tests, copied unmodified into every SDK) holds signed answers and an offline file with messages and versions, and how versions compare.

## Requirements

- Python 3.9+
- Dependency: `cryptography`

## License

MIT
