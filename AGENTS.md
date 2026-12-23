# AuthForge SDK: AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates by sending a license key + hardware ID to `POST /auth/validate`; the server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL. By default the app then runs through the **grace period**: it keeps running on the signed session without network calls, and with `auto_renew` (on by default) the SDK refreshes the session with one check-in near its end and renews a lapsed one with `POST /auth/renew`, so a long-running process keeps its license. Optionally, enable **online check-ins** (`online_heartbeat=True`): periodic `POST /auth/heartbeat` calls that pick up a revocation, an expiry or a device reset within one interval (they do not detect two copies on one device ID). If the license is revoked or expired, the session ends, `is_authenticated()` turns `False`, and you handle it (typically save and exit the app). The SDK never ends the process itself unless `exit_on_failure=True`.

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `login_from_file()` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (`app_secret=None`). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `login()` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `create_activation_request` / `write_activation_request`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

A third, **separate** mode is **self-serve offline activation**: `activate_offline(license_key, path=...)` makes **one** online call (`POST /auth/offline/activate`) that turns the license key into a lifetime `.authforge` file bound to this machine, verifies it locally, writes it to `path` and authenticates the client exactly like `login_from_file()`. Later launches use `login_from_file()` with no network. Unlike air-gapped files it is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). The app owner must opt the app in, and only perpetual, seat-limited licenses qualify. Use it only when the user wants one-time activation followed by permanent offline use (for example a one-time-purchase desktop app); a refund or chargeback revokes the license online but cannot reach files already issued.

## Billing model (so you can pick sensible intervals)

- **1 `login()` or `validate_license()` = 1 credit** (one `/auth/validate` debit each).
- **1 renewal (`POST /auth/renew`) = 1 credit**, the price of a validate; only needed when a session ran out before it could be refreshed.
- **10 online check-ins = 1 credit** (billed on every 10th successful `/auth/heartbeat` per license). Grace period checks are local and free, except the one refresh check-in per session lifetime that `auto_renew` sends.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `login_from_file()` / `verify_license_file()` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free** (`activate_offline()`, charged to the app owner; a refused activation costs nothing).
- Keep `heartbeat_interval` at `>= 10` seconds (`900` / 15 min is the typical desktop default). `/auth/heartbeat` is limited to 6 requests/minute per license key, and revocations still take effect on the **next** check-in.

## Installation

Prefer **`pip install authforge-sdk`** from [PyPI](https://pypi.org/project/authforge-sdk/) (installs the `cryptography` dependency). Imports remain **`from authforge import ...`**. For a vendored single-file layout, copy `authforge.py` and add `cryptography` to your environment. Requires Python 3.9+.

## Minimal working integration

```python
import sys
import threading
from typing import Optional

from authforge import AuthForgeClient, AuthForgeError

license_lost = threading.Event()


def on_failure(reason: str, exc: Optional[Exception]) -> None:
    if reason == "heartbeat_failed" and isinstance(exc, AuthForgeError) and exc.transient:
        return  # network blip / rate_limited: the SDK checks in again next interval
    print(f"AuthForge: {reason}", file=sys.stderr)
    if exc is not None:
        print(exc, file=sys.stderr)
    # on_failure can run on the heartbeat thread: signal the main thread instead of exiting here.
    license_lost.set()


def main() -> None:
    client = AuthForgeClient(
        app_id="YOUR_APP_ID",
        app_secret=None,  # or the app secret, if the app requires it
        public_key="YOUR_PUBLIC_KEY",  # required: base64 Ed25519 key from the dashboard
        on_failure=on_failure,
    )
    license_key = input("Enter license key: ").strip()
    if not client.login(license_key):
        failure = client.get_last_failure()
        print(f"Login failed: {failure['code'] if failure else 'unknown error'}", file=sys.stderr)
        sys.exit(1)
    # --- Your application code starts here ---
    print("Running with a valid license.")
    while not license_lost.is_set():
        license_lost.wait(1.0)  # replace with short units of work that check license_lost between them
    # --- Your application code ends here ---
    # Save the user's work here, then stop.
    client.logout()
    sys.exit(1)


if __name__ == "__main__":
    main()
```

This activates once and then runs through the grace period, refreshing or renewing the session as it nears or passes its end. To pick up a revocation, an expiry or a device reset within minutes, add `online_heartbeat=True` (and optionally tune `heartbeat_interval`).

## Constructor parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `app_id` | `str` | yes | n/a | Application ID |
| `app_secret` | `str \| None` | yes, but may be `None` | n/a | Application secret. Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Pass `None` or `""` for an app that does not require it: the client then sends no secret on `login` / `validate_license` / renewal / `self_ban` / `activate_offline`, and the build contains nothing secret. Also pass `None` for `login_from_file`-only builds. The argument itself cannot be left out (it is the second positional parameter). |
| `public_key` | `str \| Sequence[str]` | yes | n/a | Base64 Ed25519 public key from the dashboard. Accepts one key, a list, or a comma-separated string; the SDK trusts a signature matching **any** entry (key rotation) |
| `heartbeat_mode` | `str \| None` | no | `None` | Deprecated shim: `"LOCAL"` maps to the default (grace period), `"SERVER"` maps to `online_heartbeat=True`. Emits a `DeprecationWarning` when provided (case-insensitive) |
| `heartbeat_interval` | `int` | no | `900` | Seconds between background checks (minimum `10`); applies to grace period checks and online check-ins. The constructor warns on stderr when it is at least half the session TTL |
| `api_base_url` | `str` | no | `https://auth.authforge.cc` | API base URL. `http://` is refused (`ValueError`) unless the host is `127.0.0.1`, `::1` or `localhost` |
| `on_failure` | `Callable[[str, Optional[Exception]], None] \| None` | no | `None` | Called on activation/check-in/network failure (not used by `validate_license`, `activate_offline` or `self_ban`, which report failures without it). Failures are also recorded for `get_last_failure()`. If omitted, a failed `login()` just returns `False`, a transient background check failure prints a one-line warning to stderr and check-ins continue, and a failure that ends the session prints `AuthForge: session ended (<code>)`. The process is never ended unless `exit_on_failure=True` |
| `request_timeout` | `int` | no | `15` | HTTP timeout (seconds) |
| `ttl_seconds` | `int \| None` | no | `None` (server default: 86400) | The session TTL: how long one signed session lasts. Server clamps to `[3600, 604800]` (1h to 7d); preserved across check-in refreshes and sent with renewals. |
| `hwid_override` | `str \| None` | no | `None` | Optional custom HWID/subject string. When set to a non-empty value (for example `tg:123456789`), the SDK sends it instead of deriving the HWID from the OS machine id. |
| `online_heartbeat` | `bool` (keyword-only) | no | `False` | Enable online check-ins: periodic `POST /auth/heartbeat`, which picks up a revocation, an expiry or a device reset within one interval |
| `auto_renew` | `bool` (keyword-only) | no | `True` | Refresh the session with one check-in near its end and renew a lapsed one with `POST /auth/renew` (1 credit). `False` restores 2.0.1: the session ends when its TTL runs out |
| `exit_on_failure` | `bool` (keyword-only) | no | `False` | `True` restores 2.0.1: a failure with no `on_failure` (or whose `on_failure` raises) ends the process with `os._exit(1)` |
| `app_version` | `str \| None` (keyword-only) | no | `None` | The version of your own app, for example `2.4.1`. Sent with `login()`, `validate_license()`, a renewal and `activate_offline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Left out, nothing is sent. |
| `on_message` | `Callable[[AppMessage], None] \| None` (keyword-only) | no | `None` | Receives each new message you wrote to your users in the dashboard. Also called from the background thread |
| `message_state_path` | `str \| None` (keyword-only) | no | `None` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `message_state_path=""` writes no file, and such a message then comes once per start |

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

## Migrating from heartbeat_mode

Earlier releases required `heartbeat_mode="LOCAL"` or `"SERVER"` as the 4th argument. It is now optional and deprecated (still accepted, but emits a `DeprecationWarning`):

- `heartbeat_mode="LOCAL"`: remove the argument; the grace period is the default.
- `heartbeat_mode="SERVER"`: replace with `online_heartbeat=True`.

The attribute `client.heartbeat_mode` still exists for back-compat and reflects the effective policy (`"SERVER"` when online check-ins are enabled, `"LOCAL"` otherwise).

## Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `login(license_key: str)` | `bool` | Activates: validates the license online, verifies signatures, starts the background check thread |
| `validate_license(license_key: str)` | `ValidateLicenseResult` | Same validate + signatures as login; no session persistence or background checks; **never** calls `on_failure` or `os._exit`. A failure is `{"valid": False, "code", "error"}`: `code` is the bare code to compare (`revoked`, `network_error`, `timeout`, ...), `error` the message to log; for `kill_switch` with a message there is also `kill_switch_message` |
| `login_from_file(path_or_text: str)` | `bool` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts background checks. Failures -> `on_failure("offline_login_failed", exc)`, `get_last_failure()` + `False`; never `os._exit` |
| `activate_offline(license_key, path=None)` | `bool` | Self-serve offline activation: one online call -> lifetime HWID-bound `.authforge` file, verified locally before an atomic write to `path`, then applied like `login_from_file`. Returns `True`; raises `AuthForgeError` on any failure; never calls `on_failure` or `os._exit` |
| `self_ban(*, license_key=None, session_token=None, revoke_license=True, blacklist_hwid=True, blacklist_ip=False)` | `dict` | `/auth/selfban`: blacklists the HWID (the IP only with `blacklist_ip=True`: an IP is often shared), optionally revokes (session mode only). Raises `ValueError` on any failure, a network failure as `AuthForgeError` `network_error` / `timeout`; never calls `on_failure` or `os._exit` |
| `verify_license_file(path_or_text, *, now=None)` | `VerifyLicenseFileResult` | Same offline checks without changing client state |
| `get_offline_license()` | `dict \| None` | `jti`, `expires_at`, `hwid_policy`, … of the offline file in use; after `activate_offline()` also `replay` (`True` when the server returned a file this machine already had) |
| `get_session_kind()` | `"online" \| "offline" \| None` | Kind of session the client holds; `None` when logged out |
| `get_hwid()` | `str` | HWID this client sends; the customer reports it so the operator can mint a bound file |
| `get_hwid_source()` | `"machine-id" \| "legacy" \| "override" \| "unavailable"` | Where the HWID comes from; `"legacy"` (the pre-2.0 fingerprint) only when the OS machine id could not be read at construction and again at the first use of the HWID, with one stderr line naming the reason; `"unavailable"` when the machine has no usable device ID (`get_hwid()` is `""`, calls fail with `hwid_override_required`) |
| `get_last_failure()` | `dict \| None` | The last failure reported: `reason`, `code`, `error`. Recorded with or without `on_failure`; a successful `login()` / `login_from_file()` clears it |
| `create_activation_request(**kwargs)` | `str` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `login()`. Hostname omitted unless `include_machine_name=True` |
| `write_activation_request(path, **kwargs)` | `None` | Writes that file as UTF-8 |
| `logout()` | `None` | Stops background checks and clears session state |
| `is_authenticated()` | `bool` | True while the online session has time left (signed lifetime, measured on the monotonic and wall clocks) or the offline file has not expired; a pure query |
| `get_session_data()` | `dict \| None` | Decoded signed payload map |
| `get_updates_until()` | `str \| None` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `None` when the license has none. The SDK decides nothing from it |
| `get_app_messages()` | `list[AppMessage]` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `get_min_app_version()`, `get_latest_app_version()` | `str \| None` | The oldest version of the app still supported and the newest one, as its owner set them |
| `is_update_required()`, `is_update_available()` | `bool \| None` | Whether `app_version` is older than the minimum and than the newest version; `None` when the SDK cannot tell. Only reported |
| `get_app_variables()` | `dict \| None` | App-scoped variables |
| `get_license_variables()` | `dict \| None` | License-scoped variables |

## Error codes the server can return

Full set (`KNOWN_SERVER_ERRORS`): invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, demo_quota_exceeded, system_error, kill_switch, signed_out, offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached, plus the SDK code offline_file_rejected. Unrecognized codes are passed through verbatim.

Notes:
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (a renewal runs validate's checks), never from `/auth/heartbeat`. `rate_limited` can be returned by `/auth/validate`, `/auth/renew` (validate's limits) and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `/auth/heartbeat` returns `hwid_mismatch` when the HWID is no longer bound to the license (for example after an HWID reset) and `blocked` when the HWID/IP is blacklisted or not whitelisted.
- `app_burn_cap_reached` means the app's configured credit burn cap is hit; `revoke_requires_session` means a pre-session self-ban tried to revoke a license (only session-authenticated self-ban can revoke).
- `session_expired` is also raised locally when the session runs out and is not renewed, and for a signed session with no time left. With `auto_renew`, a check-in answered `session_expired` renews the session (`POST /auth/renew`) instead of ending it.
- `app_secret_required` (the app requires its app secret and the client sent none; never retried) has a longer message that says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. It is `str(exc)`, `error` in a `validate_license()` result, and the text of the plain `ValueError` from `self_ban()`. The code stays exactly `app_secret_required` in `exc.code`, `get_last_failure()["code"]` and `validate_license()`'s `code`: compare the code, never `str(exc)`. A renewal answered with it ends the session.
- `kill_switch` (the app's owner switched the app off for its users) and `signed_out` ("sign out everywhere" on the license; a new `login()` works) are reported only from a refusal the server signed for this very request. Both are definitive. `exc.kill_switch_message` is the owner's text for the app's users, or `None`; a failed `validate_license()` carries it as `kill_switch_message` (the key is absent when there is none). An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session. A check-in or a renewal refused with one of them clears the session before `on_failure` runs. A `login()` refused with `kill_switch` starts no session and leaves an earlier session the client still holds; that one ends at its own next check-in or renewal.

Heartbeat failure classification (`AuthForgeError.transient` / `is_transient_error()`):
- **Fatal** (`DEFINITIVE_ERROR_CODES`, the only allowlist): `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, `signature_mismatch`, `kill_switch`, `signed_out`, `hwid_override_required` (an SDK code, raised before any request: see HWID v2 below), plus the `activate_offline()` codes `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` and `offline_file_rejected`. The SDK clears the stored session (as `logout()`) and stops check-ins before calling `on_failure`.
- **Transient**: everything else, including `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>`, `unexpected_response` and unknown codes. The session is kept and the SDK checks in again next interval; once the session has run out, a transient failure renews it (`auto_renew`) and becomes a fatal `session_expired` when there is no renewal or it fails too.
- A failed check-in is a verdict only if the body is a JSON object with `"status": "failed"` and a non-empty string `error`; any other failure body becomes `unexpected_response` (message includes the raw `status`/`error`).
- `rate_limited` (or a 429 with no code) is retried after 2s then 5s; the 429 codes `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached` are not retried immediately. A request that got no HTTP response is sent once more after 2s. Every attempt carries a fresh nonce.
- A `rate_limited` the server explained has a longer message, for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds` (either part can be missing; an older server gives the bare `rate_limited`). It is `str(exc)`, `error` in a `validate_license()` result, and the text of the plain `ValueError` from `self_ban()`. The code stays exactly `rate_limited` in `exc.code`, `get_last_failure()["code"]` and `validate_license()`'s `code`: compare the code, never `str(exc)`, and show the message to the user. The text comes from the server's unsigned answer and is for display only: do not parse it and do not sleep on its seconds; the SDK has already retried after 2s and 5s and waits on nothing in it.
- `on_failure` runs on the heartbeat thread with no SDK lock held: calling `logout()`, `is_authenticated()` or `login()` from it is safe. An in-flight check-in never restores a session after `logout()`/`login()`.

## Common patterns

### Reading license variables (feature gating)

```python
vars_map = client.get_license_variables() or {}
tier = vars_map.get("tier")
```

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```python
updates_until = client.get_updates_until()  # after login(), login_from_file() or activate_offline()
if updates_until is not None:
    window_end = datetime.fromisoformat(updates_until.replace("Z", "+00:00"))
    if BUILD_DATE > window_end:  # BUILD_DATE: a timezone-aware datetime
        ...  # this build is outside the customer's update window
```

`None` means the license has no window (do not treat it as ended). `validate_license()` returns the same value as `updates_until` on a successful result.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```python
def show(message):  # also called from the SDK's background thread
    ui.call_soon(lambda: ui.show_notice(message["title"], message["body"]))  # plain text

client = AuthForgeClient(..., app_version=APP_VERSION, on_message=show)
if client.login(license_key) and client.is_update_required():
    ui.show_notice("Update needed", f"Version {client.get_min_app_version()} or newer is supported.")
```

`on_message` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `message_state_path` names another one, and `message_state_path=""` writes none. `get_app_messages()` lists all current ones. `is_update_required()` is `None` when the SDK cannot tell (no session, or `app_version` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```python
def on_failure(reason, exc):  # also called from the SDK's background thread
    if getattr(exc, "code", None) == "kill_switch":
        show_notice(exc.kill_switch_message or "This app is not available at the moment.")  # plain text
        request_shutdown()  # the SDK never ends the process for this
```

It arrives at the next `login()`, refresh or renewal in the default mode (at most one session lifetime later), and within one `heartbeat_interval` with `online_heartbeat=True`. An offline file never learns of it.

### Graceful shutdown

```python
client.logout()
```

### Offline license file (air-gapped machine, only when asked)

```python
# Step 1 (customer machine): print the HWID so the operator can bind the file to it.
print(client.get_hwid())

# Step 2 (operator): mint the .authforge file in the dashboard or via
# POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

# Step 3 (customer machine): authorize with the file. No network, no check-ins.
if not client.login_from_file("license.authforge"):
    # on_failure already received ("offline_login_failed", ValueError(code)) where code is one of
    # bad_armor | bad_signature | unsupported_version | malformed_payload | wrong_app | expired | hwid_mismatch
    sys.exit(1)
```

Offline file error codes (in check order): `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`.

### Self-serve offline activation (one online call, then offline forever; only when asked)

```python
import os
import sys

from authforge import AuthForgeClient, AuthForgeError

LICENSE_PATH = os.path.join(os.path.expanduser("~"), ".myapp", "license.authforge")

client = AuthForgeClient(
    app_id="YOUR_APP_ID",
    app_secret=None,  # or the app secret, if the app requires it
    public_key="YOUR_PUBLIC_KEY",
    on_failure=lambda reason, exc: None,  # receives ("offline_login_failed", exc) from login_from_file
)

if not (os.path.exists(LICENSE_PATH) and client.login_from_file(LICENSE_PATH)):
    # No file yet, or it failed (e.g. hwid_mismatch after a hardware change): activate once.
    key = input("License key: ").strip()
    try:
        client.activate_offline(key, path=LICENSE_PATH)  # verifies, writes atomically, authenticates
    except AuthForgeError as exc:
        if exc.code == "offline_activation_limit_reached":
            print("This license is used on its maximum number of machines. Contact the vendor.")
        elif exc.transient:
            print(f"Could not activate right now ({exc.code}); try again.")
        else:
            print(f"Activation failed: {exc.code}")
        sys.exit(1)
```

- Returns `True`; raises `AuthForgeError` on any failure. It is an online call: it sends the App Secret when the client has one, and the build ships the secret only if the app requires it.
- On failure nothing is written to `path` (an existing file is left untouched), the call does not authenticate the client (an existing session is kept, not logged out), and `on_failure` / `os._exit` are never called.
- Codes: `offline_activation_disabled` (app not opted in), `offline_activation_requires_perpetual`, `offline_activation_requires_seats` (shared/unlimited keys cannot self-serve), `offline_activation_limit_reached` (machine cap used; HWID resets do not free it; tell the user to contact the vendor), server `hwid_mismatch` (no free seat), `offline_file_rejected` (SDK: the returned file failed local verification; the verifier's reason is in `str(exc)`), `file_write_failed` (transient). Existing codes (`invalid_key`, `revoked`, `invalid_app`, `app_secret_required`, `no_credits`, `rate_limited`, ...) keep their meaning and classification.
- Billing: 1 new offline activation = 2 credits (app owner); re-activating the same machine is free and returns the identical file.

### Custom error handling

Server error codes appear as `AuthForgeError` (a `ValueError` subclass) in the `exc` passed to `on_failure`: `exc.code` is the code (e.g. `invalid_key`, `revoked`, `hwid_mismatch`), `str(exc)` the message. Reasons are `login_failed`, `heartbeat_failed`, or `offline_login_failed`; network failures arrive once as `login_failed` or `heartbeat_failed` with `exc.code` `network_error` or `timeout`. `activate_offline()` and `self_ban()` never call `on_failure`: they raise, a network failure as `AuthForgeError` with that same code. For `heartbeat_failed`, `exc` is always an `AuthForgeError`; use `exc.transient` to tolerate outages.

```python
import sys
import threading
from typing import Optional

from authforge import AuthForgeError

license_lost = threading.Event()  # the main loop checks this, saves work, then exits

def on_failure(reason: str, exc: Optional[Exception]) -> None:
    if reason == "heartbeat_failed" and isinstance(exc, AuthForgeError) and exc.transient:
        return  # network / rate_limited / no_credits / unexpected_response: SDK retries next interval
    code = exc.code if isinstance(exc, AuthForgeError) else exc
    if code in {"invalid_key", "expired", "revoked", "hwid_mismatch", "blocked"}:
        print(f"License issue: {code}", file=sys.stderr)
    license_lost.set()  # sys.exit() on the heartbeat thread would only end that thread
```

If the main thread blocks instead of looping, `_thread.interrupt_main()` from the callback raises `KeyboardInterrupt` there so `try` / `finally` cleanup runs. `os._exit(1)` inside the callback is a last resort: it skips all cleanup, so save the user's work first.

## Do NOT

- Do not render `exc.kill_switch_message` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `title` or `body` as HTML or Markdown: they are plain text
- Do not end the app because of `is_update_required()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it: pass `app_secret=None`; the app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it: use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it: it is definitive. The app requires its app secret and the client has none; pass `app_secret`, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `login_from_file` builds: pass `None` or `""`; verification only needs app id + public key. (Self-serve `activate_offline()` builds make one online call; they ship the secret only if the app requires it.)
- Do not call `activate_offline()` on every launch: try `login_from_file(path)` first and activate only when there is no valid file
- Do not confuse the server's `hwid_mismatch` from `activate_offline()` (no free seat) with `offline_file_rejected` (the returned file failed local verification)
- Do not retry `hwid_override_required` and do not catch it to go on without a license: the OS machine id cannot be read and Python finds no network address (no interface, or none with an IPv4 address), so the machine has no stable device ID. Pass `hwid_override` with an identifier the app's owner controls (a container or instance name, a seat ID from configuration). Do not invent a random value per start: that is the failure the code prevents. The override is a new HWID: on a license with no free seat the first start with it answers `hwid_mismatch` until the license's HWIDs are reset (dashboard, Developer API, or the customer in the self-service portal), and from then on each instance holds a seat of its own
- Do not send `hwidSource`, `hwidRead`, `hwidFallbackReason` or `hwidFallbackAddress` yourself and do not branch on them: the SDK adds them and AuthForge only records them
- Do not skip handling failures: without `on_failure`, a failed `login()` only returns `False` (read `get_last_failure()` for the code) and a session that ends only prints `AuthForge: session ended (<code>)` to stderr, so check `is_authenticated()` where the app needs a license. The SDK no longer ends the process; pass `exit_on_failure=True` only for the 2.0.1 behaviour (`os._exit(1)`, which skips your cleanup)
- Do not call `os._exit()` from `on_failure` as the normal shutdown path: signal the main thread (a `threading.Event`, or `_thread.interrupt_main()`) so it can save work and exit cleanly
- Do not treat every `heartbeat_failed` as a network blip or every one as fatal: check `exc.transient`. Fatal failures have already cleared the session, so do not keep the app running on it
- Do not call `login()` on every app action: call it once at startup; the grace period (or online check-ins) handles the rest
- Do not pass `heartbeat_mode` in new code: it is deprecated. Use the default grace period, or `online_heartbeat=True` when you need a revocation, an expiry or a device reset picked up within one interval. Check-ins do not detect two copies running on one device ID
- Do not treat the grace period as persistent offline licensing: it is session continuation after one successful online activation (kept alive by a refresh check-in and, when it lapses, a 1-credit renewal), and revocations are only picked up at the next check-in or renewal
- Do not turn `auto_renew` off for long-running processes (bots, services) unless they should stop when the session TTL runs out
- Do not set `blacklist_ip=True` in `self_ban()` casually: an IP is often shared by an office or a carrier NAT, and everyone behind it gets `blocked`
- Do not point `api_base_url` at a plain `http://` host: it is refused unless the host is `127.0.0.1`, `::1` or `localhost`
- Do not reach for `login_from_file()` unless the user explicitly needs air-gapped / offline-file licensing: the default is online `login()` + grace period
- Do not expect an online revoke to disable an offline file that is already on a customer machine: the file stays valid until its own `expiresAt`; prefer short expiries and HWID-bound files
- Do not mint or accept `hwid.mode: "any"` files casually: anyone who copies an unbound file has a working license
- Do not call `login_from_file()` with another app's public key or app id: the file is rejected with `bad_signature` / `wrong_app` by design
- Do not try to build `.authforge` files client-side: only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `self_ban()` or any other online method after `login_from_file()`: an offline session has no server session (`get_session_kind()` is `"offline"`), so `self_ban()` raises `ValueError("offline_session")` without contacting the server and online check-ins never start; machines that can reach AuthForge should use online `login()`
- Do not bind an offline file to an HWID collected before upgrading to 2.0: HWID v2 replaced the old fingerprint, so pre-2.0 HWIDs no longer match; collect it again with `create_activation_request()` (since 2.0 any AuthForge SDK gives the same HWID for the same app id and machine)

## HWID v2

The HWID is `sha256("authforge-hwid-v2|" + app_id + "|" + machine_id)` (lowercase hex), where `machine_id` is the trimmed, lowercased OS machine id: macOS `IOPlatformUUID`, Linux `/etc/machine-id` (then `/var/lib/dbus/machine-id`), Windows `MachineGuid` (64-bit registry view). On macOS a failed `ioreg` run is tried once more with a 5 s deadline. A client that could not read the OS id at construction decides nothing then: the first call that needs the HWID (`login()`, `validate_license()`, `get_hwid()`, `get_hwid_source()`, `create_activation_request()`, a file check, `activate_offline()`, `self_ban()`) reads it once more (macOS: one `ioreg` run of up to 5 s) and uses it when that works. Only when that fails too does the SDK fall back to `legacy:<pre-2.0 fingerprint>` (`sha256("mac:<address>|cpu:<processor>|disk:<disk input>")`; the disk input is the start of the `wmic` / `lsblk` serial output on Windows and Linux, and on macOS, since 3.3.0, the data volume's UUID from `system_profiler SPStorageDataType`, found by `_macos_disk_input()`, where up to 3.2.0 it was the start of that report with the free space in it, so the HWID of a Mac on the fallback was new on nearly every start) and write one stderr line naming the reason; `get_hwid_source()` returns `"legacy"` then (`"machine-id"` or `"override"` otherwise). The HWID never changes during the life of a client. The stderr line (the fallback warning, the refusal line) is written after the HWID is stored and the settle lock is released, once, by the call that settled, so a stderr writer may ask the client for its HWID. Blocking: the second read takes no time on Windows and Linux (the registry value, the file) and up to 5 s on macOS (one `ioreg` run). Only when it fails too is the fingerprint read, and its disk command has a deadline: 2 s for `wmic` on Windows and for `lsblk` on Linux, 10 s for the storage report on macOS. A machine that is refused with `hwid_override_required` runs no disk command. Upgrading from 3.2.0: a computer whose machine id could not be read at construction but is read at the first use moves from its fallback HWID to its machine-id HWID once (one more seat, or `hwid_mismatch` on a full license until its HWIDs are reset); a machine on which it cannot be read at the first use either keeps its HWID, except a Mac (new disk input, below) and the refused machines. One case has no fallback: when Python finds no network address (no interface, or none with an IPv4 address) either (a container without `/etc/machine-id` started without a network, or with only an IPv6 address), `uuid.getnode()` is a random number and the fingerprint would be new on every start, so the client has no HWID (`get_hwid()` is `""`, `get_hwid_source()` is `"unavailable"`) and `login()` (returns `False`), `validate_license()` (the failure dict), `activate_offline()`, `self_ban()`, `create_activation_request()` and `write_activation_request()` (raise `AuthForgeError`) fail with the definitive code `hwid_override_required` before any request; `login_from_file()` still accepts a file for any machine and fails with that code for a bound file. The fix is `hwid_override`. `login()`, `validate_license()`, a renewal and `activate_offline()` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Cloned machines (images without sysprep, VM templates, containers with a baked-in or host-mounted machine id) share one HWID: regenerate the id per clone (sysprep; `systemd-machine-id-setup` after removing `/etc/machine-id`) or pass a per-instance `hwid_override`.

`hwid_vectors.json` (version 3; its `report` section pins the words above and what each state sends, `macosDiskInput` the disk input on macOS, and `unusable.pythonNode` which network address inputs make a fingerprint that is refused) is generated by `authforge-node/generate_hwid_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos in the same change.

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.
