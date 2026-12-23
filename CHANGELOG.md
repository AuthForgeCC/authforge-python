# Changelog

## Unreleased

### Fixes

- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read at construction (on macOS `ioreg` did not answer in time, for example at logon; on Linux the file was not there yet), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing at construction in that case. The first call that needs the HWID (`login()`, `validate_license()`, `get_hwid()`, `get_hwid_source()`, `create_activation_request()`, a license file check, `activate_offline()`, `self_ban()`) reads the machine id once more (on macOS one `ioreg` run of up to 5 s) and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not at construction. A client whose first read works behaves as before, and a HWID never changes during the life of a client.
- **A Mac on the fallback keeps one HWID.** On macOS the disk input of the legacy fingerprint was the first 256 characters of what `system_profiler SPStorageDataType` prints. They hold the free space of the first volume in bytes, and which volume is first depends on what is mounted, so a Mac whose OS machine id could not be read sent a new HWID on nearly every start: each start took another seat of the license, or was refused with `hwid_mismatch`. From 3.3.0 the input is the volume UUID of the data volume (the volume mounted at `/System/Volumes/Data`; the root volume's where there is none), which stays the same until the volume is erased. Such a Mac gets one new HWID with 3.3.0, then a stable one. Nothing changes for a Mac whose machine id is read (the usual case) or that has a `hwid_override`.
- On Windows and Linux the legacy fingerprint is unchanged: a machine that was on it, and has a network address, stays on the same HWID.

### Changed

- **A machine without any usable device ID is refused with `hwid_override_required`. Check this when upgrading if your app runs in containers without a network.** When the OS machine id cannot be read and the machine has no network address either, `uuid.getnode()` returns a random number, so the legacy fingerprint was a new HWID in every process: every start took another seat or was refused with `hwid_mismatch`, and on a license without a device limit every start was recorded as a new device. The typical case is a container started without a network (`docker run --network none`) from an image without `/etc/machine-id`. The SDK no longer sends such an ID. `get_hwid()` returns `""`, `get_hwid_source()` returns the new value `"unavailable"`, one line on stderr says why, and the calls that need the HWID fail before anything is sent or written: `login()` returns `False` with the code `hwid_override_required` in `get_last_failure()`, `validate_license()` returns `{"valid": False, "code": "hwid_override_required", ...}`, and `activate_offline()`, `self_ban()`, `create_activation_request()` and `write_activation_request()` raise `AuthForgeError` with that code. `login_from_file()` still accepts a file made for any machine; a file bound to devices fails with `offline_login_failed` and that code. Pass `hwid_override` with an identifier you control (a container or instance name, a seat ID from your configuration); the error's message says so.
- Who this stops: an app without `hwid_override` on a machine with no readable OS machine id and no network address. That includes such a machine on a license without a device limit, where every start logged in and was recorded as a new device, and on a license with seats to spare, where every start took one more until none was left. `login_from_file()` with a file made for any machine keeps working there. A machine with a network address, a machine whose OS id can be read, and every client that passes `hwid_override` are not affected.
- `hwid_override_required` is a definitive code (`DEFINITIVE_ERROR_CODES`, `exc.fatal`). It is an SDK code: the server never sends it.

### Added

- **The SDK reports where the HWID came from.** `login()`, `validate_license()`, a renewal and `activate_offline()` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `self_ban()` do not send them. An older AuthForge backend ignores the fields.
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`.

## 3.2.0

### Added

- **`app_version`**: a new keyword-only option for the version of your own app, for example `2.4.1`. It is sent as `appVersion` with `login()`, `validate_license()`, a renewal and `activate_offline()`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Anything but a string raises `ValueError`. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `on_message` receives each message you write to your users in the dashboard, and `get_app_messages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `message_state_path` names another file, and `message_state_path=""` writes none.
- **The minimum version**: `get_min_app_version()` and `get_latest_app_version()` return the versions you set in the dashboard, and `is_update_required()` and `is_update_available()` compare them with `app_version`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `login()`, `validate_license()`, a renewal, a check-in and `activate_offline()` fail with the new code `kill_switch`, and `exc.kill_switch_message` holds the text you wrote for your users (`None` when you wrote none; a failed `validate_license()` has it under the key `kill_switch_message`, which is absent when there is none). "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out`; a new `login()` works. Both codes are definitive (`exc.fatal`) and are in `DEFINITIVE_ERROR_CODES` and `KNOWN_SERVER_ERRORS`. The SDK still never ends your process for a failure unless `exit_on_failure` asks for it. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. One thing is new for them: a failed answer that carries a signed part (`payload` or `signature`) which does not pass the check is `unexpected_response`, whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. The server sends a signed part only with the two signed refusals, so you see this only when an answer was changed on the way or the client cannot verify it, for example a build that does not hold the key the server signs with. `self_ban()`, whose answers the server does not sign, raises its plain `ValueError` with the text `unexpected_response: <code> without a signed refusal` for an answer that carries either code; every other refusal of a self-ban is as before.
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **`validate_license()` returns the documented code on a network failure.** When the request got no complete answer from the server, `code` in the result is now `network_error`, or `timeout` when the time ran out. Until now it held the exception's text (`url_error: <what the connection reported>`), so an app that compared the code with `network_error` or `timeout` never matched. The text is still in `error`. **Check this when upgrading** if your app looks for `url_error` in `code`: compare with `network_error` and `timeout`, or read `error`. `login()`, check-ins, renewals, `activate_offline()` and `self_ban()` already reported these codes and are unchanged.
- `code` is never a sentence: a failure without a code of its own (an answer that is not valid base64, for example) is `unknown_error`, as `get_last_failure()["code"]` is after `login()`. Every other code is the same as before.
- **A refusal that the server signed is never a session.** A refusal such as the kill switch's says `"status":"failed"` inside its signed payload. `login()`, `validate_license()`, a renewal and a check-in now refuse such a payload with `unexpected_response` when the unsigned `status` beside it says success: that one can be changed on the way. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. Such an answer was already refused, with `missing_sessionToken`, because it holds no session token; the refusal no longer rests on that. `unexpected_response` is a transient code, so a check-in or a renewal that gets such an answer keeps the session it has.

## 3.1.0

### Added

- `get_updates_until()`: the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `None` when the license has none. `validate_license()` returns it as `updates_until` on a successful result, and `verify_license_file()` and `get_offline_license()` report it for an offline file. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client created with `app_secret=None` or `""` now makes its online calls and sends no `appSecret` field: `login()`, `validate_license()`, a renewal, `self_ban()` before a session and `activate_offline()`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now these calls raised `ValueError("app_secret is required for online APIs; omit it only when using login_from_file")` before any request; code that relied on that error for a missing secret now gets the server's answer instead. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. The constructor is unchanged: `app_secret` is still its second parameter and has no default, so a client without a secret passes `None`. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code (`KNOWN_SERVER_ERRORS`, `DEFINITIVE_ERROR_CODES`): the app requires its app secret and the client sent none. It is not retried and ends a session when a renewal gets it. Its message says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The message is `str(exc)` of the `AuthForgeError` that `on_failure` and `get_last_failure()["error"]` carry and that `activate_offline()` raises, and `error` in a `validate_license()` result. The code itself (`exc.code`, `get_last_failure()["code"]`, `code` in a `validate_license()` result) is exactly `app_secret_required`, and the stderr line of a session that ends prints the code only; `self_ban()` raises a plain `ValueError` whose text is the message, so it starts with the code.
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Package

- The source distribution on PyPI includes `AGENTS.md`, the reference for AI coding agents (`MANIFEST.in`). The wheel installs only `authforge.py`, as before.

### Changed

- **A `rate_limited` failure says which limit was hit and when to retry.** When the server explains the answer (`limit`, `limitPerMinute` and `retryAfter` in the response body), the message of the failure reads, for example, `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`, where it was the bare `rate_limited`. The message is `str(exc)` of the `AuthForgeError` that `on_failure` and `get_last_failure()["error"]` carry and that `activate_offline()` raises, `error` in a `validate_license()` result, and the text of the `ValueError` from `self_ban()`.
- The code is unchanged: `exc.code`, `get_last_failure()["code"]` and `code` in a `validate_license()` result stay exactly `rate_limited`, the failure stays transient, and the stderr line of a background check prints the code only. An app that compares `str(exc)` with `rate_limited` should compare the code; a `self_ban()` `ValueError` has no code attribute, and there the code is the text before the first colon.
- The text comes from the server's unsigned answer and is for display only. The SDK decides nothing from it and copies no text from the answer: the limit name selects one of five fixed sentences, and the two numbers are used only when they are whole numbers in range. Nothing waits on it: the retries are the same as before, after 2s and then 5s.
- An older server, or an answer without usable fields, gives the old bare `rate_limited`.

## 3.0.1

### Package

- The package description, keywords and README tagline describe the SDK as software licensing with license keys, HWID locking and Ed25519-verified responses, instead of license key authentication.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-python/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

### Changed (check these when upgrading)

- **The SDK no longer ends your process.** Without `on_failure`, a failed `login()` now returns `False` instead of calling `os._exit(1)`, and a background failure that ends the session (a definitive check-in answer, a refused renewal, a session that ran out) clears the session, stops the background checks and writes one line to stderr, `AuthForge: session ended (<code>)`. An `on_failure` that raises is ignored. Apps that relied on the exit should check `is_authenticated()` or pass `exit_on_failure=True`, which restores 2.0.1 exactly. `get_last_failure()` returns the `reason`, `code` and exception of the last failure, with or without a callback, so the quick start's else branch can say why `login()` failed.
- **Sessions renew while the app runs (`auto_renew=True`, keyword-only, on by default).** Up to 2.0.1 a default-mode process lost its license when the session TTL ran out (about a day after start), and an online check-in answered `session_expired` (after a long sleep, or a secret rotation) ended the session. Now the default mode sends one check-in once a fifth of the session is left (or two check-in intervals, if that is longer), which refreshes the session at the check-in price (1/10 credit), and a session that has run out is renewed with `POST /auth/renew` at the price of a validate (1 credit). A renewal never takes a seat and replaces both variable maps. Online check-ins renew when answered `session_expired`, or when a transient failure comes after the session ran out. `auto_renew=False` restores 2.0.1. Needs the `/auth/renew` route on the server; against an older server a session ends at the end of its TTL as before.
- **`self_ban()` no longer blacklists the IP address by default.** `blacklist_ip` now defaults to `False` (it was `True`): an IP address is often shared by an office, a school or a carrier's NAT. Pass `blacklist_ip=True` to keep the old behaviour.
- **Plain `http://` base URLs are refused.** The constructor raises `ValueError` for an `http://` `api_base_url` unless the host is `127.0.0.1`, `::1` or `localhost`, since the app secret and license keys would travel in clear text.
- **Session lifetime is measured from the signed response, on two clocks.** A session lasts `expiresIn` minus the server's signed `timestamp` (never past the license's `licenseExpiresAt`), counted from its arrival on the monotonic and the wall clock, whichever advanced more. A local clock that is wrong by a constant amount no longer shortens or stretches sessions, setting the clock back no longer stretches one, and sleep still counts. A login, check-in or renewal whose signed session has no time left fails with `session_expired`.
- **`is_authenticated()` turns `False` as soon as the session has run out** (and, after `login_from_file()`, once the file's `expiresAt` has passed), not only at the next background check. It is a pure query: it never ends the session or calls `on_failure`.
- **A check-in response for another device or license ends the session.** When a signed `/auth/heartbeat` response names an `hwid` or `licenseKey`, it must be this session's; otherwise the check-in fails with `signature_mismatch` (fatal), as a login response already did.

### Fixes

- **Every HTTP attempt sends a fresh nonce.** The network retry reused the first attempt's nonce, so a request whose response was lost after the server recorded its nonce failed with `replay_detected`. Each response is now checked against the nonce of the attempt that produced it.
- **A connection closed before the response is retried and reported as a network failure.** `http.client.RemoteDisconnected`, a reset connection or a timeout while waiting for the response escaped as an unknown error without the retry; they are now sent once more and then fail with `network_error` or `timeout`. A request is resent only when no HTTP response arrived; a response cut off in its body is not resent, since the server may have acted on it.

### Added

- `get_hwid_source()`: `"machine-id"`, `"override"` or `"legacy"` (the pre-2.0 fingerprint, used only when the OS machine id cannot be read). Falling back now writes one line to stderr naming the reason: `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID`.
- On macOS a failed `ioreg` run (2 s deadline) is tried once more with a 5 s deadline before falling back to the legacy fingerprint.
- The constructor warns once on stderr when `heartbeat_interval` is at least half the session TTL: `AuthForge: heartbeatInterval <n>s is at least half the session TTL <ttl>s; sessions may lapse between background checks`.
- `login_from_file()` failures are recorded for `get_last_failure()` too (code `read_error` when the file cannot be read).
- The README documents cloned machines (images without sysprep, VM templates, containers) sharing one machine id, and so one HWID: regenerate the id per clone or pass a per-instance `hwid_override`.
- Tests run the shared cross-SDK session scenarios `session_scenario_vectors.json` (generated by `authforge-node/generate_session_scenario_vectors.mjs`) against a real HTTP server on 127.0.0.1.

## 2.0.1

### Fixes

- **App and license variables no longer disappear after the first online check-in.** With `online_heartbeat=True`, `get_app_variables()` and `get_license_variables()` returned `None` from the first successful check-in on (15 minutes after login by default). Check-in responses do not carry variables, and the SDK stored that as "no variables". Apps that gate features or tiers on variables dropped paying users to the default tier mid-session, or raised when reading a key without a `None` check. The values from `login()` are now kept for the rest of the session. A new `login()` still replaces them, also with `None` when the license and app have none. Apps on the default grace period were not affected. `get_session_data()` is unchanged: it holds the latest signed payload, which after a check-in has no variables.
- **A signed login response must be for this device and license key.** `login()` and `validate_license()` now check that the `hwid` and `licenseKey` inside the signed `/auth/validate` response are exactly the values the SDK sent (the `hwid_override` value when one is set). Before, only the signature and the nonce were checked, so a proxy between the app and AuthForge could substitute the key and HWID of one purchased license and unlock the app on any number of machines. A response for another device or key now fails like a bad signature: `login()` calls `on_failure("login_failed", exc)` with `exc.code` `signature_mismatch` (fatal) and the message `signature_mismatch: signed response is for a different device or license`; `validate_license()` returns `code` `signature_mismatch`. Responses without the two fields are accepted as before. Apps that talk to AuthForge directly need no change.

### Added

- Every request to the AuthForge API sends the header `X-AuthForge-SDK: authforge-python/<version>`, so AuthForge can see which SDK versions are in use. It contains only the SDK name and version.

## 2.0.0

### Breaking

- **HWID v2: the HWID is derived from the OS machine id.** `sha256("authforge-hwid-v2|" + app_id + "|" + machine_id)` as lowercase hex, where `machine_id` is the trimmed, lowercased OS id: macOS `IOPlatformUUID` (from `/usr/sbin/ioreg`), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view, via `winreg`). The previous MAC + CPU + disk serial fingerprint changed whenever the first network interface changed (macOS rotates private Wi-Fi addresses per network); it is kept only as a fallback, as `legacy:<old fingerprint>`, when no valid OS id can be read.
- **Every bound HWID changes once on upgrade.** Online, a device rebinds into a free HWID slot, or the license needs an HWID reset. Offline `.authforge` files bound to a pre-2.0 HWID fail with `hwid_mismatch` and must be re-issued (collect the new HWID with `create_activation_request()`).
- HWIDs are now identical across all AuthForge SDKs for the same app id and machine, and different between apps on the same machine. Containers without a unique `/etc/machine-id` should pass `hwid_override`.
- `hwid_override` behaves as before.
- **`login()` fires `on_failure` once on a network failure.** When `/auth/validate` is still unreachable after the network retry, `login()` now calls `on_failure("login_failed", exc)` once, with `exc.code` `network_error` or `timeout`, and returns `False`. Previously it called `on_failure("network_error", exc)` and then `on_failure("login_failed", exc)`. Without a callback the process still ends with `os._exit(1)`, now on `login_failed`. Matches check-ins (1.4.0), the C++ SDK and the C# SDK's `Login()`. Callers that react to the `network_error` reason should check `exc.code` on `login_failed` instead.
- **`self_ban()` reports a network failure once, by raising.** When `/auth/selfban` is still unreachable after the network retry, `self_ban()` raises `AuthForgeError` with `exc.code` `network_error` or `timeout` and never calls `on_failure` or `os._exit`. Previously it called `on_failure("network_error", exc)` (or, without a callback, `os._exit(1)`) and then raised. Server rejections already only raised. Matches `activate_offline()`. The SDK no longer passes a `network_error` reason to `on_failure` anywhere.

### Added

- Module-level helpers `hwid_from_machine_id`, `normalize_machine_id`, `parse_ioreg_platform_uuid`, `parse_reg_query_machine_guid`.
- Tests run the shared cross-SDK conformance vectors `hwid_vectors.json` (generated by `authforge-node/generate_hwid_vectors.mjs`), plus a macOS-only live check against `ioreg`.

## 1.5.0

### Features

- Self-serve offline activation: `AuthForgeClient.activate_offline(license_key, path=None) -> bool` calls `POST /auth/offline/activate` once and turns a license key into a lifetime `.authforge` file bound to this machine's HWID (the same HWID `login()` sends). The SDK verifies the file locally (public key(s), app id, HWID) before writing it, writes it byte-for-byte and atomically to `path` (creating parent directories), and authenticates the client exactly as `login_from_file()` does. `get_offline_license()["replay"]` is `True` when the server returned a file the machine already had. Needs the App Secret. Billing: 1 new offline activation = 2 credits for the app owner; re-activating the same machine is free.
- On failure `activate_offline()` raises `AuthForgeError`, writes nothing (an existing file at `path` is left untouched), does not authenticate the client (an existing session is kept) and never calls `on_failure` or `os._exit`. An empty license key, then a missing App Secret, raise the usual `ValueError` before any request.
- New server codes, all fatal and added to `KNOWN_SERVER_ERRORS` and `DEFINITIVE_ERROR_CODES`: `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`.
- New SDK codes: `offline_file_rejected` (fatal, also listed in `KNOWN_SERVER_ERRORS` and `DEFINITIVE_ERROR_CODES`; the returned file failed local verification, the verifier's reason is in the message) and `file_write_failed` (transient; the verified file could not be written). A success response without a `file` raises `unexpected_response` (transient).
- Tests run the shared `self_serve_activation_vectors.json` conformance vectors.

## 1.4.1

### Fixes

- Without an `on_failure` callback, a transient background check failure (network outage, timeout, `rate_limited`, `system_error`, `no_credits`, ...) no longer ends the process. The SDK prints one line to stderr, `AuthForge: background check failed (<code>); retrying next interval`, keeps the session and checks in again on the next interval. Previously a brief outage killed any app that enabled online check-ins without setting a callback.
- Unchanged: without a callback, definitive failures (including the `session_expired` a transient failure becomes once the session TTL has passed) and failed `login()` calls still call `os._exit(1)`.

### Docs

- The README and `AGENTS.md` examples no longer call `os._exit(1)` from `on_failure`. They set a `threading.Event` that the main thread checks so it can save work and exit, mention `_thread.interrupt_main()` for blocked main threads, and keep `os._exit` as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- `on_failure("heartbeat_failed", exc)` now always receives an `AuthForgeError` (a `ValueError` subclass) with `exc.code`, `exc.transient` and `exc.fatal`. For server codes `str(exc)` equals the code. `is_transient_error()` and `DEFINITIVE_ERROR_CODES` are exported; `TRANSIENT_ERROR_CODES` lists the named transient codes for reference.
- Classification: only `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app` and `signature_mismatch` are definitive. Everything else is transient, including `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>` and unknown codes.
- Transient heartbeat failures are reported and background checks keep running on the next interval. Previously the loop stopped after any failure. After the session TTL passes, the next transient failure is reported as a definitive `session_expired`; grace-period expiry also reports `session_expired`.
- Definitive heartbeat failures clear the stored session (as `logout()` does) and stop background checks before `on_failure` runs. Previously the session stayed authenticated.
- New code `unexpected_response` (transient): a failed check-in whose body is not a JSON object with `"status": "failed"` and a non-empty `error` string. The message includes the raw `status` and `error`.
- Request retries: only `rate_limited`, or HTTP 429 with no error code, is retried (after 2s, then 5s). `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` on HTTP 429 are no longer retried. This also applies to `login()` and `validate_license()`.
- Heartbeat network failures no longer also fire `on_failure("network_error", ...)`; they are reported once as `heartbeat_failed` with code `network_error` or `timeout`.
- Server codes this SDK doesn't know are passed through as-is instead of becoming `unknown_error` (also in `validate_license()` results).
- HTTP errors with a non-JSON body (`http_error_<status>`), network failures and unparseable responses now raise `AuthForgeError` instead of `RuntimeError` / plain `ValueError`.
- `on_failure` runs with no SDK lock held, so it may call `logout()`, `is_authenticated()` or `login()`. A check-in still in flight during `logout()` or `login()` is discarded instead of restoring the old session.
