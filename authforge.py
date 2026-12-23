import base64
import hashlib
import http.client
import json
import math
import os
import platform
import re
import secrets
import subprocess
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
from datetime import datetime, timezone
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Literal,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypedDict,
    Union,
)

from typing_extensions import NotRequired
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


PublicKeyArg = Union[str, Sequence[str]]


DEFAULT_API_BASE_URL = "https://auth.authforge.cc"
RATE_LIMIT_RETRY_DELAYS = (2, 5)
NETWORK_RETRY_DELAY = 2
# The session TTL the server uses when ttl_seconds is not set, and the range it
# clamps a requested one to. Used here only to judge heartbeat_interval.
_DEFAULT_SESSION_TTL = 86400
_MIN_SESSION_TTL = 3600
_MAX_SESSION_TTL = 604800


class AppMessage(TypedDict):
    """A message the app's owner wrote in the AuthForge dashboard, as the
    server signed it.

    ``title`` and ``body`` are plain text, whatever they look like: show them
    as text and never render them as HTML or Markdown. ``severity`` is
    ``"info"``, ``"warning"`` or ``"critical"``. ``link`` is an ``https://``
    address or ``None``. ``show_once`` says that the owner wants it shown once
    on each machine (see ``message_state_path``). ``ends_at`` is when it stops
    being current (ISO 8601), or ``None``.
    """

    id: str
    title: str
    body: str
    severity: str
    link: Optional[str]
    show_once: bool
    ends_at: Optional[str]


class ValidateLicenseSuccess(TypedDict):
    valid: Literal[True]
    session_token: str
    expires_in: int
    session_data: Dict[str, Any]
    app_variables: Optional[Dict[str, Any]]
    license_variables: Optional[Dict[str, Any]]
    key_id: Optional[str]
    session_expires_at: NotRequired[str]
    license_expires_at: NotRequired[Optional[str]]
    # ISO 8601 end of the license's update window; absent when the license
    # has none. Compare it with your build's date. The SDK decides nothing
    # from it.
    updates_until: NotRequired[str]
    max_hwid_slots: NotRequired[int]
    hwid_count: NotRequired[int]
    license_label: NotRequired[str]


class ValidateLicenseFailure(TypedDict):
    valid: Literal[False]
    # The server's error code or an SDK code ("network_error", "timeout", ...).
    code: str
    # The message: the code, or the code's explanation (for a network failure
    # what the connection reported). For display and logs only.
    error: str
    # For the code "kill_switch": the text the app's owner wrote for the
    # app's users when switching the app off, from the refusal AuthForge
    # signed. Plain text. Absent when there is none, and for every other code.
    kill_switch_message: NotRequired[str]


ValidateLicenseResult = Union[ValidateLicenseSuccess, ValidateLicenseFailure]


class LastFailure(TypedDict):
    """The last failure the client reported (see ``get_last_failure()``)."""

    # "login_failed", "heartbeat_failed" or "offline_login_failed".
    reason: str
    # The server's error code ("invalid_key", "revoked", ...) or an SDK code
    # ("network_error", "session_expired", "bad_signature", ...).
    code: str
    # The exception on_failure received with it.
    error: Optional[Exception]


# ---------------------------------------------------------------------------
# Offline license files (`.authforge`)
#
# A cloud-minted, Ed25519-signed document for machines that never phone home.
# This is a SEPARATE mode from the grace period: the grace period continues a
# signed session after one online activation, while an offline file is
# verified locally with only the app public key and the machine HWID. Nothing
# here performs network I/O or starts online check-ins.
# ---------------------------------------------------------------------------

OFFLINE_LICENSE_FILE_VERSION = 1
# How a client authenticated: server session (login) or local file (login_from_file).
SessionKind = Literal["online", "offline"]
_OFFLINE_BEGIN_LICENSE = "-----BEGIN AUTHFORGE LICENSE-----"
_OFFLINE_END_LICENSE = "-----END AUTHFORGE LICENSE-----"
_OFFLINE_BEGIN_SIGNATURE = "-----BEGIN AUTHFORGE SIGNATURE-----"
_OFFLINE_END_SIGNATURE = "-----END AUTHFORGE SIGNATURE-----"
_OFFLINE_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

OFFLINE_LICENSE_ERRORS = (
    "bad_armor",
    "bad_signature",
    "unsupported_version",
    "malformed_payload",
    "wrong_app",
    "expired",
    "hwid_mismatch",
)

# Activation requests (`.authforge-request`): unsigned transport for a HWID.
# Distinct markers from BEGIN AUTHFORGE LICENSE. Not signed; the Checksum
# header is the only integrity check. Keep _SDK_TAG in sync with pyproject.toml.
_ACTIVATION_REQUEST_VERSION = 1
_ACTIVATION_REQUEST_TYP = "authforge-activation-request"
_BEGIN_ACTIVATION_REQUEST = "-----BEGIN AUTHFORGE ACTIVATION REQUEST-----"
_END_ACTIVATION_REQUEST = "-----END AUTHFORGE ACTIVATION REQUEST-----"
_SDK_TAG = "python/3.2.0"
_ARMOR_LINE_WIDTH = 64
_MAX_REQUEST_HWID = 256
_MAX_REQUEST_MACHINE_NAME = 128
_MAX_REQUEST_OS = 64
_MAX_REQUEST_SDK = 64
_MAX_REQUEST_LICENSE_KEY = 64

# Sent on every API request so AuthForge can tell which SDK builds are in use.
# Built from _SDK_TAG so the code states the version in one place only.
_SDK_HEADER_NAME = "X-AuthForge-SDK"
_SDK_HEADER_VALUE = f"authforge-{_SDK_TAG}"


class OfflineLicense(TypedDict):
    app_id: str
    license_key: str
    jti: str
    key_id: str
    issued_at: str
    expires_at: Optional[str]
    hwid_policy: Dict[str, Any]
    label: NotRequired[str]
    license_expires_at: NotRequired[Optional[str]]
    # ISO 8601 end of the license's update window when the file was made;
    # absent when it had none.
    updates_until: NotRequired[str]
    license_variables: Optional[Dict[str, Any]]
    app_variables: Optional[Dict[str, Any]]
    payload: Dict[str, Any]


class VerifyLicenseFileSuccess(TypedDict):
    ok: Literal[True]
    license: OfflineLicense
    payload_base64: str
    signature_base64: str


class VerifyLicenseFileFailure(TypedDict):
    ok: Literal[False]
    error: str


VerifyLicenseFileResult = Union[VerifyLicenseFileSuccess, VerifyLicenseFileFailure]


class ParsedLicenseFile(TypedDict):
    headers: Dict[str, str]
    payload_base64: str
    signature_base64: str


def _clip_request_field(value: str, max_len: int) -> str:
    return value if len(value) <= max_len else value[:max_len]


def _json_escape_request(value: str) -> str:
    out: List[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u00{code:02x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _wrap_armor_64(value: str) -> str:
    return "\n".join(value[i : i + _ARMOR_LINE_WIDTH] for i in range(0, len(value), _ARMOR_LINE_WIDTH))


def _canonical_activation_request_json(
    *,
    app_id: str,
    hwid: str,
    created_at: str,
    machine_name: Optional[str] = None,
    os_name: Optional[str] = None,
    sdk: Optional[str] = None,
    license_key: Optional[str] = None,
) -> str:
    parts = [
        f'"v":{_ACTIVATION_REQUEST_VERSION}',
        f'"typ":{_json_escape_request(_ACTIVATION_REQUEST_TYP)}',
        f'"appId":{_json_escape_request(app_id)}',
        f'"hwid":{_json_escape_request(_clip_request_field(hwid, _MAX_REQUEST_HWID))}',
        f'"createdAt":{_json_escape_request(created_at)}',
    ]
    if machine_name:
        parts.append(
            f'"machineName":{_json_escape_request(_clip_request_field(machine_name, _MAX_REQUEST_MACHINE_NAME))}'
        )
    if os_name:
        parts.append(f'"os":{_json_escape_request(_clip_request_field(os_name, _MAX_REQUEST_OS))}')
    if sdk:
        parts.append(f'"sdk":{_json_escape_request(_clip_request_field(sdk, _MAX_REQUEST_SDK))}')
    if license_key:
        parts.append(
            f'"licenseKey":{_json_escape_request(_clip_request_field(license_key, _MAX_REQUEST_LICENSE_KEY))}'
        )
    return "{" + ",".join(parts) + "}"


def _utc_iso_ms(value: Optional[datetime] = None) -> str:
    now = value or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(now.microsecond / 1000):03d}Z"


def _detect_os_label() -> str:
    system = platform.system()
    release = platform.release()
    if system == "Darwin":
        mac = platform.mac_ver()[0]
        label = f"macOS {mac or release}"
    elif system == "Windows":
        label = f"Windows {release}"
    elif system == "Linux":
        label = f"Linux {release}"
    else:
        label = f"{system} {release}".strip()
    return _clip_request_field(label, _MAX_REQUEST_OS)


def format_activation_request(
    *,
    app_id: str,
    hwid: str,
    created_at: str,
    machine_name: Optional[str] = None,
    os: Optional[str] = None,
    sdk: Optional[str] = None,
    license_key: Optional[str] = None,
) -> str:
    """Armored ``.authforge-request`` text from explicit fields."""
    json_body = _canonical_activation_request_json(
        app_id=app_id,
        hwid=hwid,
        created_at=created_at,
        machine_name=machine_name,
        os_name=os,
        sdk=sdk,
        license_key=license_key,
    )
    payload_b64 = base64.b64encode(json_body.encode("utf-8")).decode("ascii")
    checksum = hashlib.sha256(payload_b64.encode("utf-8")).hexdigest()[:16]
    clean_app = app_id.replace("\r", " ").replace("\n", " ").strip()
    return "\n".join(
        [
            _BEGIN_ACTIVATION_REQUEST,
            f"Version: {_ACTIVATION_REQUEST_VERSION}",
            f"App-Id: {clean_app}",
            f"Checksum: {checksum}",
            "",
            _wrap_armor_64(payload_b64),
            _END_ACTIVATION_REQUEST,
            "",
        ]
    )


def parse_license_file(text: str) -> Optional[ParsedLicenseFile]:
    """Parse armored ``.authforge`` text.

    Returns ``None`` when the armor is malformed. Tolerates CRLF, a UTF-8 BOM,
    any re-wrapping of the base64 body and text before/after the armor.
    ``payload_base64`` is exactly the string the signature covers.
    """
    if not isinstance(text, str):
        return None
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    def _find(marker: str, start: int) -> int:
        for i in range(start, len(lines)):
            if lines[i].strip() == marker:
                return i
        return -1

    begin_idx = _find(_OFFLINE_BEGIN_LICENSE, 0)
    if begin_idx == -1:
        return None
    end_idx = _find(_OFFLINE_END_LICENSE, begin_idx + 1)
    if end_idx == -1:
        return None
    sig_begin_idx = _find(_OFFLINE_BEGIN_SIGNATURE, end_idx + 1)
    if sig_begin_idx == -1:
        return None
    sig_end_idx = _find(_OFFLINE_END_SIGNATURE, sig_begin_idx + 1)
    if sig_end_idx == -1:
        return None

    block = lines[begin_idx + 1 : end_idx]
    blank_idx = -1
    for i, line in enumerate(block):
        if line.strip() == "":
            blank_idx = i
            break
    if blank_idx == -1:
        return None

    headers: Dict[str, str] = {}
    for raw in block[:blank_idx]:
        line = raw.strip()
        colon = line.find(":")
        if colon <= 0:
            return None
        headers[line[:colon].strip()] = line[colon + 1 :].strip()

    payload_base64 = re.sub(r"\s+", "", "".join(block[blank_idx + 1 :]))
    signature_base64 = re.sub(r"\s+", "", "".join(lines[sig_begin_idx + 1 : sig_end_idx]))
    if not payload_base64 or not _OFFLINE_BASE64_RE.match(payload_base64):
        return None
    if not signature_base64 or not _OFFLINE_BASE64_RE.match(signature_base64):
        return None
    return {
        "headers": headers,
        "payload_base64": payload_base64,
        "signature_base64": signature_base64,
    }


def _updates_until_from(payload: Optional[Dict[str, Any]]) -> Optional[str]:
    """The ``updatesUntil`` of a signed payload (a login, renewal or check-in
    answer, or an offline license file): the end of the license's update
    window as the server signed it, an ISO 8601 string. ``None`` when the
    license has no window, which is also what a value that is not a non-empty
    string counts as. The SDK reports it and decides nothing from it: a
    license whose window has ended logs in like any other.
    """
    if not isinstance(payload, dict):
        return None
    value = payload.get("updatesUntil")
    return value if isinstance(value, str) and value != "" else None


def _app_messages_from(payload: Optional[Dict[str, Any]]) -> List[AppMessage]:
    """The ``appMessages`` of a signed payload, in the order the server sent
    them. An answer without the field has none. An entry without an id or a
    title is left out, and so is a link that is not ``https://``."""
    entries = payload.get("appMessages") if isinstance(payload, dict) else None
    messages: List[AppMessage] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        message_id, title = entry.get("id"), entry.get("title")
        if not (isinstance(message_id, str) and message_id and isinstance(title, str) and title):
            continue
        body, severity = entry.get("body"), entry.get("severity")
        link, ends_at = entry.get("link"), entry.get("endsAt")
        messages.append(
            {
                "id": message_id,
                "title": title,
                "body": body if isinstance(body, str) else "",
                "severity": severity if isinstance(severity, str) and severity else "info",
                "link": link if isinstance(link, str) and link.startswith("https://") else None,
                "show_once": entry.get("showOnce") is True,
                "ends_at": ends_at if isinstance(ends_at, str) and ends_at else None,
            }
        )
    return messages


_APP_VERSION_NUMBERS_RE = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}")


def _version_numbers(value: Any) -> Optional[Tuple[int, ...]]:
    """An app version as four numbers, or ``None`` when it is not one to four
    whole numbers of at most nine digits joined by dots. A missing part counts
    as 0, so ``2.4`` equals ``2.4.0``."""
    if not isinstance(value, str) or not _APP_VERSION_NUMBERS_RE.fullmatch(value):
        return None
    numbers = [int(part) for part in value.split(".")]
    return tuple(numbers + [0] * (4 - len(numbers)))


def _signed_app_version(payload: Optional[Dict[str, Any]], field: str) -> Optional[str]:
    """``minAppVersion`` or ``latestAppVersion`` of a signed payload, or
    ``None`` when it has none (or one that is not a version)."""
    value = payload.get(field) if isinstance(payload, dict) else None
    return value if _version_numbers(value) is not None else None


# The file that remembers which show-once messages were delivered, and how
# many it keeps. The lock covers several clients in one process.
_MESSAGE_STATE_LIMIT = 500
_message_state_lock = threading.Lock()


def _default_message_state_path(
    app_id: str, platform: str = sys.platform, env: Mapping[str, str] = os.environ
) -> Optional[str]:
    """The message state file of an app that names none: one per app in the
    user's own data folder, the same for every AuthForge SDK. ``None`` when
    there is no such folder (a service without ``HOME``)."""
    home = env.get("HOME") or ""
    if platform == "win32":
        folder, base = "AuthForge", env.get("LOCALAPPDATA") or ""
    elif platform == "darwin":
        folder, base = "AuthForge", home and os.path.join(home, "Library", "Application Support")
    else:
        folder, base = "authforge", env.get("XDG_STATE_HOME") or (home and os.path.join(home, ".local", "state"))
    if not os.path.isabs(base):
        return None
    name = hashlib.sha256(app_id.encode("utf-8")).hexdigest()[:32]
    return os.path.join(base, folder, "messages", name + ".json")


def _read_message_state(path: str) -> List[str]:
    """The ids in the state file; none when there is no file yet. Raises
    ``OSError`` when it cannot be read and ``ValueError`` when it is not a
    file the SDK wrote, so that another file is never overwritten."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        return []
    if not data.strip():
        return []
    try:
        state = json.loads(data.decode("utf-8"))
    except RecursionError:
        state = None
    shown = state.get("shownMessages") if isinstance(state, dict) else None
    if not isinstance(shown, list):
        raise ValueError("not an AuthForge message state file")
    return [entry for entry in shown if isinstance(entry, str)]


def _record_shown_message(path: str, message_id: str) -> None:
    """Add an id to the state file, which is read again before and after:
    another client or another copy of the app may be writing to it too."""
    with _message_state_lock:
        for _ in range(3):
            shown = _read_message_state(path)
            if message_id in shown:
                return
            shown = (shown + [message_id])[-_MESSAGE_STATE_LIMIT:]
            text = json.dumps({"shownMessages": shown}, separators=(",", ":")) + "\n"
            _write_file_atomic(path, text.encode("utf-8"))


def _parse_iso8601_ms(value: str) -> Optional[float]:
    """ISO-8601 -> epoch milliseconds (UTC). Returns None when unparseable."""
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp() * 1000.0


def _signed_time_seconds(value: Any) -> Optional[float]:
    """A time from a signed payload as Unix seconds: an ISO 8601 string or a
    JSON number of seconds. ``None`` when absent or unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        return seconds if math.isfinite(seconds) else None
    if isinstance(value, str) and value.strip():
        ms = _parse_iso8601_ms(value)
        return ms / 1000.0 if ms is not None else None
    return None


def _offline_payload_shape_ok(payload: Dict[str, Any]) -> bool:
    if payload.get("typ") != "authforge-license":
        return False
    for field in ("appId", "licenseKey", "jti", "kid", "issuedAt"):
        value = payload.get(field)
        if not isinstance(value, str) or not value:
            return False
    # `expiresAt` must be present: an explicit null means lifetime, absence is
    # a malformed document (never emitted by the cloud minter).
    if "expiresAt" not in payload:
        return False
    expires_at = payload["expiresAt"]
    if expires_at is not None and (not isinstance(expires_at, str) or not expires_at):
        return False
    hwid = payload.get("hwid")
    if not isinstance(hwid, dict):
        return False
    mode = hwid.get("mode")
    if mode == "bound":
        hwids = hwid.get("hwids")
        if not isinstance(hwids, list) or not hwids:
            return False
        if not all(isinstance(h, str) and h for h in hwids):
            return False
    elif mode != "any":
        return False
    return True


def verify_license_file(
    file: str,
    app_id: str,
    public_key: PublicKeyArg,
    hwid: Optional[str] = None,
    *,
    now: Optional[Union[datetime, float, int]] = None,
) -> VerifyLicenseFileResult:
    """Verify an offline ``.authforge`` license file with NO network access.

    Check order (fixed across every SDK): ``bad_armor`` -> ``bad_signature`` ->
    ``unsupported_version`` -> ``malformed_payload`` -> ``wrong_app`` ->
    ``expired`` -> ``hwid_mismatch``. The signature is verified before the
    payload JSON is decoded so a forged file never reaches the parser.

    ``file`` is the armored text. ``public_key`` accepts the same forms as the
    client constructor (single key, list, or comma-separated). ``now`` may be a
    ``datetime`` or epoch seconds (tests).
    """
    parsed = parse_license_file(file)
    if parsed is None:
        return {"ok": False, "error": "bad_armor"}

    keys = AuthForgeClient._normalize_public_key_list(public_key)
    if not _verify_offline_signature(parsed["payload_base64"], parsed["signature_base64"], keys):
        return {"ok": False, "error": "bad_signature"}

    try:
        payload = json.loads(base64.b64decode(parsed["payload_base64"]).decode("utf-8"))
    except Exception:
        return {"ok": False, "error": "malformed_payload"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "malformed_payload"}
    version = payload.get("v")
    # ``True == 1`` in Python, so the bool check is required for parity with the
    # other SDKs, which all demand a JSON number here.
    if isinstance(version, bool) or version != OFFLINE_LICENSE_FILE_VERSION:
        return {"ok": False, "error": "unsupported_version"}
    if not _offline_payload_shape_ok(payload):
        return {"ok": False, "error": "malformed_payload"}

    if payload["appId"] != app_id:
        return {"ok": False, "error": "wrong_app"}

    if isinstance(now, datetime):
        now_ms = now.timestamp() * 1000.0
    elif isinstance(now, (int, float)):
        now_ms = float(now) * 1000.0
    else:
        now_ms = time.time() * 1000.0
    expires_at = payload["expiresAt"]
    if expires_at is not None:
        exp_ms = _parse_iso8601_ms(expires_at)
        if exp_ms is None or exp_ms <= now_ms:
            return {"ok": False, "error": "expired"}

    hwid_policy = payload["hwid"]
    if hwid_policy["mode"] == "bound":
        local = hwid.strip() if isinstance(hwid, str) else ""
        if not local or local not in hwid_policy["hwids"]:
            return {"ok": False, "error": "hwid_mismatch"}

    license_info: OfflineLicense = {
        "app_id": payload["appId"],
        "license_key": payload["licenseKey"],
        "jti": payload["jti"],
        "key_id": payload["kid"],
        "issued_at": payload["issuedAt"],
        "expires_at": expires_at,
        "hwid_policy": (
            {"mode": "bound", "hwids": list(hwid_policy["hwids"])}
            if hwid_policy["mode"] == "bound"
            else {"mode": "any"}
        ),
        "license_variables": dict(payload["licenseVariables"])
        if isinstance(payload.get("licenseVariables"), dict)
        else None,
        "app_variables": dict(payload["appVariables"])
        if isinstance(payload.get("appVariables"), dict)
        else None,
        "payload": dict(payload),
    }
    if isinstance(payload.get("label"), str):
        license_info["label"] = payload["label"]
    if "licenseExpiresAt" in payload:
        le = payload["licenseExpiresAt"]
        license_info["license_expires_at"] = le if isinstance(le, str) else None
    updates_until = _updates_until_from(payload)
    if updates_until is not None:
        license_info["updates_until"] = updates_until
    return {
        "ok": True,
        "license": license_info,
        "payload_base64": parsed["payload_base64"],
        "signature_base64": parsed["signature_base64"],
    }


def _verify_offline_signature(payload_base64: str, signature_base64: str, keys: Sequence[str]) -> bool:
    try:
        signature_bytes = base64.b64decode(signature_base64, validate=True)
    except Exception:
        return False
    if len(signature_bytes) != 64:
        return False
    message = payload_base64.encode("utf-8")
    for key_b64 in keys:
        try:
            raw = base64.b64decode(key_b64, validate=True)
            if len(raw) != 32:
                continue
            Ed25519PublicKey.from_public_bytes(raw).verify(signature_bytes, message)
            return True
        except Exception:
            continue
    return False


def _write_file_atomic(path: str, data: bytes) -> None:
    """Write ``data`` byte-for-byte to ``path`` via a temp file in the same
    directory and ``os.replace``, creating parent directories. A failure never
    leaves a partial file at ``path`` or changes an existing one."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = os.path.join(
        directory, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp"
    )
    # O_BINARY (Windows only) keeps the bytes exact; mode 0o666 lets the umask
    # apply as for a normal open().
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp_path, flags, 0o666)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


KNOWN_SERVER_ERRORS = {
    "invalid_app",
    "app_secret_required",
    "invalid_key",
    "expired",
    "revoked",
    "hwid_mismatch",
    "no_credits",
    "app_burn_cap_reached",
    "blocked",
    "rate_limited",
    "replay_detected",
    "app_disabled",
    "session_expired",
    "revoke_requires_session",
    "bad_request",
    "malformed_request",
    "demo_quota_exceeded",
    "system_error",
    # Only inside a refusal the server signed: see _SIGNED_ONLY_ERROR_CODES.
    "kill_switch",
    "signed_out",
    # POST /auth/offline/activate (self-serve offline activation).
    "offline_activation_disabled",
    "offline_activation_requires_perpetual",
    "offline_activation_requires_seats",
    "offline_activation_limit_reached",
    # SDK code (never sent by the server): the returned file failed local
    # verification. Listed with the server codes for cross-SDK parity.
    "offline_file_rejected",
}

# Well-formed AuthForge verdicts that end the session. This is the only list
# the classification uses: every other code is transient. ``kill_switch`` (the
# app was switched off for its users) and ``signed_out`` ("sign out
# everywhere" on the license) are reported only from a refusal the server
# signed for the request at hand; an answer that carries either without a
# valid signature is ``unexpected_response``, which is transient.
DEFINITIVE_ERROR_CODES = frozenset(
    {
        "revoked",
        "expired",
        "hwid_mismatch",
        "blocked",
        "session_expired",
        "malformed_request",
        "app_disabled",
        "invalid_app",
        "app_secret_required",
        "signature_mismatch",
        "kill_switch",
        "signed_out",
        "offline_activation_disabled",
        "offline_activation_requires_perpetual",
        "offline_activation_requires_seats",
        "offline_activation_limit_reached",
        # SDK code: activate_offline() got a file that failed local verification.
        "offline_file_rejected",
        # SDK code: the OS machine id cannot be read and the fallback
        # fingerprint would be a new random value on every start. Final until
        # the app passes hwid_override; no request is sent.
        "hwid_override_required",
    }
)

# Reference list of the named transient codes. Informational only: any code
# outside DEFINITIVE_ERROR_CODES is transient, including every
# http_error_<status>, unexpected_response and codes the server adds later.
TRANSIENT_ERROR_CODES = frozenset(
    {
        "network_error",
        "timeout",
        "rate_limited",
        "system_error",
        "handler_error",
        "invalid_json_response",
        "response_not_json_object",
        "unexpected_response",
        "no_credits",
        "demo_quota_exceeded",
        "app_burn_cap_reached",
        "bad_request",
        "invalid_key",
        "replay_detected",
        "revoke_requires_session",
        "missing_session_token",
        "nonce_mismatch",
        "unknown_error",
        # activate_offline() could not write the verified file; activating the
        # same machine again is free.
        "file_write_failed",
    }
)
# The codes of the kill switch and of "sign out everywhere". The server sends
# them only inside a signed refusal, next to an unsigned code that older SDKs
# know (``app_disabled``, ``session_expired``). They end a session, so this SDK
# takes them from a refusal it has verified and from nowhere else: as the
# unsigned ``error`` of an answer they are ``unexpected_response``.
_SIGNED_ONLY_ERROR_CODES = frozenset({"kill_switch", "signed_out"})
# Always used with fullmatch().
_SERVER_ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
# The same for the SDK's own checks of an answer, some of which name a field
# in its spelling (missing_sessionToken).
_RESULT_CODE_RE = re.compile(r"[a-z][A-Za-z0-9_]{0,63}")

# The message for ``app_secret_required``: the app requires its app secret
# and this client sent none. Final until the client is given the secret or
# the app's setting is changed, so the message names both.
_APP_SECRET_REQUIRED_MESSAGE = (
    "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
    "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement"
)


class _SignedFailure(NamedTuple):
    """What :meth:`AuthForgeClient._read_signed_failure` found in an answer
    whose unsigned status is not a success."""

    # "unsigned": the answer has no signed part. "accepted": it has one that
    # verifies and is this request's refusal. "rejected": it has one that is
    # not.
    kind: str
    # accepted: the code the server signed.
    code: str = ""
    # accepted: the signed message, or None when the payload has none.
    message: Optional[str] = None
    # rejected: what was wrong, for the error's message.
    reason: str = ""


class AuthForgeError(ValueError):
    """A failure with a machine-readable ``code``: the server's error code
    (``revoked``, ``hwid_mismatch``, ...) or an SDK code (``network_error``,
    ``timeout``, ``http_error_502``, ...). ``str(exc)`` is the human message,
    which equals ``code`` for server errors, with two exceptions: a
    ``rate_limited`` the server explained (``rate_limited: <which limit>;
    retry in N seconds``), and ``app_secret_required``, which carries what to
    change after the code (``app_secret_required: ...``). For ``kill_switch``
    the text you wrote in the dashboard follows the code (``kill_switch:
    <text>``), and ``kill_switch_message`` holds that text alone.

    ``kill_switch_message`` is the text the app's owner wrote for the app's
    users when switching the app off, taken from the refusal AuthForge
    signed: plain text of up to 200 characters. ``None`` when there is none,
    and for every other code."""

    def __init__(
        self,
        code: str,
        message: Optional[str] = None,
        *,
        kill_switch_message: Optional[str] = None,
    ) -> None:
        super().__init__(message if message is not None else code)
        self.code = code
        self.kill_switch_message: Optional[str] = (
            kill_switch_message
            if isinstance(kill_switch_message, str) and kill_switch_message != ""
            else None
        )

    @property
    def transient(self) -> bool:
        """True when retrying later can succeed (see :func:`is_transient_error`)."""
        return is_transient_error(self.code)

    @property
    def fatal(self) -> bool:
        """True when AuthForge definitively rejected the session or license
        (``code`` is in :data:`DEFINITIVE_ERROR_CODES`, which includes
        ``kill_switch`` and ``signed_out``)."""
        return not self.transient


def is_transient_error(error: Union[str, BaseException, None]) -> bool:
    """Classify a failure code (or an exception from ``on_failure``).

    Definitive (fatal) only for the codes in :data:`DEFINITIVE_ERROR_CODES`.
    Everything else is transient: network failures, ``rate_limited``,
    ``no_credits``, ``http_error_<status>``, ``unexpected_response``, unknown
    codes, ... ``None`` and exceptions other than :class:`AuthForgeError`
    carry no AuthForge verdict and are transient too.
    """
    code = error.code if isinstance(error, AuthForgeError) else error
    if not isinstance(code, str):
        return True
    return code not in DEFINITIVE_ERROR_CODES


# The limit part of an explained ``rate_limited`` message, by the ``limit``
# name in the server's answer. ``{n}`` is its validated ``limitPerMinute``.
_RATE_LIMIT_TEXTS = {
    "license": "this license was checked more than {n} times in the last minute",
    "seat": "this device checked this license more than {n} times in the last minute",
    "device": "this device checked this license more than {n} times in the last minute",
    "shared_license": (
        "this license was checked more than {n} times in the last minute across all its devices"
    ),
    "ip": "this IP address sent more than {n} requests in the last minute",
}


def _whole_number(value: Any, low: int, high: int) -> Optional[int]:
    """``value`` as an int when it is a JSON number that is a whole number
    from ``low`` to ``high``; otherwise ``None`` (a string, a fraction,
    ``true``, ``null``, out of range)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not value.is_integer():  # also inf and nan
        return None
    return int(value) if low <= value <= high else None


def _rate_limit_message(obj: Dict[str, Any]) -> str:
    """The message of a ``rate_limited`` failure, from the answer's ``limit``,
    ``limitPerMinute`` and ``retryAfter``.

    The answer is not signed, so anyone on the network path can forge these
    fields. They only choose the words of the message: nothing is decided
    from them and nothing waits on ``retryAfter``. No text of the answer is
    copied: ``limit`` selects one of the fixed texts above, and the two
    numbers are used only when they are whole numbers in range. Without a
    usable field (an older server, or a forged answer) the message is the
    bare ``rate_limited``.
    """
    parts = []
    limit = obj.get("limit")
    text = _RATE_LIMIT_TEXTS.get(limit) if isinstance(limit, str) else None
    per_minute = _whole_number(obj.get("limitPerMinute"), 1, 100000)
    if text is not None and per_minute is not None:
        parts.append(text.format(n=per_minute))
    retry_after = _whole_number(obj.get("retryAfter"), 1, 60)
    if retry_after is not None:
        parts.append("retry in 1 second" if retry_after == 1 else f"retry in {retry_after} seconds")
    if not parts:
        return "rate_limited"
    return "rate_limited: " + "; ".join(parts)


# HWID v2: sha256("authforge-hwid-v2|" + app_id + "|" + machine_id), where machine_id is
# the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
# Every SDK derives the same value; conformance is pinned by hwid_vectors.json.
HWID_V2_PREFIX = "authforge-hwid-v2|"
_MACHINE_ID_COMMAND_TIMEOUT = 2
# The deadline of the one retry of a failed ioreg run (macOS).
_MACHINE_ID_RETRY_TIMEOUT = 5
# Where the HWID in use comes from (get_hwid_source()). "unavailable": the
# machine has no usable device ID (see _settle_hwid()).
HwidSource = Literal["machine-id", "legacy", "override", "unavailable"]
# What a request says about the HWID it carries (hwid_vectors.json, "report").
# Fixed words only: the server records them and decides nothing from them.
_HWID_REPORT_SOURCES = ("machine-id", "legacy", "override")
_HWID_READS = ("first", "retry", "late")
_HWID_FALLBACK_REASONS = (
    "no-source",
    "no-file",
    "bad-file",
    "not-started",
    "timeout",
    "failed",
    "no-id",
    "registry",
    "error",
)
_HWID_FALLBACK_ADDRESSES = ("found", "none")
# uuid.getnode() sets this bit (the multicast bit, which no hardware address
# has) in the random number it returns when it found no network address.
_RANDOM_NODE_BIT = 1 << 40
_HWID_OVERRIDE_DOCS_URL = "https://docs.authforge.cc/features/hwid-override"
_LINUX_MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id")
_MACHINE_ID_RE = re.compile(r"[0-9a-f-]+")
_ALL_ZERO_MACHINE_ID_RE = re.compile(r"[0-]+")
_IOREG_PLATFORM_UUID_RE = re.compile(r'"IOPlatformUUID"\s*=\s*"([^"]+)"')
_ASCII_WS_SPLIT_RE = re.compile(r"[ \t\r\n]+")
# The legacy fingerprint's disk input on macOS (see _macos_disk_input()).
_UUID_TOKEN_RE = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
_MACOS_VOLUME_MOUNT_POINTS = ("/System/Volumes/Data", "/")
# Seconds a command of the legacy fingerprint's disk input may take. The
# macOS storage report gets longer: a Mac reaches it only after ioreg failed,
# often because it is busy, and a report that ran out of time would be
# another disk input, so another HWID, on that start.
_DISK_COMMAND_TIMEOUT = 2
_MACOS_STORAGE_REPORT_TIMEOUT = 10


def hwid_from_machine_id(app_id: str, machine_id: str) -> str:
    """Derive the HWID from an already-normalized machine id (or a ``legacy:`` fallback id)."""
    material = f"{HWID_V2_PREFIX}{app_id}|{machine_id}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class _HwidState(NamedTuple):
    """A client's settled HWID: the value, where it came from and what a
    request reports about it."""

    hwid: str
    source: str
    # machine-id: which read gave the id ("first", "retry", "late").
    read: Optional[str] = None
    # legacy: why the late read failed, and whether the fingerprint has a
    # network address (words of the report).
    reason: Optional[str] = None
    address: Optional[str] = None
    # unavailable: the message of the hwid_override_required error.
    error: Optional[str] = None


def _hwid_report_fields(
    source: str,
    read: Optional[str] = None,
    reason: Optional[str] = None,
    address: Optional[str] = None,
) -> Dict[str, str]:
    """The request fields that say where an HWID came from: ``hwidSource``,
    and with it ``hwidRead`` (which read gave the machine id) or
    ``hwidFallbackReason`` and ``hwidFallbackAddress`` (why the SDK fell back
    to the legacy fingerprint, and whether that has a network address). A
    word outside the fixed lists is an error, never a field."""

    def word(allowed: Tuple[str, ...], value: Optional[str], name: str) -> str:
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(f"{name} is not a word of the HWID report")
        return value

    source = word(_HWID_REPORT_SOURCES, source, "source")
    if source == "machine-id":
        return {"hwidSource": source, "hwidRead": word(_HWID_READS, read, "read")}
    if source == "legacy":
        return {
            "hwidSource": source,
            "hwidFallbackReason": word(_HWID_FALLBACK_REASONS, reason, "reason"),
            "hwidFallbackAddress": word(_HWID_FALLBACK_ADDRESSES, address, "address"),
        }
    return {"hwidSource": source}


def normalize_machine_id(raw: Optional[str]) -> Optional[str]:
    """Trim and lowercase an OS machine id; ``None`` when it is not a usable id."""
    if not isinstance(raw, str):
        return None
    value = raw.strip(" \t\r\n")
    # ASCII-only lowercasing; the character check below rejects anything non-ASCII.
    value = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in value)
    if len(value) < 8 or len(value) > 128:
        return None
    if not _MACHINE_ID_RE.fullmatch(value):
        return None
    if _ALL_ZERO_MACHINE_ID_RE.fullmatch(value):
        return None
    return value


def parse_ioreg_platform_uuid(output: Optional[str]) -> Optional[str]:
    """Extract IOPlatformUUID from ``ioreg -rd1 -c IOPlatformExpertDevice`` output."""
    if not isinstance(output, str):
        return None
    match = _IOREG_PLATFORM_UUID_RE.search(output)
    return match.group(1) if match else None


def _macos_disk_input(report: str) -> str:
    """The disk input of the legacy fingerprint on macOS, from the text that
    ``system_profiler SPStorageDataType`` prints: the volume UUID of the data
    volume, or of the root volume where there is no data volume, in lower
    case; ``"empty"`` when the report names neither.

    Until 3.2.0 the input was the first 256 characters of the report. They
    hold the free space of the first volume in bytes, and which volume comes
    first depends on what is mounted, so the fingerprint was new on nearly
    every start. The data volume's UUID stays until the volume is erased.

    Only values are read (the mount point's path, the shape of the UUID),
    never the labels, so the language of the report does not matter.
    ``hwid_vectors.json`` (``macosDiskInput``) pins this for every SDK.
    """
    lines = [line.strip(" \t\r\n\v\f") for line in str(report).split("\n")]
    for mount_point in _MACOS_VOLUME_MOUNT_POINTS:
        ending = f": {mount_point}"
        at = next((i for i, line in enumerate(lines) if line.endswith(ending)), None)
        if at is None:
            continue
        # The lines of one volume, up to the blank line that ends them.
        for line in lines[at + 1 :]:
            if line == "":
                break
            token = _UUID_TOKEN_RE.search(line)
            if token:
                # Hex digits and hyphens only, so this is ASCII lower case.
                return token.group(0).lower()
    return "empty"


def parse_reg_query_machine_guid(output: Optional[str]) -> Optional[str]:
    """Extract MachineGuid from ``reg.exe query ... /v MachineGuid`` output."""
    if not isinstance(output, str):
        return None
    for line in re.split(r"\r?\n", output):
        tokens = [t for t in _ASCII_WS_SPLIT_RE.split(line) if t]
        if len(tokens) >= 3 and tokens[0].lower() == "machineguid" and tokens[1] == "REG_SZ":
            return tokens[2]
    return None


def _read_os_machine_id(
    reasons: Optional[List[str]] = None,
    *,
    late: bool = False,
    outcome: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """The normalized OS machine id, or ``None``. Never raises.

    Without an id, the reasons it could not be read are appended to
    ``reasons`` (the client names them in its fallback warning).

    ``late`` is the read at the first use of the HWID, after the read at
    construction failed: a command (ioreg) runs once, with the longer
    deadline. ``outcome``, when given, receives ``attempt`` (2 when the second
    run of a command gave the id, else 1) with an id, and without one
    ``code``: the ``hwidFallbackReason`` word for why the last attempt failed.
    """
    found: List[str] = []
    result: Dict[str, Any] = {}
    machine_id: Optional[str] = None
    try:
        if sys.platform == "darwin":
            machine_id = _read_macos_platform_uuid(found, late=late, outcome=result)
        elif sys.platform.startswith("linux"):
            machine_id = _read_linux_machine_id(found, outcome=result)
        elif sys.platform == "win32":
            machine_id = _read_windows_machine_guid(found, outcome=result)
        else:
            found.append(f"no machine id source on {sys.platform}")
            result["code"] = "no-source"
    except Exception as exc:  # fall through to the legacy fingerprint
        machine_id = None
        found.append(_describe_exception(exc))
        result["code"] = "error"
    if machine_id is None and reasons is not None:
        reasons.extend(found or ["unknown"])
    if outcome is not None:
        if machine_id is None:
            outcome["code"] = result.get("code", "error")
        else:
            outcome["attempt"] = result.get("attempt", 1)
    return machine_id


def _describe_exception(exc: BaseException) -> str:
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _read_macos_platform_uuid(
    reasons: List[str],
    *,
    late: bool = False,
    outcome: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    # ioreg is a child process, which a loaded machine (a login, a security
    # scan) can be slow to start: a failed run is tried once more with a
    # longer deadline. The late read (see _read_os_machine_id) is one run
    # with the longer deadline.
    outcome = outcome if outcome is not None else {}
    timeouts = (
        (_MACHINE_ID_RETRY_TIMEOUT,)
        if late
        else (_MACHINE_ID_COMMAND_TIMEOUT, _MACHINE_ID_RETRY_TIMEOUT)
    )
    for attempt, timeout in enumerate(timeouts, start=1):
        try:
            result = subprocess.run(
                ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            reasons.append(f"ioreg timed out after {timeout} s")
            outcome["code"] = "timeout"
            continue
        except OSError as exc:
            reasons.append(f"ioreg could not run: {_describe_exception(exc)}")
            outcome["code"] = "not-started"
            continue
        if result.returncode != 0:
            reasons.append(f"ioreg exited with status {result.returncode}")
            outcome["code"] = "failed"
            continue
        machine_id = normalize_machine_id(parse_ioreg_platform_uuid(result.stdout))
        if machine_id:
            outcome["attempt"] = attempt
            return machine_id
        reasons.append("ioreg printed no usable IOPlatformUUID")
        outcome["code"] = "no-id"
    return None


def _read_linux_machine_id(
    reasons: List[str], *, outcome: Optional[Dict[str, Any]] = None
) -> Optional[str]:
    outcome = outcome if outcome is not None else {}
    code = "no-file"
    for path in _LINUX_MACHINE_ID_PATHS:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                machine_id = normalize_machine_id(handle.read())
        except FileNotFoundError:
            reasons.append(f"{path} does not exist")
            continue
        except Exception as exc:  # unreadable: try the next source
            reasons.append(f"{path}: {_describe_exception(exc)}")
            continue
        if machine_id:
            outcome["attempt"] = 1
            return machine_id
        reasons.append(f"{path} holds no usable id")
        code = "bad-file"
    outcome["code"] = code
    return None


def _read_windows_machine_guid(
    reasons: List[str], *, outcome: Optional[Dict[str, Any]] = None
) -> Optional[str]:
    import winreg

    outcome = outcome if outcome is not None else {}
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, value_type = winreg.QueryValueEx(key, "MachineGuid")
    except OSError as exc:
        reasons.append(f"MachineGuid: {_describe_exception(exc)}")
        outcome["code"] = "registry"
        return None
    if value_type != winreg.REG_SZ or not isinstance(value, str):
        reasons.append("MachineGuid is not a string value")
        outcome["code"] = "registry"
        return None
    machine_id = normalize_machine_id(value)
    if not machine_id:
        reasons.append("MachineGuid holds no usable id")
        outcome["code"] = "no-id"
        return None
    outcome["attempt"] = 1
    return machine_id


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _check_api_base_url(url: str) -> str:
    """``url`` without trailing slashes. Plain ``http://`` would send the app
    secret and license keys in clear text, so it is accepted only for a
    loopback host (a local test server)."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme.lower() == "http" and (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
        raise ValueError(
            "api_base_url must use https:// (http:// is accepted only for 127.0.0.1, ::1 or localhost)"
        )
    return url.rstrip("/")


def _warn(message: str) -> None:
    # sys.stderr is None under pythonw, and a closed stream must not stop check-ins.
    stream = sys.stderr
    if stream is None:
        return
    try:
        print(message, file=stream, flush=True)
    except (OSError, ValueError):
        pass


class AuthForgeClient:
    def __init__(
        self,
        app_id: str,
        app_secret: Optional[str],
        public_key: PublicKeyArg,
        heartbeat_mode: Optional[str] = None,
        heartbeat_interval: int = 900,
        api_base_url: str = DEFAULT_API_BASE_URL,
        on_failure: Optional[Callable[[str, Optional[Exception]], None]] = None,
        request_timeout: int = 15,
        ttl_seconds: Optional[int] = None,
        hwid_override: Optional[str] = None,
        *,
        online_heartbeat: bool = False,
        auto_renew: bool = True,
        exit_on_failure: bool = False,
        app_version: Optional[str] = None,
        on_message: Optional[Callable[[AppMessage], None]] = None,
        message_state_path: Optional[Union[str, "os.PathLike[str]"]] = None,
    ) -> None:
        if not app_id or not isinstance(app_id, str):
            raise ValueError("app_id must be a non-empty string")
        # Optional. Empty/None: the client sends no app secret. That is right
        # for an app that does not require it (the app's setting in the
        # dashboard) and for offline-only clients (login_from_file). An app
        # that requires it answers such a request ``app_secret_required``.
        if app_secret is None:
            app_secret = ""
        elif not isinstance(app_secret, str):
            raise ValueError("app_secret must be a string or None")
        public_key_list = self._normalize_public_key_list(public_key)
        if not public_key_list:
            raise ValueError(
                "public_key must be a non-empty base64 string or list of base64 strings"
            )
        # heartbeat_mode is a deprecated shim. By default the client runs on
        # the grace period: after a successful activate/validate, the signed
        # session keeps the app running without contacting AuthForge until
        # the session TTL expires. Online check-ins (periodic
        # /auth/heartbeat calls) are opt-in via online_heartbeat=True.
        mode: Optional[str] = None
        if heartbeat_mode:
            mode = heartbeat_mode.upper()
            if mode not in {"LOCAL", "SERVER"}:
                raise ValueError("heartbeat_mode must be LOCAL or SERVER")
            warnings.warn(
                "heartbeat_mode is deprecated: use online_heartbeat=True for "
                "online check-ins; the default is the grace period behavior",
                DeprecationWarning,
                stacklevel=2,
            )
        if heartbeat_interval < 10:
            raise ValueError("heartbeat_interval must be >= 10")
        if app_version is not None and not isinstance(app_version, str):
            raise ValueError("app_version must be a string or None")
        if on_message is not None and not callable(on_message):
            raise ValueError("on_message must be callable or None")
        if message_state_path is not None:
            if not isinstance(message_state_path, (str, os.PathLike)):
                raise ValueError("message_state_path must be a path or None")
            message_state_path = os.fspath(message_state_path)
            if not isinstance(message_state_path, str):
                raise ValueError("message_state_path must be a path or None")
        else:
            message_state_path = _default_message_state_path(app_id)

        self.app_id = app_id
        self.app_secret = app_secret
        # `public_key` is the historical public attribute. We now hold the
        # full trust list to support key rotation, but expose the first entry
        # as `public_key` for callers that read it directly.
        self.public_keys: List[str] = public_key_list
        self.public_key = public_key_list[0]
        # Effective policy: online check-ins are enabled either explicitly or
        # via the legacy heartbeat_mode="SERVER" shim.
        self.online_heartbeat: bool = bool(online_heartbeat) or mode == "SERVER"
        # Back-compat attribute for callers that still read heartbeat_mode.
        self.heartbeat_mode = "SERVER" if self.online_heartbeat else "LOCAL"
        self.heartbeat_interval = int(heartbeat_interval)
        self.api_base_url = _check_api_base_url(api_base_url)
        self.on_failure = on_failure
        # 2.0.1 ended the process with os._exit(1) on a failure that had no
        # on_failure (or whose on_failure raised). That is now opt-in.
        self.exit_on_failure = bool(exit_on_failure)
        self.request_timeout = request_timeout
        # ttl_seconds is the grace period duration knob: how long the app
        # keeps running on the signed session without contacting AuthForge.
        # None / 0 / negative means "let the server pick its default (24h)".
        # The server clamps requested values to [3600, 604800] (1h to 7d);
        # we don't duplicate the clamp here.
        self.ttl_seconds: Optional[int] = (
            int(ttl_seconds) if isinstance(ttl_seconds, int) and ttl_seconds > 0 else None
        )
        # The version of the app this SDK is part of ("2.4.1"), or None. Sent
        # as `appVersion` with a login, validate_license, a renewal and
        # activate_offline; the server records it and decides nothing from it.
        self.app_version: Optional[str] = (app_version or "").strip() or None
        # Called with each new message of the app's owner; see _deliver_messages.
        self.on_message = on_message
        # Where delivered show-once messages are remembered, or None for no file.
        self.message_state_path: Optional[str] = message_state_path or None
        self._delivered_message_ids: Set[str] = set()
        self._message_state_warned = False
        # Keep the session going past its TTL: refresh it with one check-in
        # near its end (default mode) and renew a lapsed one with
        # POST /auth/renew. False behaves as 2.0.1 (apart from the clocks).
        self.auto_renew = bool(auto_renew)
        ttl = self.ttl_seconds if self.ttl_seconds is not None else _DEFAULT_SESSION_TTL
        ttl = min(max(ttl, _MIN_SESSION_TTL), _MAX_SESSION_TTL)
        if self.heartbeat_interval >= ttl / 2:
            _warn(
                f"AuthForge: heartbeatInterval {self.heartbeat_interval}s is at least half the "
                f"session TTL {ttl}s; sessions may lapse between background checks"
            )

        # The two clocks a session's lifetime is measured with (seconds).
        # Test seam: replace them to drive the clocks by hand.
        self._wall_clock: Callable[[], float] = lambda: time.time()
        self._monotonic_clock: Callable[[], float] = lambda: time.monotonic()

        self._lock = threading.Lock()
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._heartbeat_started = False
        self._heartbeat_stop = threading.Event()
        # Bumped whenever the stored session is replaced or cleared, so a
        # heartbeat that started before logout()/login() can't write back.
        self._session_generation = 0

        self._license_key: Optional[str] = None
        self._session_token: Optional[str] = None
        # "online" after login()/validate, "offline" after login_from_file(),
        # None when logged out. Drives is_authenticated(), self_ban() and the
        # heartbeat guard so the two modes can never be confused.
        self._session_kind: Optional[SessionKind] = None
        self._session_expires_in: Optional[int] = None
        # An online session lasts `_session_lifetime` seconds (from its signed
        # payload) counted from the two clock readings taken when it arrived.
        self._session_lifetime: Optional[float] = None
        self._session_received_wall: Optional[float] = None
        self._session_received_mono: Optional[float] = None
        # Offline file sessions end at the file's expiresAt (epoch ms).
        self._offline_expires_ms: Optional[float] = None
        self._last_nonce: Optional[str] = None
        self._raw_payload_b64: Optional[str] = None
        self._signature: Optional[str] = None
        self._key_id: Optional[str] = None
        self._session_data: Optional[Dict[str, Any]] = None
        self._app_variables: Optional[Dict[str, Any]] = None
        self._license_variables: Optional[Dict[str, Any]] = None
        self._authenticated = False
        self._offline_license: Optional[Dict[str, Any]] = None
        self._last_failure: Optional[LastFailure] = None
        # The HWID with its source, or None while it is pending: the machine
        # id could not be read here, and the first use reads it once more
        # before any fallback. See _settle_hwid().
        self._hwid_settle_lock = threading.Lock()
        self._hwid_state: Optional[_HwidState] = self._resolve_hwid(hwid_override)
        self._ed25519_public_keys: List[Ed25519PublicKey] = [
            self._load_public_key(k) for k in public_key_list
        ]

    @property
    def _hwid(self) -> str:
        """The settled HWID. Reading it settles a pending one."""
        return self._settle_hwid().hwid

    @property
    def _hwid_source(self) -> HwidSource:
        """The settled HWID's source. Reading it settles a pending one."""
        return self._settle_hwid().source  # type: ignore[return-value]

    def get_hwid(self) -> str:
        """The HWID this client sends to AuthForge (or ``hwid_override``).

        Customers on air-gapped machines report this value to the operator so
        an offline ``.authforge`` file can be bound to it.

        When the OS machine id could not be read at construction, the first
        call that needs the HWID (this one included) reads it once more,
        which on macOS can take up to 5 s, before the SDK falls back to the
        legacy fingerprint, whose disk command can take up to 2 s on Windows
        and Linux and up to 10 s on macOS. The empty string when the machine
        has no usable device ID (:meth:`get_hwid_source` is then
        ``"unavailable"``).
        """
        return self._hwid

    def get_hwid_source(self) -> HwidSource:
        """Where :meth:`get_hwid` comes from: ``"machine-id"`` (the OS machine
        id: Windows MachineGuid, macOS IOPlatformUUID, Linux /etc/machine-id),
        ``"override"`` (``hwid_override``) or ``"legacy"``: the pre-2.0
        fingerprint, used only when the machine id could not be read at
        construction and again at the first use of the HWID, which can change
        with hardware or network changes. One line on stderr then names the
        reason.

        ``"unavailable"``: the machine id could not be read and Python found
        no network address either (no interface, or none with an IPv4
        address), so the fingerprint would be a new random value on every
        start. The client then has no HWID
        (:meth:`get_hwid` is ``""``) and every call that needs one fails with
        ``hwid_override_required`` until the app passes ``hwid_override``."""
        return self._hwid_source

    def create_activation_request(
        self,
        *,
        include_machine_name: bool = False,
        machine_name: Optional[str] = None,
        os: Optional[str] = None,
        omit_os: bool = False,
        sdk: Optional[str] = None,
        omit_sdk: bool = False,
        license_key: Optional[str] = None,
        created_at: Optional[str] = None,
    ) -> str:
        """Build an activation request (``.authforge-request``) for this machine.

        No network, no session, no app secret. The HWID is the same value
        :meth:`login` / :meth:`login_from_file` use. ``machine_name`` is omitted
        unless ``include_machine_name`` is true (hostnames are often a person's
        name).

        Raises :class:`AuthForgeError` ``hwid_override_required`` on a machine
        that has no usable device ID (see :meth:`get_hwid_source`): a request
        without an HWID would be of no use to the operator.
        """
        self._require_hwid()
        created = created_at if created_at else _utc_iso_ms()
        name: Optional[str] = None
        if include_machine_name:
            name = machine_name or platform.node() or socket.gethostname()
        os_name: Optional[str] = None if omit_os else (os if os is not None else _detect_os_label())
        sdk_tag: Optional[str] = None if omit_sdk else (sdk if sdk is not None else _SDK_TAG)
        key = license_key if license_key is not None else self._license_key
        return format_activation_request(
            app_id=self.app_id,
            hwid=self._hwid,
            created_at=created,
            machine_name=name,
            os=os_name,
            sdk=sdk_tag,
            license_key=key,
        )

    def write_activation_request(self, path: str, **kwargs: Any) -> None:
        """Write an activation request to ``path`` (UTF-8). Same kwargs as
        :meth:`create_activation_request`."""
        text = self.create_activation_request(**kwargs)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def login_from_file(self, path_or_text: str) -> bool:
        """Authorize from a cloud-minted offline license file (``.authforge``)
        with NO network access. Accepts a filesystem path or the armored text.

        On success the client is authenticated (:meth:`is_authenticated`,
        :meth:`get_session_data`, :meth:`get_app_variables`,
        :meth:`get_license_variables` work) and :meth:`get_offline_license`
        describes the file. No grace-period thread and no online check-ins are
        started - the file's own ``expiresAt`` is the only clock. Online
        :meth:`login` is untouched.

        Failures are reported through ``on_failure("offline_login_failed", exc)``
        and :meth:`get_last_failure` (code ``read_error`` for a file that
        cannot be read, ``hwid_override_required`` for a file bound to devices
        on a machine that has no usable device ID, see :meth:`get_hwid_source`,
        otherwise the verifier's code) and return ``False``;
        this never calls ``os._exit``, even with ``exit_on_failure`` - an
        unreadable file should not kill an air-gapped process without a
        chance to show the user why.
        """
        try:
            text = self._read_license_file_input(path_or_text)
        except Exception as exc:
            self._fail_soft("offline_login_failed", exc, code="read_error")
            return False
        result = verify_license_file(text, self.app_id, self.public_keys, self._hwid)
        if not result["ok"]:
            unusable = self._hwid_unusable_error()
            if unusable is not None and result["error"] == "hwid_mismatch":
                # A file bound to devices, on a machine that has no usable
                # device ID: say what to change, not that the device differs.
                self._fail_soft("offline_login_failed", unusable)
            else:
                self._fail_soft("offline_login_failed", ValueError(result["error"]))
            return False
        self._apply_offline_license(result)
        with self._lock:
            self._last_failure = None
        self._deliver_messages()
        return True

    def activate_offline(self, license_key: str, path: Optional[str] = None) -> bool:
        """Self-serve offline activation: turn a license key into a lifetime,
        HWID-bound ``.authforge`` file with one online call
        (``POST /auth/offline/activate``).

        Sends the App Secret when the client has one; an app that requires
        it refuses a call without it (``app_secret_required``). The server
        charges the app owner 2 credits for a new machine; the same machine
        activating
        again gets the identical file back for free. The returned file is
        verified locally (signature, app id, this client's HWID) before
        anything is written. When ``path`` is set the file is written there
        atomically, creating parent directories. On success the client is
        authenticated exactly as after :meth:`login_from_file`, and
        ``get_offline_license()["replay"]`` tells whether the server returned
        a file this machine already had.

        Raises :class:`AuthForgeError` on any refusal: ``exc.code`` is the
        server code, ``offline_file_rejected`` (the message carries the
        verifier's reason), ``file_write_failed``, a network code, or
        ``hwid_override_required`` (before any request) on a machine that has
        no usable device ID. Never
        calls ``on_failure`` or ``os._exit``. On failure nothing is written to
        ``path`` and the client is not authenticated by this call; an existing
        session is kept. On success the session is replaced, as with
        :meth:`login_from_file`.
        """
        if not license_key or not isinstance(license_key, str):
            raise ValueError("license_key must be a non-empty string")
        target = os.fspath(path) if path else None
        self._require_hwid()
        body: Dict[str, Any] = {
            "appId": self.app_id,
            **self._app_secret_field(),
            "licenseKey": license_key,
            "hwid": self._hwid,
            "nonce": self._generate_nonce(),
            **self._app_version_field(),
            **self._hwid_report_fields(),
        }
        try:
            # A network failure must raise here, never reach on_failure / os._exit.
            response_obj = self._post_json("/auth/offline/activate", body)
        except AuthForgeError:
            raise
        except Exception as exc:
            raise AuthForgeError("network_error", f"network_error: {exc}") from exc
        if not self._is_success_status(response_obj.get("status")):
            # `body` holds the attempt that was answered (see _post_json).
            raise self._heartbeat_verdict(
                response_obj,
                license_key=body["licenseKey"],
                hwid=body["hwid"],
                nonce=body["nonce"],
            )
        file_text = response_obj.get("file")
        if not isinstance(file_text, str) or not file_text:
            raise AuthForgeError("unexpected_response", "unexpected_response: missing file")

        # The verifier's reason goes in the message only: the server's
        # hwid_mismatch means "no free seat" and must stay distinguishable.
        result = verify_license_file(file_text, self.app_id, self.public_keys, self._hwid)
        if not result["ok"]:
            raise AuthForgeError(
                "offline_file_rejected", f"offline_file_rejected: {result['error']}"
            )

        if target is not None:
            try:
                _write_file_atomic(target, file_text.encode("utf-8"))
            except OSError as exc:
                raise AuthForgeError("file_write_failed", f"file_write_failed: {exc}") from exc

        self._apply_offline_license(result, replay=response_obj.get("replay") is True)
        self._deliver_messages()
        return True

    def verify_license_file(
        self,
        path_or_text: str,
        *,
        now: Optional[Union[datetime, float, int]] = None,
    ) -> VerifyLicenseFileResult:
        """Verify a ``.authforge`` file with this client's app id, public
        key(s) and HWID without touching session state. Never raises for bad
        input."""
        try:
            text = self._read_license_file_input(path_or_text)
        except Exception as exc:
            return {"ok": False, "error": f"read_error: {exc}"}
        return verify_license_file(text, self.app_id, self.public_keys, self._hwid, now=now)

    def get_offline_license(self) -> Optional[Dict[str, Any]]:
        """Details of the offline file the client authenticated with, or ``None``."""
        with self._lock:
            return dict(self._offline_license) if self._offline_license is not None else None

    @staticmethod
    def _read_license_file_input(path_or_text: str) -> str:
        if not isinstance(path_or_text, str) or not path_or_text:
            raise ValueError("license file must be a path or the armored text")
        if _OFFLINE_BEGIN_LICENSE in path_or_text:
            return path_or_text
        with open(path_or_text, "r", encoding="utf-8") as handle:
            return handle.read()

    def _apply_offline_license(
        self, result: VerifyLicenseFileSuccess, *, replay: Optional[bool] = None
    ) -> None:
        # Stop any online session first so the two modes never overlap.
        self.logout()
        lic = result["license"]
        expires_at = lic["expires_at"]
        expires_ms = _parse_iso8601_ms(expires_at) if isinstance(expires_at, str) else None
        with self._lock:
            self._license_key = lic["license_key"]
            # Offline files carry no server session token. The explicit session
            # kind (not a token sentinel) is what makes is_authenticated() true
            # and keeps self_ban()/heartbeats from ever contacting the server.
            self._session_token = None
            self._session_kind = "offline"
            self._session_expires_in = int(expires_ms / 1000) if expires_ms is not None else None
            self._offline_expires_ms = expires_ms
            self._raw_payload_b64 = result["payload_base64"]
            self._signature = result["signature_base64"]
            self._key_id = lic["key_id"]
            self._session_data = dict(lic["payload"])
            self._app_variables = lic["app_variables"]
            self._license_variables = lic["license_variables"]
            summary: Dict[str, Any] = {
                "license_key": lic["license_key"],
                "jti": lic["jti"],
                "key_id": lic["key_id"],
                "issued_at": lic["issued_at"],
                "expires_at": expires_at,
                "hwid_policy": lic["hwid_policy"],
            }
            if "label" in lic:
                summary["label"] = lic["label"]
            if "license_expires_at" in lic:
                summary["license_expires_at"] = lic["license_expires_at"]
            if "updates_until" in lic:
                summary["updates_until"] = lic["updates_until"]
            if replay is not None:
                # Only set by activate_offline(): True when the server returned
                # the file this machine already had (free).
                summary["replay"] = replay
            self._offline_license = summary
            self._authenticated = True

    def _fail_soft(self, reason: str, exc: Optional[Exception], code: Optional[str] = None) -> None:
        self._record_failure(reason, exc, code)
        if self.on_failure is not None:
            try:
                self.on_failure(reason, exc)
            except Exception:
                pass

    def get_last_failure(self) -> Optional[LastFailure]:
        """The last failure this client reported, or ``None``.

        A dict with ``reason`` (``login_failed``, ``heartbeat_failed`` or
        ``offline_login_failed``), ``code`` (the server's error code or an SDK
        code such as ``network_error`` or ``session_expired``) and ``error``
        (the exception ``on_failure`` received). Recorded whether or not
        ``on_failure`` is set, so a ``login()`` that returned ``False`` can say
        why. A successful :meth:`login` or :meth:`login_from_file` clears it;
        :meth:`logout` does not.
        """
        with self._lock:
            last = self._last_failure
        if last is None:
            return None
        return LastFailure(reason=last["reason"], code=last["code"], error=last["error"])

    @staticmethod
    def _failure_code(exc: Optional[BaseException]) -> str:
        if exc is None:
            return "unknown_error"
        if isinstance(exc, AuthForgeError):
            return exc.code
        code = str(exc).split(":", 1)[0].strip().lower()
        return code if _SERVER_ERROR_CODE_RE.fullmatch(code) else "unknown_error"

    def _record_failure(
        self, reason: str, exc: Optional[Exception], code: Optional[str] = None
    ) -> str:
        code = code or self._failure_code(exc)
        with self._lock:
            self._last_failure = {"reason": reason, "code": code, "error": exc}
        return code

    def _app_secret_field(self) -> Dict[str, str]:
        """The ``appSecret`` field of a request body: present when the client
        has a secret, left out entirely when it has none (never sent empty)."""
        return {"appSecret": self.app_secret} if self.app_secret else {}

    def _app_version_field(self) -> Dict[str, str]:
        """The ``appVersion`` field of a request body: left out entirely when
        the app did not give its version."""
        return {"appVersion": self.app_version} if self.app_version else {}

    def _hwid_report_fields(self) -> Dict[str, str]:
        """What a validation, a renewal and an offline activation say about
        the HWID they carry: where it came from, which read gave the machine
        id, or why the SDK fell back and whether the fallback has a network
        address. The server records it in the auth log and decides nothing
        from it."""
        state = self._require_hwid()
        return _hwid_report_fields(state.source, state.read, state.reason, state.address)

    def login(self, license_key: str) -> bool:
        """Activate online (``POST /auth/validate``) and start the background
        checks. Returns ``False`` on failure, reported through ``on_failure``
        and :meth:`get_last_failure`; never ends the process unless
        ``exit_on_failure`` is set. On a machine that has no usable device ID
        (see :meth:`get_hwid_source`) the failure is ``hwid_override_required``
        and no request is sent."""
        if not license_key or not isinstance(license_key, str):
            raise ValueError("license_key must be a non-empty string")

        try:
            self._validate_and_store(license_key)
            self._start_heartbeat_once()
        except Exception as exc:
            self._fail("login_failed", exc)
            return False
        with self._lock:
            self._last_failure = None
        self._deliver_messages()
        return True

    def validate_license(self, license_key: str) -> ValidateLicenseResult:
        """Validate like :meth:`login` (same /auth/validate + signatures) without storing
        session state or starting the heartbeat thread.

        Never raises for a failed validation and never calls ``on_failure``: a
        failure is ``{"valid": False, "code": ..., "error": ...}``, where
        ``code`` is the server's error code or an SDK code (``revoked``,
        ``network_error``, ``timeout``, ...) and ``error`` the message. When
        the code is ``kill_switch`` and the app's owner wrote a message for
        the app's users, the failure also has ``kill_switch_message``."""
        if not license_key or not isinstance(license_key, str):
            raise ValueError("license_key must be a non-empty string")
        try:
            self._require_hwid()
            body: Dict[str, Any] = {
                "appId": self.app_id,
                **self._app_secret_field(),
                "licenseKey": license_key,
                "hwid": self._hwid,
                "nonce": self._generate_nonce(),
            }
            if self.ttl_seconds is not None:
                body["ttlSeconds"] = self.ttl_seconds
            body.update(self._app_version_field())
            body.update(self._hwid_report_fields())
            response_obj = self._post_json("/auth/validate", body)
            expected_nonce = str(body.get("nonce", "")).strip()
            parsed = self._parse_validate_success(
                response_obj,
                expected_nonce,
                expected_hwid=body["hwid"],
                expected_license_key=body["licenseKey"],
            )
            result: ValidateLicenseSuccess = {
                "valid": True,
                "session_token": parsed["session_token"],
                "expires_in": parsed["expires_in"],
                "session_data": parsed["session_data"],
                "app_variables": parsed["app_variables"],
                "license_variables": parsed["license_variables"],
                "key_id": parsed["key_id"],
            }
            if "session_expires_at" in parsed:
                result["session_expires_at"] = parsed["session_expires_at"]
            if "license_expires_at" in parsed:
                result["license_expires_at"] = parsed["license_expires_at"]
            if "updates_until" in parsed:
                result["updates_until"] = parsed["updates_until"]
            if "max_hwid_slots" in parsed:
                result["max_hwid_slots"] = parsed["max_hwid_slots"]
            if "hwid_count" in parsed:
                result["hwid_count"] = parsed["hwid_count"]
            if "license_label" in parsed:
                result["license_label"] = parsed["license_label"]
            return result
        except Exception as exc:
            failure: ValidateLicenseFailure = {
                "valid": False,
                "code": self._result_code(exc),
                "error": str(exc),
            }
            kill_switch_message = exc.kill_switch_message if isinstance(exc, AuthForgeError) else None
            if kill_switch_message is not None:
                failure["kill_switch_message"] = kill_switch_message
            return failure

    @staticmethod
    def _result_code(exc: Exception) -> str:
        """The ``code`` of a failed ``validate_license()``: an
        :class:`AuthForgeError`'s own code. Any other exception is one of the
        SDK's checks of the answer, whose text is the code itself
        (``nonce_mismatch``, ``missing_sessionToken``, ...); text that is not
        a code (a library's sentence) is ``unknown_error``."""
        if isinstance(exc, AuthForgeError):
            return exc.code
        text = str(exc)
        return text if _RESULT_CODE_RE.fullmatch(text) else "unknown_error"

    def self_ban(
        self,
        *,
        license_key: Optional[str] = None,
        session_token: Optional[str] = None,
        revoke_license: bool = True,
        blacklist_hwid: bool = True,
        blacklist_ip: bool = False,
    ) -> Dict[str, Any]:
        """Report this device as tampering (``POST /auth/selfban``).

        With a session (this client's or ``session_token``) the license can be
        revoked too; with only a license key it cannot. ``blacklist_ip`` is
        off by default: an IP address is often shared (an office, a school, a
        carrier NAT), and blocking it locks out everyone behind it. Raises on
        any failure and never calls ``on_failure``. A refusal is a plain
        ``ValueError`` whose text is the server's code; the server signs no
        self-ban answer, so ``kill_switch`` and ``signed_out`` are never
        reported from one (``unexpected_response: <code> without a signed
        refusal``).
        """
        resolved_session = (
            session_token.strip()
            if isinstance(session_token, str) and session_token.strip()
            else None
        )
        explicit_license = (
            license_key.strip()
            if isinstance(license_key, str) and license_key.strip()
            else None
        )
        # Settled here, not under the client's lock: a first use may read the
        # machine id once more.
        hwid = self._hwid
        with self._lock:
            current_session = self._session_token
            current_license = self._license_key
            current_kind = self._session_kind

        # An offline session has no server session and must never phone home
        # on its own. Callers who pass an explicit license_key/session_token
        # are asking about a *different* credential and get the normal paths.
        if current_kind == "offline" and resolved_session is None and explicit_license is None:
            raise ValueError("offline_session")
        self._require_hwid()

        resolved_session = resolved_session or current_session

        # Every failure raises, a network failure as AuthForgeError
        # network_error / timeout; self_ban never calls on_failure / os._exit.
        if resolved_session:
            body: Dict[str, Any] = {
                "appId": self.app_id,
                "sessionToken": resolved_session,
                "hwid": hwid,
                "revokeLicense": bool(revoke_license),
                "blacklistHwid": bool(blacklist_hwid),
                "blacklistIp": bool(blacklist_ip),
            }
            response_obj = self._post_json("/auth/selfban", body)
            if not self._is_success_status(response_obj.get("status")):
                raise self._self_ban_refusal(response_obj)
            return response_obj

        resolved_license = explicit_license or current_license
        if not resolved_license:
            raise ValueError("missing_license_key")

        body = {
            "appId": self.app_id,
            **self._app_secret_field(),
            "licenseKey": resolved_license,
            "hwid": hwid,
            "nonce": self._generate_nonce(),
            # Pre-session self-ban cannot revoke licenses.
            "revokeLicense": False,
            "blacklistHwid": bool(blacklist_hwid),
            "blacklistIp": bool(blacklist_ip),
        }
        response_obj = self._post_json("/auth/selfban", body)
        if not self._is_success_status(response_obj.get("status")):
            raise self._self_ban_refusal(response_obj)
        return response_obj

    def _self_ban_refusal(self, response_obj: Dict[str, Any]) -> ValueError:
        """The plain ``ValueError`` of a refused self-ban: its text is the
        message of the unsigned answer, as always. The server signs no
        self-ban answer, so the two codes that only a signed refusal may
        carry are ``unexpected_response`` here, as in :meth:`_failure_from`."""
        code, message = self._server_failure(response_obj)
        if code in _SIGNED_ONLY_ERROR_CODES:
            message = f"unexpected_response: {code} without a signed refusal"
        return ValueError(message)

    def _start_heartbeat_once(self) -> None:
        with self._lock:
            # Offline sessions have no grace period and no online check-ins:
            # the file's own expires_at is the only clock. Never start a thread.
            if self._heartbeat_started or self._session_kind == "offline":
                return
            # A fresh event per thread: logout() stops this loop even if a
            # later login() starts another one before this one wakes up.
            stop = threading.Event()
            self._heartbeat_stop = stop
            self._heartbeat_started = True
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop,
                args=(stop,),
                name="AuthForgeHeartbeat",
                daemon=True,
            )
            self._heartbeat_thread.start()

    def _heartbeat_loop(self, stop: Optional[threading.Event] = None) -> None:
        stop = stop if stop is not None else self._heartbeat_stop
        while not stop.wait(self.heartbeat_interval):
            if not self._heartbeat_tick():
                break

    def _heartbeat_tick(self) -> bool:
        """Run one background check. Returns ``False`` when the loop must stop.

        Default mode re-verifies the stored session locally; with
        ``auto_renew`` it also refreshes the session with one check-in near
        the end of its lifetime and renews it (``POST /auth/renew``) once it
        has run out. Online check-ins call ``/auth/heartbeat`` every time;
        with ``auto_renew`` a ``session_expired`` answer, or a transient
        failure after the lifetime ran out, renews instead of ending the
        session.

        Transient failures of online check-ins are reported (a stderr warning
        when there is no ``on_failure``) and the loop keeps checking in on the
        next interval; in default mode they are silent. Definitive failures
        drop the stored session first, so neither the grace period nor
        ``is_authenticated()`` keeps the app running on it, and
        ``on_failure`` may call ``login()`` again. ``on_failure`` always runs
        with no SDK lock held. Without an online session (logged out, ended,
        offline file) a tick sends nothing and reports nothing.
        """
        with self._lock:
            live = self._authenticated and self._session_kind == "online"
            generation = self._session_generation
        if not live:
            return False
        try:
            if self.online_heartbeat:
                error = self._online_check(generation)
            else:
                error = self._grace_check(generation)
        except Exception as exc:  # the checks return their failures; this is a safety net
            error = self._as_error(exc)
        if error is None:
            self._deliver_messages()
            return True
        return self._report_background_failure(error, generation)

    def _report_background_failure(self, error: AuthForgeError, generation: int) -> bool:
        with self._lock:
            # The session this check ran for was logged out or replaced
            # meanwhile: its failure is moot and must not touch the new state.
            if generation != self._session_generation:
                return True
            if error.fatal:
                self._clear_session_locked()
        if error.transient and self.on_failure is None:
            self._record_failure("heartbeat_failed", error)
            _warn(f"AuthForge: background check failed ({error.code}); retrying next interval")
            return True
        self._fail("heartbeat_failed", error)
        return error.transient

    def _online_check(self, generation: int) -> Optional[AuthForgeError]:
        """One online check-in. Returns the failure to report, or ``None``."""
        try:
            self._server_heartbeat(generation)
            return None
        except Exception as exc:
            error = self._as_error(exc)
        if error.code == "session_expired" and self.auto_renew:
            # An expired token, or one signed with a rotated session secret.
            return self._renew(generation, report_transient=True)
        if error.transient and self._session_over():
            # A transient failure cannot extend the session past its lifetime.
            if self.auto_renew:
                return self._renew(generation, report_transient=True)
            return self._session_expired_error(error)
        return error

    def _grace_check(self, generation: int) -> Optional[AuthForgeError]:
        """Default mode. Returns the failure to report, or ``None``."""
        try:
            self._verify_stored_session()
        except Exception as exc:
            return self._as_error(exc)
        timing = self._session_timing()
        if timing is None:
            return AuthForgeError("missing_session_expiry")
        left, lifetime = timing
        if left <= 0:
            if not self.auto_renew:
                return AuthForgeError("session_expired")
            return self._renew(generation, report_transient=False)
        if not self.auto_renew or left > max(lifetime / 5.0, 2.0 * self.heartbeat_interval):
            return None
        # Near the end of the lifetime: one check-in, at the check-in price.
        try:
            self._server_heartbeat(generation)
            return None
        except Exception as exc:
            error = self._as_error(exc)
        if error.code == "session_expired":
            return self._renew(generation, report_transient=False)
        # A definitive answer ends the session. A transient failure is not
        # reported (default mode never reported one, and an app may treat any
        # background failure as fatal): the next tick tries again.
        return error if error.fatal else None

    def _renew(self, generation: int, *, report_transient: bool) -> Optional[AuthForgeError]:
        """Renew a lapsed session with ``POST /auth/renew`` (one credit, as a
        validate; it never binds a seat). The request shows the session token
        it renews. The response is checked as a login response is and
        replaces the session and both variable maps.

        Returns the failure to report, or ``None``. A definitive code ends
        the session with it. A transient failure keeps the session while its
        lifetime lasts (reported only when ``report_transient``) and becomes
        ``session_expired`` once it has run out.
        """
        with self._lock:
            if generation != self._session_generation or self._session_kind != "online":
                return None
            license_key = self._license_key
            hwid = self._hwid
            session_token = self._session_token
        if not license_key:
            return self._session_expired_error(None)
        body: Dict[str, Any] = {
            "appId": self.app_id,
            **self._app_secret_field(),
            "licenseKey": license_key,
            "hwid": hwid,
            "nonce": self._generate_nonce(),
        }
        # The session being renewed, expired or not, exactly as held. After
        # "sign out everywhere" the server renews only for a device that
        # shows a session issued since then; without it every later renewal
        # would be refused.
        if session_token:
            body["sessionToken"] = session_token
        if self.ttl_seconds is not None:
            body["ttlSeconds"] = self.ttl_seconds
        body.update(self._app_version_field())
        body.update(self._hwid_report_fields())
        try:
            response_obj = self._post_json("/auth/renew", body)
            if not self._is_success_status(response_obj.get("status")):
                # Same rule as a check-in: only {"status": "failed", "error":
                # "<code>"} is a verdict. A server without the route answers
                # 404 with another body, which is transient. `body` holds the
                # attempt that was answered (see _post_json).
                raise self._heartbeat_verdict(
                    response_obj,
                    license_key=license_key,
                    hwid=hwid,
                    nonce=body["nonce"],
                )
            self._apply_signed_response(
                response_obj,
                expected_nonce=str(body.get("nonce", "")).strip(),
                license_key=license_key,
                context="renew",
                generation=generation,
                expected_hwid=hwid,
            )
            return None
        except Exception as exc:
            error = self._as_error(exc)
        if error.fatal:
            return error
        if not self._session_over():
            return error if report_transient else None
        return self._session_expired_error(error)

    @staticmethod
    def _as_error(exc: BaseException) -> AuthForgeError:
        if isinstance(exc, AuthForgeError):
            return exc
        message = str(exc)
        code = message.split(":", 1)[0].strip().lower()
        if not _SERVER_ERROR_CODE_RE.fullmatch(code):
            code = "unknown_error"
        error = AuthForgeError(code, message)
        error.__cause__ = exc
        return error

    @staticmethod
    def _session_expired_error(cause: Optional[AuthForgeError]) -> AuthForgeError:
        expired = AuthForgeError("session_expired")
        expired.__cause__ = cause
        return expired

    def _deliver_messages(self) -> None:
        """Hand each message this client has not delivered yet to
        ``on_message``. Runs after a login, a renewal, a check-in or an
        offline file was accepted, with no SDK lock held, so the callback may
        call any method.

        A message is delivered once per client, by its id, so an edited one is
        not delivered again. A show-once message is also skipped when the
        state file has its id, and its id is written there once the callback
        has returned: one whose callback raised comes again at the next start.
        """
        if self.on_message is None:
            return
        with self._lock:
            pending = [
                message
                for message in self._current_messages_locked()
                if message["id"] not in self._delivered_message_ids
            ]
            self._delivered_message_ids.update(message["id"] for message in pending)
        for message in pending:
            remember = message["show_once"] and self.message_state_path is not None
            if remember:
                try:
                    if message["id"] in self._try_message_state(_read_message_state, self.message_state_path):
                        continue
                except (OSError, ValueError) as exc:
                    self._warn_message_state(exc)
                    remember = False
            message_id = message["id"]
            try:
                self.on_message(message)
            except Exception as exc:
                _warn(f"AuthForge: on_message raised {_describe_exception(exc)}")
                continue
            if remember:
                try:
                    self._try_message_state(_record_shown_message, self.message_state_path, message_id)
                except (OSError, ValueError) as exc:
                    self._warn_message_state(exc)

    def _try_message_state(self, action: Callable[..., Any], *args: Any) -> Any:
        """Read or write the state file. Windows refuses access to a file that
        another copy of the app is replacing, so a failure is tried again for
        a tenth of a second; no longer once the file was reported unusable."""
        for _ in range(0 if self._message_state_warned else 4):
            try:
                return action(*args)
            except OSError:
                time.sleep(0.025)
        return action(*args)

    def _warn_message_state(self, exc: BaseException) -> None:
        """Say once that show-once messages cannot be remembered."""
        if self._message_state_warned:
            return
        self._message_state_warned = True
        _warn(
            f"AuthForge: cannot use the message state file {self.message_state_path} "
            f"({_describe_exception(exc)}); show-once messages are shown again at the next start"
        )

    def _current_messages_locked(self) -> List[AppMessage]:
        """The messages of the latest signed payload that have not ended."""
        messages = _app_messages_from(self._session_data)
        if not messages:
            return []
        now = self._server_now_locked()
        current: List[AppMessage] = []
        for message in messages:
            ends = _signed_time_seconds(message["ends_at"])
            if ends is None or now < ends:
                current.append(message)
        return current

    def _server_now_locked(self) -> float:
        """The time to judge a message's end by, in Unix seconds. For an online
        session it is the signed time of the latest answer plus the time since
        it arrived, so a local clock that is wrong does not matter. An offline
        file has only the local clock, as its own expiry has."""
        if self._session_kind == "online" and self._session_data is not None:
            signed_at = _signed_time_seconds(self._session_data.get("timestamp"))
            timing = self._session_timing_locked()
            if signed_at is not None and timing is not None:
                left, lifetime = timing
                return signed_at + (lifetime - left)
        return self._wall_now()

    def _wall_now(self) -> float:
        return float(self._wall_clock())

    def _mono_now(self) -> float:
        return float(self._monotonic_clock())

    def _session_timing_locked(self) -> Optional[Tuple[float, float]]:
        """``(left, lifetime)`` of the online session in seconds, or ``None``.

        Time since the session arrived is the larger of the monotonic and
        the wall-clock difference: setting the clock back does not stretch a
        session, and sleep (which a monotonic clock may skip) still counts.
        """
        lifetime = self._session_lifetime
        wall0 = self._session_received_wall
        mono0 = self._session_received_mono
        if lifetime is None or wall0 is None or mono0 is None:
            return None
        elapsed = max(self._mono_now() - mono0, self._wall_now() - wall0)
        return lifetime - elapsed, lifetime

    def _session_timing(self) -> Optional[Tuple[float, float]]:
        with self._lock:
            return self._session_timing_locked()

    def _session_over(self) -> bool:
        timing = self._session_timing()
        return timing is not None and timing[0] <= 0

    def _server_heartbeat(self, generation: Optional[int] = None) -> None:
        with self._lock:
            session_token = self._session_token
            hwid = self._hwid
            license_key = self._license_key
        if not session_token:
            raise RuntimeError("missing_session_token")

        body = {
            "appId": self.app_id,
            "sessionToken": session_token,
            "nonce": self._generate_nonce(),
            "hwid": hwid,
        }
        # Network failures surface once, as heartbeat_failed / network_error.
        response_obj = self._post_json("/auth/heartbeat", body)
        if not self._is_success_status(response_obj.get("status")):
            # A signed refusal of a check-in names the session's license key.
            # `body` holds the attempt that was answered (see _post_json).
            raise self._heartbeat_verdict(
                response_obj,
                license_key=license_key,
                hwid=hwid,
                nonce=body["nonce"],
            )
        expected_nonce = str(body.get("nonce", "")).strip()
        # A check-in that signs a device or license key must sign this
        # session's (signature_mismatch otherwise, which ends the session).
        self._apply_signed_response(
            response_obj,
            expected_nonce=expected_nonce,
            license_key=license_key,
            context="heartbeat",
            generation=generation,
            expected_hwid=hwid,
        )

    def _heartbeat_verdict(
        self,
        response_obj: Dict[str, Any],
        *,
        license_key: Optional[str],
        hwid: Optional[str],
        nonce: Optional[str],
    ) -> AuthForgeError:
        """The failure of a check-in, a renewal or an offline activation that
        was not answered with a success. ``license_key``, ``hwid`` and
        ``nonce`` are the request's, as for :meth:`_failure_from`."""
        # Only {"status": "failed", "error": "<code>"} is an AuthForge verdict.
        # Anything else (a proxy's JSON, a half-written body) must not be able
        # to end the session with a definitive code.
        status = response_obj.get("status")
        error = response_obj.get("error")
        if (
            isinstance(status, str)
            and status.strip().lower() == "failed"
            and isinstance(error, str)
            and error.strip()
        ):
            return self._failure_from(response_obj, license_key=license_key, hwid=hwid, nonce=nonce)
        return AuthForgeError(
            "unexpected_response",
            f"unexpected_response: status={status!r} error={error!r}",
        )

    def _failure_from(
        self,
        response_obj: Dict[str, Any],
        *,
        license_key: Optional[str],
        hwid: Optional[str],
        nonce: Optional[str],
    ) -> AuthForgeError:
        """The failure of an answer whose unsigned ``status`` is not a
        success. ``license_key``, ``hwid`` and ``nonce`` are what the answer
        has to be bound to: the ones this client sent in the request that was
        answered (for a check-in, the license key of its session).

        - No signed part (no ``payload``, no ``signature``): the unsigned
          ``error``, as in every release before 3.2.0. The two codes that
          only a signed refusal may carry are ``unexpected_response`` here.
        - A signed part that verifies and is bound to this request: the code
          inside it (``kill_switch``, ``signed_out``), and for the kill
          switch the seller's message. The unsigned ``error`` beside it is
          ignored.
        - A signed part that does not verify, or that was signed for another
          request, device, license or app, or that is no refusal:
          ``unexpected_response``, a transient code. It is treated as an
          answer that got damaged on the way, so it ends no session.
        """
        signed = self._read_signed_failure(response_obj, license_key=license_key, hwid=hwid, nonce=nonce)
        if signed.kind == "accepted":
            if signed.code == "kill_switch" and signed.message is not None:
                return AuthForgeError(
                    signed.code,
                    f"{signed.code}: {signed.message}",
                    kill_switch_message=signed.message,
                )
            return AuthForgeError(signed.code)
        if signed.kind == "rejected":
            return AuthForgeError("unexpected_response", f"unexpected_response: {signed.reason}")
        code, message = self._server_failure(response_obj)
        if code in _SIGNED_ONLY_ERROR_CODES:
            return AuthForgeError(
                "unexpected_response", f"unexpected_response: {code} without a signed refusal"
            )
        return AuthForgeError(code, message)

    def _read_signed_failure(
        self,
        response_obj: Dict[str, Any],
        *,
        license_key: Optional[str],
        hwid: Optional[str],
        nonce: Optional[str],
    ) -> _SignedFailure:
        """Read the signed part of a refusal (the server's
        public-auth/signed-failure.ts; the shared cases are in
        ``signed_failure_vectors.json``). ``unsigned`` when the answer has
        none, ``accepted`` with the code and the message when it verifies
        and is this request's, ``rejected`` with the reason otherwise.

        Accepted means all of: the signature over the payload text verifies
        with one of this client's public keys; the payload is a JSON object
        whose own ``status`` is exactly ``failed`` and whose ``error`` is a
        code; its ``appId``, ``licenseKey`` and ``hwid`` are strings equal
        to this client's app id and to the request's values; its ``nonce``
        is the request's (a request that sent none, ``nonce=None``, accepts
        only a payload that has none). The comparisons are exact. Nothing is
        taken from a payload before its signature has verified.
        """
        payload = response_obj.get("payload")
        signature = response_obj.get("signature")
        if payload is None and signature is None:
            return _SignedFailure("unsigned")
        if not (isinstance(payload, str) and payload and isinstance(signature, str) and signature):
            return _SignedFailure("rejected", reason="the refusal's signed part is incomplete")
        try:
            self._verify_signature(payload, signature)
        except Exception:
            return _SignedFailure("rejected", reason="the refusal's signature does not verify")
        try:
            signed = self._decode_payload_json(payload)
        except Exception:
            return _SignedFailure("rejected", reason="the signed payload is not a refusal")
        status = signed.get("status")
        code = signed.get("error")
        if not (isinstance(status, str) and status == "failed"):
            return _SignedFailure("rejected", reason="the signed payload is not a refusal")
        if not (isinstance(code, str) and _SERVER_ERROR_CODE_RE.fullmatch(code)):
            return _SignedFailure("rejected", reason="the signed payload is not a refusal")

        def same(signed_value: Any, sent: Any) -> bool:
            return isinstance(sent, str) and isinstance(signed_value, str) and signed_value == sent

        if nonce is None:
            nonce_matches = "nonce" not in signed
        else:
            nonce_matches = same(signed.get("nonce"), nonce)
        if not (
            same(signed.get("appId"), self.app_id)
            and same(signed.get("licenseKey"), license_key)
            and same(signed.get("hwid"), hwid)
            and nonce_matches
        ):
            return _SignedFailure("rejected", reason="the signed refusal is not for this request")
        message = signed.get("message")
        return _SignedFailure(
            "accepted",
            code=code,
            message=message if isinstance(message, str) and message != "" else None,
        )

    def _verify_stored_session(self) -> None:
        # No network: re-verify the stored signed session payload.
        with self._lock:
            raw_payload_b64 = self._raw_payload_b64
            signature = self._signature
        if not raw_payload_b64 or not signature:
            raise RuntimeError("missing_local_verification_state")
        self._verify_signature(raw_payload_b64, signature)

    def _grace_period_check(self) -> None:
        """Grace period enforcement without the network: re-verify the stored
        signed session and fail with ``session_expired`` once its lifetime is
        over (by the clock rule of :meth:`_session_timing_locked`)."""
        self._verify_stored_session()
        timing = self._session_timing()
        if timing is None:
            raise RuntimeError("missing_session_expiry")
        if timing[0] <= 0:
            raise AuthForgeError("session_expired")

    def _validate_and_store(self, license_key: str) -> None:
        self._require_hwid()
        body: Dict[str, Any] = {
            "appId": self.app_id,
            **self._app_secret_field(),
            "licenseKey": license_key,
            "hwid": self._hwid,
            "nonce": self._generate_nonce(),
        }
        if self.ttl_seconds is not None:
            body["ttlSeconds"] = self.ttl_seconds
        body.update(self._app_version_field())
        body.update(self._hwid_report_fields())
        # Network failures surface once, as login_failed / network_error.
        response_obj = self._post_json("/auth/validate", body)
        expected_nonce = str(body.get("nonce", "")).strip()
        self._apply_signed_response(
            response_obj,
            expected_nonce=expected_nonce,
            license_key=license_key,
            context="validate",
            expected_hwid=body["hwid"],
        )

    def _parse_validate_success(
        self,
        response_obj: Dict[str, Any],
        expected_nonce: str,
        expected_hwid: Optional[str] = None,
        expected_license_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        # The receipt time of the session, on both clocks.
        received_wall = self._wall_now()
        received_mono = self._mono_now()
        status = response_obj.get("status")
        if not self._is_success_status(status):
            raise self._failure_from(
                response_obj,
                license_key=expected_license_key,
                hwid=expected_hwid,
                nonce=expected_nonce,
            )

        raw_payload_b64 = self._require_str(response_obj, "payload")
        signature = self._require_str(response_obj, "signature")
        payload_json = self._decode_payload_json(raw_payload_b64)

        received_nonce = str(payload_json.get("nonce", "")).strip()
        if received_nonce != expected_nonce:
            raise ValueError("nonce_mismatch")

        self._verify_signature(raw_payload_b64, signature)
        self._check_response_binding(payload_json, expected_hwid, expected_license_key)

        # A refusal the server signed (the kill switch, a sign-out) says
        # "status": "failed" inside the payload. It is never a session,
        # whatever the unsigned status beside the payload says: that one can
        # be changed on the way. It is no verdict on the license either, so
        # the code is a transient one.
        signed_status = payload_json.get("status")
        if isinstance(signed_status, str) and signed_status.strip().lower() == "failed":
            raise AuthForgeError(
                "unexpected_response",
                "unexpected_response: the signed payload is a refusal, the answer says success",
            )

        session_token = str(payload_json.get("sessionToken", "")).strip()
        if not session_token:
            raise ValueError("missing_sessionToken")
        key_id = response_obj.get("keyId")
        if key_id is not None and not isinstance(key_id, str):
            raise ValueError("invalid_keyId")

        expires_from_token = self._extract_expires_in_from_session_token(session_token)
        expires_from_payload = payload_json.get("expiresIn")

        expires_in = expires_from_token
        if expires_in is None and expires_from_payload is not None:
            expires_in = int(expires_from_payload)
        if expires_in is None:
            raise ValueError("missing_expiresIn")

        # The session's lifetime, measured on the server's clock alone, so a
        # local clock that is wrong by a constant amount does not matter. It
        # never runs past the license's own expiry. Without a usable signed
        # timestamp, the local wall clock stands in for it.
        end = float(expires_in)
        license_expires_at = payload_json.get("licenseExpiresAt")
        if isinstance(license_expires_at, str):
            license_end_ms = _parse_iso8601_ms(license_expires_at)
            if license_end_ms is not None:
                end = min(end, license_end_ms / 1000.0)
        issued = _signed_time_seconds(payload_json.get("timestamp"))
        lifetime = end - (issued if issued is not None else received_wall)
        if not lifetime > 0:
            raise AuthForgeError("session_expired")

        out: Dict[str, Any] = {
            "session_token": session_token,
            "expires_in": int(expires_in),
            "lifetime": lifetime,
            "received_wall": received_wall,
            "received_mono": received_mono,
            "session_data": dict(payload_json),
            "app_variables": self._extract_optional_map(payload_json.get("appVariables")),
            "license_variables": self._extract_optional_map(
                payload_json.get("licenseVariables")
            ),
            "key_id": key_id if isinstance(key_id, str) else None,
            "raw_payload_b64": raw_payload_b64,
            "signature": signature,
        }
        se = payload_json.get("sessionExpiresAt")
        if isinstance(se, str) and se != "":
            out["session_expires_at"] = se
        if "licenseExpiresAt" in payload_json:
            le = payload_json["licenseExpiresAt"]
            out["license_expires_at"] = le if isinstance(le, str) else None
        updates_until = _updates_until_from(payload_json)
        if updates_until is not None:
            out["updates_until"] = updates_until
        if "maxHwidSlots" in payload_json:
            try:
                out["max_hwid_slots"] = int(payload_json["maxHwidSlots"])
            except (TypeError, ValueError):
                pass
        if "hwidCount" in payload_json:
            try:
                out["hwid_count"] = int(payload_json["hwidCount"])
            except (TypeError, ValueError):
                pass
        ll = payload_json.get("licenseLabel")
        if isinstance(ll, str) and ll != "":
            out["license_label"] = ll
        return out

    def _check_response_binding(
        self,
        payload_json: Dict[str, Any],
        expected_hwid: Optional[str],
        expected_license_key: Optional[str],
    ) -> None:
        # A valid signature and nonce prove AuthForge answered this request,
        # not that it answered for this device and key: a proxy can rewrite
        # both before forwarding. /auth/validate and /auth/renew echo them in
        # the signed payload, so compare; a check-in is compared with the
        # session's. Payloads without the fields (older servers, check-ins
        # today) are accepted as before.
        for field, sent in (("hwid", expected_hwid), ("licenseKey", expected_license_key)):
            received = payload_json.get(field)
            if sent is not None and isinstance(received, str) and received != sent:
                raise AuthForgeError(
                    "signature_mismatch",
                    "signature_mismatch: signed response is for a different device or license",
                )

    def _apply_signed_response(
        self,
        response_obj: Dict[str, Any],
        expected_nonce: str,
        license_key: Optional[str],
        context: str,
        generation: Optional[int] = None,
        expected_hwid: Optional[str] = None,
    ) -> None:
        """Verify a signed session and store it.

        ``context`` is ``"validate"`` (a login: a new session, the variables
        replaced), ``"renew"`` (the same session renewed: the variables
        replaced, absent meaning none) or ``"heartbeat"`` (a check-in: the
        variables kept unless the payload resends them). ``license_key`` and
        ``expected_hwid``, when set, must match the signed payload's. With
        ``generation`` set, nothing is stored if the session was logged out
        or replaced while the request was in flight.
        """
        parsed = self._parse_validate_success(
            response_obj,
            expected_nonce,
            expected_hwid=expected_hwid,
            expected_license_key=license_key,
        )
        payload_json = parsed["session_data"]

        with self._lock:
            if generation is not None and generation != self._session_generation:
                return
            is_login = context == "validate"
            if is_login:
                self._session_generation += 1
                self._license_key = license_key
            self._session_token = parsed["session_token"]
            self._session_kind = "online"
            self._session_expires_in = int(parsed["expires_in"])
            self._session_lifetime = parsed["lifetime"]
            self._session_received_wall = parsed["received_wall"]
            self._session_received_mono = parsed["received_mono"]
            self._last_nonce = expected_nonce
            self._raw_payload_b64 = parsed["raw_payload_b64"]
            self._signature = parsed["signature"]
            self._key_id = parsed["key_id"]
            self._session_data = dict(payload_json)
            # A check-in payload carries no variables: keep the ones login
            # stored. A login or a renewal always replaces them, also with
            # "none".
            replace_variables = context != "heartbeat"
            if replace_variables or "appVariables" in payload_json:
                self._app_variables = parsed["app_variables"]
            if replace_variables or "licenseVariables" in payload_json:
                self._license_variables = parsed["license_variables"]
            self._authenticated = True

    def _post_json(self, path: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """POST ``data`` as JSON and return the response object.

        Every HTTP attempt carries a fresh nonce; on return ``data`` holds the
        body of the attempt that produced the response, so the caller checks
        the response against that attempt's nonce. When no HTTP response
        arrived (refused, reset, closed before answering, timed out) the
        request is sent once more after ``NETWORK_RETRY_DELAY`` seconds; then
        it fails with ``network_error`` or ``timeout``. Any HTTP response is
        final, except a rate limit, sent again after each of
        ``RATE_LIMIT_RETRY_DELAYS``.
        """
        url = f"{self.api_base_url}{path}"
        body = dict(data)
        first_attempt = True
        rate_attempt = 0
        while True:
            network_retried = False
            while True:
                if not first_attempt and "nonce" in body:
                    body["nonce"] = self._generate_nonce()
                first_attempt = False
                payload_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
                request = urllib.request.Request(
                    url=url,
                    data=payload_bytes,
                    headers={
                        "Content-Type": "application/json",
                        _SDK_HEADER_NAME: _SDK_HEADER_VALUE,
                    },
                    method="POST",
                )
                try:
                    response = urllib.request.urlopen(request, timeout=self.request_timeout)
                except urllib.error.HTTPError as exc:
                    # The server answered with an error status.
                    status_code = int(exc.code)
                    try:
                        obj = self._parse_response_object(exc.read())
                    except Exception:
                        raise AuthForgeError(f"http_error_{status_code}") from exc
                    break
                except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
                    # No HTTP response arrived. urllib wraps only errors that
                    # happen while sending; a connection closed before the
                    # status line (http.client.RemoteDisconnected) or a timeout
                    # while waiting for it comes through unwrapped.
                    if not network_retried:
                        network_retried = True
                        time.sleep(NETWORK_RETRY_DELAY)
                        continue
                    raise self._transport_error(exc) from exc
                with response as opened:
                    status_code = int(getattr(opened, "status", 200))
                    try:
                        raw_response = opened.read()
                    except (OSError, http.client.HTTPException) as exc:
                        # The answer started but did not arrive whole. The
                        # server may have acted on the request: not sent again.
                        raise self._transport_error(exc) from exc
                obj = self._parse_response_object(raw_response)
                break
            data.clear()
            data.update(body)

            # no_credits / app_burn_cap_reached also use HTTP 429 but are not
            # worth retrying; only retry a genuine rate limit.
            server_error = self._extract_server_error(obj)
            is_rate_limited = server_error == "rate_limited" or (
                status_code == 429 and server_error == "unknown_error"
            )
            if is_rate_limited and rate_attempt < len(RATE_LIMIT_RETRY_DELAYS):
                time.sleep(RATE_LIMIT_RETRY_DELAYS[rate_attempt])
                rate_attempt += 1
                continue
            return obj

    @staticmethod
    def _transport_error(exc: BaseException) -> AuthForgeError:
        """``timeout`` or ``network_error`` for a request that got no
        (complete) HTTP response."""
        timeouts = (socket.timeout, TimeoutError)  # distinct classes before Python 3.10
        timed_out = isinstance(exc, timeouts) or isinstance(getattr(exc, "reason", None), timeouts)
        return AuthForgeError("timeout" if timed_out else "network_error", f"url_error: {exc}")

    def _parse_response_object(self, raw_response: Union[str, bytes]) -> Dict[str, Any]:
        try:
            if isinstance(raw_response, bytes):
                raw_response = raw_response.decode("utf-8")
            obj = json.loads(raw_response)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthForgeError("invalid_json_response") from exc
        if not isinstance(obj, dict):
            raise AuthForgeError("response_not_json_object")
        return obj

    def _resolve_hwid(self, hwid_override: Optional[str]) -> Optional[_HwidState]:
        """At construction: the settled HWID for an override or a machine id
        that was read, or ``None`` (pending) when the machine id could not be
        read. Nothing is decided then: see :meth:`_settle_hwid`."""
        if isinstance(hwid_override, str):
            trimmed = hwid_override.strip()
            if trimmed:
                return _HwidState(trimmed, "override")
        outcome: Dict[str, Any] = {}
        machine_id = _read_os_machine_id([], late=False, outcome=outcome)
        if not machine_id:
            return None
        return _HwidState(
            hwid_from_machine_id(self.app_id, machine_id),
            "machine-id",
            read="retry" if outcome.get("attempt") == 2 else "first",
        )

    def _settle_hwid(self) -> _HwidState:
        """The HWID with its source, fixed from here on.

        A client whose machine id could not be read at construction reads it
        once more at the first use of the HWID (a slow start at logon may be
        over by then) and falls back to the legacy fingerprint, with one
        warning, only when that fails too. One client never reports two
        HWIDs: concurrent first uses settle once."""
        state = self._hwid_state
        if state is not None:
            return state
        line: Optional[str] = None
        with self._hwid_settle_lock:
            state = self._hwid_state
            if state is None:
                state, line = self._late_hwid()
                self._hwid_state = state
        # The line is written after the result is stored and the lock is
        # released, once, by the call that settled: an app whose stderr is a
        # log writer that asks this client for its HWID gets the settled
        # value, where a write from inside the settling would wait for its
        # own lock for ever.
        if line is not None:
            _warn(line)
        return state

    def _late_hwid(self) -> Tuple[_HwidState, Optional[str]]:
        """The second read and, when it fails, the fallback or the refusal:
        the state to settle on and the stderr line that goes with it, which
        the caller writes once the state is stored. Writes nothing itself."""
        reasons: List[str] = []
        outcome: Dict[str, Any] = {}
        machine_id = _read_os_machine_id(reasons, late=True, outcome=outcome)
        if machine_id:
            return _HwidState(hwid_from_machine_id(self.app_id, machine_id), "machine-id", read="late"), None
        why = "; ".join(reasons) or "unknown"
        mac = self._safe_mac_address()
        if self._is_random_node(mac):
            # uuid.getnode() found no network address and made a number up.
            # A fingerprint built on it is new in every process: each start
            # would be another device to the license server. Refuse instead.
            detail = (
                f"the OS machine id could not be read ({why}) and no network address was found, "
                "so the fallback fingerprint would be a new random value on every start"
            )
            unusable = _HwidState(
                "",
                "unavailable",
                error=(
                    f"hwid_override_required: this machine has no usable device ID: {detail}. "
                    "Set hwid_override to an identifier you control. "
                    f"See {_HWID_OVERRIDE_DOCS_URL}"
                ),
            )
            return unusable, (
                f"AuthForge: this machine has no usable device ID ({detail}); set hwid_override. "
                f"See {_HWID_OVERRIDE_DOCS_URL}"
            )
        code = outcome.get("code")
        state = _HwidState(
            hwid_from_machine_id(self.app_id, "legacy:" + self._legacy_fingerprint(mac)),
            "legacy",
            reason=code if code in _HWID_FALLBACK_REASONS else "error",
            address="none" if self._is_missing_address(mac) else "found",
        )
        return state, (
            f"AuthForge: could not read the OS machine id ({why}); "
            "using the legacy fingerprint as the HWID"
        )

    def _hwid_unusable_error(self) -> Optional["AuthForgeError"]:
        """The ``hwid_override_required`` error of a machine without a usable
        device ID (a new exception each time), or ``None``. Settles."""
        state = self._settle_hwid()
        if state.error is None:
            return None
        return AuthForgeError("hwid_override_required", state.error)

    def _require_hwid(self) -> _HwidState:
        """The settled HWID; raises ``hwid_override_required`` when the
        machine has none. Called before any request or file that carries the
        HWID is built, so nothing is sent or written without one."""
        error = self._hwid_unusable_error()
        if error is not None:
            raise error
        return self._settle_hwid()

    @staticmethod
    def _is_random_node(mac: str) -> bool:
        """True for the legacy fingerprint's network address input when it is
        the random number ``uuid.getnode()`` returns without a hardware
        address: 48 bits with the multicast bit set."""
        if not re.fullmatch(r"[0-9a-f]{12}", mac):
            return False
        return bool(int(mac, 16) & _RANDOM_NODE_BIT)

    @staticmethod
    def _is_missing_address(mac: str) -> bool:
        return mac == "mac-unavailable" or re.fullmatch(r"0+", mac) is not None

    # Pre-2.0 fingerprint, kept only as the fallback when no OS machine id is readable.
    def _legacy_fingerprint(self, mac: Optional[str] = None) -> str:
        if mac is None:
            mac = self._safe_mac_address()
        cpu = self._safe_cpu_info()
        disk = self._safe_disk_serial()
        material = f"mac:{mac}|cpu:{cpu}|disk:{disk}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _safe_mac_address(self) -> str:
        try:
            return f"{uuid.getnode():012x}"
        except Exception:
            return "mac-unavailable"

    def _safe_cpu_info(self) -> str:
        try:
            value = platform.processor() or platform.machine() or "cpu-unavailable"
            return str(value)
        except Exception:
            return "cpu-unavailable"

    def _safe_disk_serial(self) -> str:
        system = platform.system().lower()
        try:
            if "windows" in system:
                return self._run_command(["wmic", "diskdrive", "get", "serialnumber"])
            if "linux" in system:
                out = self._run_command(["lsblk", "-ndo", "SERIAL"])
                if out and out.strip():
                    return out
                return self._run_command(["udevadm", "info", "--query=property", "--name=sda"])
            if "darwin" in system:
                # The whole report, as printed: the volume UUID is looked up
                # in it. _run_command() would compact it and keep 256
                # characters, which hold the free space of the first volume.
                report = self._command_output(
                    ["/usr/sbin/system_profiler", "SPStorageDataType"],
                    timeout=_MACOS_STORAGE_REPORT_TIMEOUT,
                )
                return "unavailable" if report is None else _macos_disk_input(report)
        except Exception:
            pass
        return "disk-unavailable"

    def _command_output(self, command: list[str], *, timeout: float) -> Optional[str]:
        """What ``command`` printed, as it printed it, or ``None`` when it
        could not run, failed or took longer than ``timeout`` seconds: the
        same run as :meth:`_run_command`, without its compaction and cut."""
        try:
            output = subprocess.check_output(
                command,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
            )
            return output.decode("utf-8", errors="ignore")
        except Exception:
            return None

    def _run_command(self, command: list[str]) -> str:
        try:
            output = subprocess.check_output(
                command,
                stderr=subprocess.DEVNULL,
                timeout=_DISK_COMMAND_TIMEOUT,
            )
            cleaned = " ".join(output.decode("utf-8", errors="ignore").split())
            return cleaned[:256] if cleaned else "empty"
        except Exception:
            return "unavailable"

    def _decode_payload_json(self, payload_b64: str) -> Dict[str, Any]:
        payload_bytes = self._decode_base64_any(payload_b64)
        try:
            payload_obj = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError("invalid_payload_json") from exc
        if not isinstance(payload_obj, dict):
            raise ValueError("payload_not_json_object")
        return payload_obj

    def _decode_base64_any(self, value: str) -> bytes:
        padded = self._add_base64_padding(value)
        try:
            return base64.b64decode(padded, validate=False)
        except Exception:
            return base64.urlsafe_b64decode(padded)

    def _extract_expires_in_from_session_token(self, session_token: str) -> Optional[int]:
        payload = self._decode_session_token_body(session_token)
        if payload is None:
            return None
        value = payload.get("exp")
        if value is None:
            return None
        return int(value)

    def _decode_session_token_body(self, session_token: str) -> Optional[Dict[str, Any]]:
        parts = session_token.split(".")
        if len(parts) < 2:
            return None
        padded = self._add_base64_padding(parts[0])
        try:
            decoded = base64.urlsafe_b64decode(padded)
            payload = json.loads(decoded.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        return payload

    def _add_base64_padding(self, text: str) -> str:
        remainder = len(text) % 4
        if remainder == 0:
            return text
        return text + ("=" * (4 - remainder))

    def _load_public_key(self, public_key_b64: str) -> Ed25519PublicKey:
        try:
            public_key_bytes = base64.b64decode(
                self._add_base64_padding(public_key_b64), validate=True
            )
        except Exception as exc:
            raise ValueError("invalid_public_key") from exc
        if len(public_key_bytes) != 32:
            raise ValueError("invalid_public_key_length")
        return Ed25519PublicKey.from_public_bytes(public_key_bytes)

    def _verify_signature(self, raw_payload_b64: str, signature: str) -> None:
        try:
            signature_bytes = base64.b64decode(
                self._add_base64_padding(signature), validate=True
            )
        except Exception as exc:
            raise ValueError("invalid_signature_encoding") from exc
        # During a key rotation the SDK may be pinned to the previous key
        # while a new server-side key signs responses (or vice-versa). Trust
        # any key in the configured list.
        payload_bytes = raw_payload_b64.encode("utf-8")
        for key in self._ed25519_public_keys:
            try:
                key.verify(signature_bytes, payload_bytes)
                return
            except InvalidSignature:
                continue
        raise ValueError("signature_mismatch")

    @staticmethod
    def _normalize_public_key_list(value: PublicKeyArg) -> List[str]:
        """Coerce the public_key constructor arg to a list of base64 strings.

        Accepts:
          - "abc..."                     single-key historical contract
          - ["abc...", "def..."]         current first, previous after
          - "abc...,def..."              env-var convenience form
        """
        keys: List[str] = []
        candidates: Iterable[Any]
        if isinstance(value, str):
            candidates = value.split(",") if "," in value else [value]
        elif isinstance(value, Sequence):
            candidates = value
        else:
            return []
        for entry in candidates:
            if not isinstance(entry, str):
                continue
            trimmed = entry.strip()
            if trimmed:
                keys.append(trimmed)
        return keys

    def _generate_nonce(self) -> str:
        return secrets.token_hex(16)

    def _is_success_status(self, status: Any) -> bool:
        if isinstance(status, bool):
            return status
        if status is None:
            return False
        value = str(status).strip().lower()
        return value in {"ok", "success", "valid", "true", "1"}

    def _require_str(self, obj: Dict[str, Any], key: str) -> str:
        value = obj.get(key)
        if value is None:
            raise ValueError(f"missing_{key}")
        text = str(value)
        if not text:
            raise ValueError(f"empty_{key}")
        return text

    def _extract_server_error(self, obj: Dict[str, Any]) -> str:
        # Pass through codes this SDK version doesn't know yet instead of
        # collapsing them into unknown_error.
        raw = obj.get("error")
        raw_error = raw.strip().lower() if isinstance(raw, str) else ""
        if raw_error in KNOWN_SERVER_ERRORS or _SERVER_ERROR_CODE_RE.fullmatch(raw_error):
            return raw_error
        status = str(obj.get("status", "")).strip().lower()
        if status in KNOWN_SERVER_ERRORS:
            return status
        return "unknown_error"

    def _server_failure(self, obj: Dict[str, Any]) -> Tuple[str, str]:
        """``(code, message)`` of a refused request. The message is the code,
        except for a ``rate_limited`` the server explained (see
        :func:`_rate_limit_message`) and for ``app_secret_required``, whose
        message also says what to change (:data:`_APP_SECRET_REQUIRED_MESSAGE`);
        the code is never taken from it."""
        code = self._extract_server_error(obj)
        if code == "rate_limited":
            return code, _rate_limit_message(obj)
        return code, (_APP_SECRET_REQUIRED_MESSAGE if code == "app_secret_required" else code)

    def _extract_optional_map(self, value: Any) -> Optional[Dict[str, Any]]:
        if isinstance(value, dict):
            return dict(value)
        return None

    def _fail(self, reason: str, exc: Optional[Exception] = None) -> None:
        """Report a login or background failure. The process keeps running
        unless ``exit_on_failure`` is set, which restores 2.0.1: ``os._exit(1)``
        when there is no ``on_failure`` or it raised."""
        code = self._record_failure(reason, exc)
        if self.on_failure is not None:
            try:
                self.on_failure(reason, exc)
                return
            except Exception:
                if self.exit_on_failure:
                    os._exit(1)
                return
        if self.exit_on_failure:
            os._exit(1)
        elif reason == "heartbeat_failed":
            # The session has ended (transient failures never get here
            # without a callback); say so once, since nobody else will.
            _warn(f"AuthForge: session ended ({code})")

    def logout(self) -> None:
        """Clear the session and stop background checks. Never joins the
        heartbeat thread, so it is safe to call from ``on_failure``."""
        with self._lock:
            self._clear_session_locked()

    def _clear_session_locked(self) -> None:
        self._heartbeat_stop.set()
        self._session_generation += 1
        self._license_key = None
        self._session_token = None
        self._session_kind = None
        self._session_expires_in = None
        self._session_lifetime = None
        self._session_received_wall = None
        self._session_received_mono = None
        self._offline_expires_ms = None
        self._last_nonce = None
        self._raw_payload_b64 = None
        self._signature = None
        self._key_id = None
        self._session_data = None
        self._app_variables = None
        self._license_variables = None
        self._authenticated = False
        self._offline_license = None
        self._heartbeat_started = False
        self._heartbeat_thread = None

    def is_authenticated(self) -> bool:
        """True for an online session (:meth:`login`) whose lifetime has not
        run out, or an offline one (:meth:`login_from_file`) whose file has
        not expired. Judged when called, not only at the next background
        check; it never ends the session and never calls ``on_failure``."""
        with self._lock:
            if not self._authenticated:
                return False
            if self._session_kind == "online":
                if not self._session_token:
                    return False
                timing = self._session_timing_locked()
                return timing is None or timing[0] > 0
            if self._session_kind == "offline":
                expires_ms = self._offline_expires_ms
                return expires_ms is None or self._wall_now() * 1000.0 < expires_ms
            return False

    def get_session_kind(self) -> Optional[SessionKind]:
        """``"online"`` after :meth:`login`, ``"offline"`` after
        :meth:`login_from_file`, ``None`` when logged out."""
        with self._lock:
            return self._session_kind

    def get_session_data(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._session_data) if self._session_data is not None else None

    def get_updates_until(self) -> Optional[str]:
        """The end of the license's update window (ISO 8601), or ``None``.

        ``None`` when the license has no window or the client holds no
        session. It comes from the latest signed payload: a login, a renewal,
        a check-in (so it follows a renewal of the customer's subscription
        while the app runs with online check-ins), or the offline file, where
        it is the value at the time the file was made. The SDK decides nothing
        from it: a license whose window has ended logs in like any other.
        Compare it with the date of your build.
        """
        with self._lock:
            return _updates_until_from(self._session_data)

    def get_app_messages(self) -> List[AppMessage]:
        """The current messages of the app's owner, in the dashboard's order;
        an empty list when there are none or the client holds no session.

        They come from the latest signed payload (a login, a renewal, a
        check-in, or the offline file, which holds the ones that were current
        when it was made). A message is left out once its ``ends_at`` has
        passed. All current ones are listed, also those ``on_message`` has
        already received. The texts are plain text: never render them as HTML
        or Markdown."""
        with self._lock:
            return self._current_messages_locked()

    def get_min_app_version(self) -> Optional[str]:
        """The oldest version of the app its owner still supports, for example
        ``"2.1.0"``, or ``None`` when none is set or the client holds no
        session. From the latest signed payload, as :meth:`get_app_messages`."""
        with self._lock:
            return _signed_app_version(self._session_data, "minAppVersion")

    def get_latest_app_version(self) -> Optional[str]:
        """The newest version of the app, as its owner set it, or ``None``."""
        with self._lock:
            return _signed_app_version(self._session_data, "latestAppVersion")

    def is_update_required(self) -> Optional[bool]:
        """Whether this copy of the app is older than the minimum version.

        ``True`` when ``app_version`` is below :meth:`get_min_app_version`.
        ``False`` when it is not, or when no minimum is set. ``None`` when the
        SDK cannot tell: the client holds no session, or there is a minimum
        but ``app_version`` was not given or is not one to four whole numbers
        joined by dots (``2.4.1`` can be compared, ``2.4.1-beta`` cannot).

        The SDK only reports it. The session goes on either way; what to show
        or block is up to the app."""
        return self._is_older_than("minAppVersion")

    def is_update_available(self) -> Optional[bool]:
        """Whether this copy of the app is older than
        :meth:`get_latest_app_version`. ``False`` also when no latest version
        is set, and ``None`` as for :meth:`is_update_required`."""
        return self._is_older_than("latestAppVersion")

    def _is_older_than(self, field: str) -> Optional[bool]:
        with self._lock:
            if self._session_data is None:
                return None
            signed = _version_numbers(_signed_app_version(self._session_data, field))
        if signed is None:
            return False
        own = _version_numbers(self.app_version)
        return None if own is None else own < signed

    def get_app_variables(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._app_variables) if self._app_variables is not None else None

    def get_license_variables(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._license_variables) if self._license_variables is not None else None
