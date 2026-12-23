"""Unit tests for the AuthForge Python SDK."""

from __future__ import annotations

import base64
import contextlib
import http.client
import http.server
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import warnings
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import authforge
from authforge import AuthForgeClient, format_activation_request, parse_license_file, verify_license_file


def _no_network_address() -> bool:
    """True on a machine without a network address, where ``uuid.getnode()``
    is a random number (a container started without a network)."""
    try:
        return bool(authforge.uuid.getnode() & (1 << 40))
    except Exception:
        return False


# No address and no readable OS machine id either: the SDK has no HWID to
# derive there, and a client without ``hwid_override`` fails with
# ``hwid_override_required``.
_NO_NETWORK_ADDRESS = _no_network_address()
_NO_DEVICE_ID = _NO_NETWORK_ADDRESS and authforge._read_os_machine_id() is None


@pytest.fixture(autouse=True)
def _a_machine_with_a_network_address():
    """Many tests build a client without ``hwid_override`` and need it to have
    an HWID, also when they make the machine id unreadable. On a machine
    without a network address each test runs with a fixed hardware address
    in place of the random number, so the suite does not depend on where it
    runs. The tests of the case without an address set their own."""
    if not _NO_NETWORK_ADDRESS:
        yield
        return
    with patch.object(authforge.uuid, "getnode", return_value=0x02AF05000001):
        yield


def _patch_sdk_sleep(test: unittest.TestCase) -> MagicMock:
    """Mock `time.sleep` as the SDK sees it, and nothing else.

    Patching `authforge.time.sleep` would replace `sleep` on the shared `time`
    module, so subprocess's own waits (the HWID machine-id lookup) would land
    in the mock and make call-count assertions flaky.
    """
    sdk_time = MagicMock(wraps=time)
    sdk_time.sleep = MagicMock()
    patcher = patch.object(authforge, "time", sdk_time)
    patcher.start()
    test.addCleanup(patcher.stop)
    return sdk_time.sleep


# What every SDK says for ``app_secret_required``, character for character.
APP_SECRET_REQUIRED_MESSAGE = (
    "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
    "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement"
)


def _load_test_vectors() -> dict:
    path = Path(__file__).resolve().parent / "test_vectors.json"
    with path.open(encoding="utf-8") as f:
        return json.load(f)


class Ed25519VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = _load_test_vectors()
        cls.public_key = cls.vectors["publicKey"]

    def _make_client(self) -> AuthForgeClient:
        return AuthForgeClient(
            "test-app-id",
            "test-app-secret",
            self.public_key,
            heartbeat_interval=86400,
        )

    def test_valid_vectors_verify(self) -> None:
        client = self._make_client()
        for case in self.vectors["cases"]:
            if not case["shouldVerify"]:
                continue
            with self.subTest(case=case["id"]):
                client._verify_signature(case["payload"], case["signature"])

    def test_invalid_vectors_fail(self) -> None:
        client = self._make_client()
        for case in self.vectors["cases"]:
            if case["shouldVerify"]:
                continue
            with self.subTest(case=case["id"]):
                with self.assertRaises(ValueError) as ctx:
                    client._verify_signature(case["payload"], case["signature"])
                self.assertEqual(ctx.exception.args[0], "signature_mismatch")


class MultiKeyRotationTests(unittest.TestCase):
    """The SDK must verify against any public key in the configured trust
    list, so a deployment can rotate the server-side key while clients are
    still pinned to the old one."""

    DECOY_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    def test_list_form_accepts_real_key(self) -> None:
        vectors = _load_test_vectors()
        case = next(c for c in vectors["cases"] if c["id"] == "validate_success")
        client = AuthForgeClient(
            "app",
            "secret",
            [self.DECOY_KEY, vectors["publicKey"]],
            heartbeat_interval=86400,
        )
        # Bogus key is first; verification must walk to the second entry.
        client._verify_signature(case["payload"], case["signature"])
        self.assertEqual(client.public_keys[0], self.DECOY_KEY)
        self.assertEqual(client.public_keys[1], vectors["publicKey"])

    def test_comma_separated_form_accepts_real_key(self) -> None:
        vectors = _load_test_vectors()
        case = next(c for c in vectors["cases"] if c["id"] == "validate_success")
        combined = f"{self.DECOY_KEY},{vectors['publicKey']}"
        client = AuthForgeClient(
            "app", "secret", combined, heartbeat_interval=86400
        )
        client._verify_signature(case["payload"], case["signature"])

    def test_all_unknown_keys_still_fails(self) -> None:
        vectors = _load_test_vectors()
        case = next(c for c in vectors["cases"] if c["id"] == "validate_success")
        client = AuthForgeClient(
            "app",
            "secret",
            [self.DECOY_KEY],
            heartbeat_interval=86400,
        )
        with self.assertRaises(ValueError) as ctx:
            client._verify_signature(case["payload"], case["signature"])
        self.assertEqual(ctx.exception.args[0], "signature_mismatch")


class ConstructorPolicyTests(unittest.TestCase):
    """Grace period is the default; online check-ins are opt-in; the legacy
    heartbeat_mode argument still works behind a DeprecationWarning."""

    PUBLIC_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    def test_default_is_grace_period(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            client = AuthForgeClient("app", "secret", self.PUBLIC_KEY)
        self.assertFalse(client.online_heartbeat)
        self.assertEqual(client.heartbeat_mode, "LOCAL")
        deprecations = [
            w for w in caught if issubclass(w.category, DeprecationWarning)
        ]
        self.assertEqual(deprecations, [])

    def test_legacy_server_mode_maps_to_online_heartbeat(self) -> None:
        with pytest.warns(DeprecationWarning):
            client = AuthForgeClient(
                "app", "secret", self.PUBLIC_KEY, heartbeat_mode="SERVER"
            )
        self.assertTrue(client.online_heartbeat)
        self.assertEqual(client.heartbeat_mode, "SERVER")

    def test_legacy_local_mode_maps_to_grace_period(self) -> None:
        with pytest.warns(DeprecationWarning):
            client = AuthForgeClient(
                "app", "secret", self.PUBLIC_KEY, heartbeat_mode="LOCAL"
            )
        self.assertFalse(client.online_heartbeat)
        self.assertEqual(client.heartbeat_mode, "LOCAL")

    def test_online_heartbeat_flag_without_legacy_mode(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            client = AuthForgeClient(
                "app", "secret", self.PUBLIC_KEY, online_heartbeat=True
            )
        self.assertTrue(client.online_heartbeat)
        self.assertEqual(client.heartbeat_mode, "SERVER")
        deprecations = [
            w for w in caught if issubclass(w.category, DeprecationWarning)
        ]
        self.assertEqual(deprecations, [])

    def test_invalid_legacy_mode_still_raises(self) -> None:
        with pytest.raises(ValueError, match="heartbeat_mode must be LOCAL or SERVER"):
            AuthForgeClient(
                "app", "secret", self.PUBLIC_KEY, heartbeat_mode="SOMETIMES"
            )

    def test_defaults_renew_and_never_exit(self) -> None:
        client = AuthForgeClient("app", "secret", self.PUBLIC_KEY, hwid_override="h")
        self.assertTrue(client.auto_renew)
        self.assertFalse(client.exit_on_failure)
        self.assertIsNone(client.get_last_failure())

    def test_the_new_switches_are_keyword_only(self) -> None:
        # Positional arguments stop at hwid_override, as in 2.0.1.
        with self.assertRaises(TypeError):
            AuthForgeClient(  # type: ignore[misc]
                "app", "secret", self.PUBLIC_KEY, None, 900, DEFAULT_URL, None, 15, None, "h", True
            )

    def test_plain_http_is_refused_except_for_a_loopback_host(self) -> None:
        for url in (
            "http://auth.authforge.cc",
            "HTTP://auth.example.com/",
            "http://10.0.0.5:8080",
            "http://127.0.0.1.nip.io",
            "http://localhost.example.com",
            "http://127.0.0.1@evil.example",
        ):
            with self.subTest(url=url):
                with pytest.raises(ValueError, match=r"api_base_url must use https://"):
                    AuthForgeClient("app", "secret", self.PUBLIC_KEY, api_base_url=url, hwid_override="h")

    def test_https_and_loopback_http_are_accepted(self) -> None:
        for url, kept in (
            ("https://auth.authforge.cc/", "https://auth.authforge.cc"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://[::1]:8080/", "http://[::1]:8080"),
            ("http://localhost:3000", "http://localhost:3000"),
            ("http://LOCALHOST", "http://LOCALHOST"),
        ):
            with self.subTest(url=url):
                client = AuthForgeClient("app", "secret", self.PUBLIC_KEY, api_base_url=url, hwid_override="h")
                self.assertEqual(client.api_base_url, kept)


DEFAULT_URL = authforge.DEFAULT_API_BASE_URL


class ValidateLicenseTests(unittest.TestCase):
    def test_validate_license_success_no_heartbeat(self) -> None:
        vectors = _load_test_vectors()
        success_case = next(
            case for case in vectors["cases"] if case["id"] == "validate_success"
        )
        nonce = "nonce-validate-001"
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(
            {
                "status": "ok",
                "payload": success_case["payload"],
                "signature": success_case["signature"],
                "keyId": "signing-key-1",
            },
            separators=(",", ":"),
        ).encode("utf-8")

        urlopen_cm = MagicMock()
        urlopen_cm.__enter__.return_value = mock_resp
        urlopen_cm.__exit__.return_value = None

        with (
            patch("authforge.urllib.request.urlopen", return_value=urlopen_cm),
            patch.object(AuthForgeClient, "_generate_nonce", return_value=nonce),
        ):
            client = AuthForgeClient(
                "app-id",
                "app-secret",
                vectors["publicKey"],
                heartbeat_interval=86400,
            )
            result = client.validate_license("license-key")

        self.assertTrue(result["valid"])
        self.assertFalse(client._heartbeat_started)
        self.assertFalse(client.is_authenticated())
        self.assertEqual(result["session_token"], "session.validate.token")
        self.assertEqual(result["app_variables"], {"tier": "pro"})

    def test_validate_license_failure_no_heartbeat(self) -> None:
        vectors = _load_test_vectors()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(
            {"status": "invalid_key", "error": "invalid_key"},
            separators=(",", ":"),
        ).encode("utf-8")

        urlopen_cm = MagicMock()
        urlopen_cm.__enter__.return_value = mock_resp
        urlopen_cm.__exit__.return_value = None

        with patch("authforge.urllib.request.urlopen", return_value=urlopen_cm):
            client = AuthForgeClient(
                "app-id",
                "app-secret",
                vectors["publicKey"],
                heartbeat_interval=86400,
            )
            result = client.validate_license("bad")

        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "invalid_key")
        self.assertFalse(client._heartbeat_started)


class LoginFlowTests(unittest.TestCase):
    def test_login_parses_and_stores_signed_payload(self) -> None:
        vectors = _load_test_vectors()
        success_case = next(case for case in vectors["cases"] if case["id"] == "validate_success")
        payload = json.loads(base64.b64decode(success_case["payload"]).decode("utf-8"))

        nonce = "nonce-validate-001"
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(
            {
                "status": "ok",
                "payload": success_case["payload"],
                "signature": success_case["signature"],
                "keyId": "signing-key-1",
            },
            separators=(",", ":"),
        ).encode("utf-8")

        urlopen_cm = MagicMock()
        urlopen_cm.__enter__.return_value = mock_resp
        urlopen_cm.__exit__.return_value = None

        with (
            patch("authforge.urllib.request.urlopen", return_value=urlopen_cm),
            patch.object(AuthForgeClient, "_generate_nonce", return_value=nonce),
        ):
            client = AuthForgeClient(
                "app-id",
                "app-secret",
                vectors["publicKey"],
                heartbeat_interval=86400,
            )
            self.assertTrue(client.login("license-key"))

        self.assertTrue(client.is_authenticated())
        self.assertEqual(client._key_id, "signing-key-1")
        self.assertEqual(client._last_nonce, nonce)
        self.assertIsNotNone(client.get_session_data())
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})
        self.assertEqual(client.get_license_variables(), {"region": "us-east-1"})
        self.assertEqual(payload["nonce"], nonce)

        # Grace period check: re-verifies the stored signed session locally
        # and must not touch the network before the session TTL expires.
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=AssertionError("grace period check must not use the network"),
        ):
            client._grace_period_check()


def _urlopen_ok(body: dict) -> MagicMock:
    resp = MagicMock()
    resp.status = 200
    resp.read.return_value = json.dumps(body).encode("utf-8")
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = None
    return cm


def _http_error(status: int, raw: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://auth.test/auth/heartbeat", status, "err", {}, io.BytesIO(raw))


def _failed_response(status: int, code: str):
    """urlopen side effect: every call fails with a fresh HTTPError."""
    return _http_error_response(status, json.dumps({"status": "failed", "error": code}).encode("utf-8"))


def _http_error_response(status: int, raw: bytes):
    def side_effect(*_args, **_kwargs):
        raise _http_error(status, raw)

    return side_effect


def _ok_response(raw: bytes):
    """urlopen side effect: every call returns HTTP 200 with ``raw``."""

    def side_effect(*_args, **_kwargs):
        resp = MagicMock()
        resp.status = 200
        resp.read.return_value = raw
        cm = MagicMock()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = None
        return cm

    return side_effect


def _seed_session_clock(client: AuthForgeClient, left: float, lifetime: float = 3600.0) -> None:
    """Make the client's stored online session have ``left`` of its
    ``lifetime`` seconds left, by its own clocks."""
    used = lifetime - left
    client._session_lifetime = lifetime
    client._session_received_wall = client._wall_now() - used
    client._session_received_mono = client._mono_now() - used


def _run_in_thread(target) -> None:
    """Run ``target`` on a worker thread; fail instead of hanging on a deadlock."""
    errors: list = []

    def run() -> None:
        try:
            target()
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(5)
    if worker.is_alive():
        raise AssertionError("heartbeat tick deadlocked")
    if errors:
        raise errors[0]


class HeartbeatFailureTests(unittest.TestCase):
    """Every /auth/heartbeat failure reaches on_failure with its code and
    classification; definitive failures drop the stored session.

    These pin the check-in path itself, so the client runs with
    ``auto_renew=False``; SessionRenewalTests cover what renewal adds."""

    DEFINITIVE = [
        ("revoked", 410),
        ("expired", 410),
        ("hwid_mismatch", 403),
        ("blocked", 403),
        ("app_disabled", 403),
        ("session_expired", 401),
        ("invalid_app", 401),
        ("malformed_request", 400),
    ]
    TRANSIENT = [
        ("rate_limited", 429),
        ("system_error", 500),
        ("server_error", 500),
        ("no_credits", 429),
        ("demo_quota_exceeded", 429),
        ("app_burn_cap_reached", 429),
        ("bad_request", 400),
        ("invalid_key", 401),
        ("some_future_code", 400),
    ]
    NOT_RETRIED_429 = ("no_credits", "demo_quota_exceeded", "app_burn_cap_reached")

    def setUp(self) -> None:
        self.vectors = _load_test_vectors()
        self.sleep = _patch_sdk_sleep(self)
        self._fresh_client()

    def _fresh_client(self) -> None:
        self.sleep.reset_mock()
        self.failures: list = []
        self.client = AuthForgeClient(
            "app-id",
            "app-secret",
            self.vectors["publicKey"],
            heartbeat_interval=600,
            online_heartbeat=True,
            auto_renew=False,
            on_failure=lambda reason, exc: self.failures.append((reason, exc)),
        )
        # The session below is put in place by hand. A real one comes from a
        # login, which is a first use of the HWID: settle it here, so that a
        # machine on the legacy fallback writes its warning now and not into
        # the stderr a test reads.
        self.client.get_hwid()
        validate = next(c for c in self.vectors["cases"] if c["id"] == "validate_success")
        c = self.client
        c._license_key = "license-key"
        c._session_token = "session.validate.token"
        c._session_kind = "online"
        c._session_expires_in = int(time.time()) + 3600
        _seed_session_clock(c, left=3600)
        c._raw_payload_b64 = validate["payload"]
        c._signature = validate["signature"]
        c._session_data = {"tier": "pro"}
        c._authenticated = True

    def _tick(self, urlopen_side_effect) -> bool:
        with patch("authforge.urllib.request.urlopen", side_effect=urlopen_side_effect) as urlopen:
            keep_running = self.client._heartbeat_tick()
        self.urlopen_calls = urlopen.call_count
        return keep_running

    def _only_failure(self) -> authforge.AuthForgeError:
        self.assertEqual(len(self.failures), 1, self.failures)
        reason, exc = self.failures[0]
        self.assertEqual(reason, "heartbeat_failed")
        self.assertIsInstance(exc, authforge.AuthForgeError)
        self.assertIsInstance(exc, ValueError)
        return exc

    def _assert_invalidated(self) -> None:
        self.assertFalse(self.client.is_authenticated())
        self.assertIsNone(self.client.get_session_kind())
        self.assertIsNone(self.client.get_session_data())
        self.assertIsNone(self.client._raw_payload_b64)
        self.assertFalse(self.client._heartbeat_started)
        self.assertTrue(self.client._heartbeat_stop.is_set())
        with self.assertRaises(RuntimeError):
            self.client._grace_period_check()

    def _assert_session_kept(self) -> None:
        self.assertTrue(self.client.is_authenticated())
        self.assertEqual(self.client._session_token, "session.validate.token")
        self.assertFalse(self.client._heartbeat_stop.is_set())

    def _assert_definitive(self, code: str) -> None:
        exc = self._only_failure()
        self.assertEqual(exc.code, code)
        self.assertEqual(str(exc), code)
        self.assertTrue(exc.fatal)
        self.assertFalse(exc.transient)
        self.assertFalse(authforge.is_transient_error(exc))
        self.assertEqual(self.urlopen_calls, 1, "definitive codes are not retried")
        self.sleep.assert_not_called()
        self._assert_invalidated()

    def _assert_transient(self, code: str) -> authforge.AuthForgeError:
        exc = self._only_failure()
        self.assertEqual(exc.code, code)
        self.assertTrue(exc.transient)
        self.assertFalse(exc.fatal)
        self._assert_session_kept()
        return exc

    def test_definitive_codes_from_non_2xx_invalidate_session(self) -> None:
        for code, status in self.DEFINITIVE:
            with self.subTest(code=code, status=status):
                self._fresh_client()
                self.assertFalse(self._tick(_failed_response(status, code)))
                self._assert_definitive(code)

    def test_definitive_codes_in_200_body_invalidate_session(self) -> None:
        for code, _status in self.DEFINITIVE:
            with self.subTest(code=code):
                self._fresh_client()
                body = json.dumps({"status": "failed", "error": code}).encode("utf-8")
                self.assertFalse(self._tick(_ok_response(body)))
                self._assert_definitive(code)

    def test_verdict_status_and_code_are_normalized(self) -> None:
        body = json.dumps({"status": " FAILED ", "error": " Revoked "}).encode("utf-8")
        self.assertFalse(self._tick(_ok_response(body)))
        self._assert_definitive("revoked")

    def test_tampered_signature_is_definitive(self) -> None:
        heartbeat = next(c for c in self.vectors["cases"] if c["id"] == "heartbeat_success")
        forged = json.loads(base64.b64decode(heartbeat["payload"]))
        forged["sessionToken"] = "session.forged.token"
        wrong_key = next(c for c in self.vectors["cases"] if c["id"] == "wrong_app_key")
        cases = [
            ("tampered", base64.b64encode(json.dumps(forged).encode("utf-8")).decode("ascii"),
             heartbeat["signature"], "nonce-heartbeat-001"),
            ("wrong_app_key", wrong_key["payload"], wrong_key["signature"], "nonce-validate-001"),
        ]
        for label, payload, signature, nonce in cases:
            with self.subTest(case=label):
                self._fresh_client()
                body = json.dumps({"status": "ok", "payload": payload, "signature": signature}).encode("utf-8")
                with patch.object(AuthForgeClient, "_generate_nonce", return_value=nonce):
                    self.assertFalse(self._tick(_ok_response(body)))
                self._assert_definitive("signature_mismatch")

    def test_transient_codes_keep_session_and_loop(self) -> None:
        for code, status in self.TRANSIENT:
            for label, side_effect in (
                ("non-2xx", _failed_response(status, code)),
                ("200 body", _ok_response(json.dumps({"status": "failed", "error": code}).encode("utf-8"))),
            ):
                with self.subTest(code=code, response=label):
                    self._fresh_client()
                    self.assertTrue(self._tick(side_effect))
                    exc = self._assert_transient(code)
                    self.assertEqual(str(exc), code)

    def test_rate_limited_is_retried_before_reporting(self) -> None:
        self.assertTrue(self._tick(_failed_response(429, "rate_limited")))
        self.assertEqual(self.urlopen_calls, 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])
        self._assert_transient("rate_limited")

    def test_bare_429_is_retried_as_rate_limit(self) -> None:
        self.assertTrue(self._tick(_http_error_response(429, b'{"status":"failed"}')))
        self.assertEqual(self.urlopen_calls, 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])
        self._assert_transient("unexpected_response")

    def test_credit_429s_are_not_retried(self) -> None:
        for code in self.NOT_RETRIED_429:
            with self.subTest(code=code):
                self._fresh_client()
                self.assertTrue(self._tick(_failed_response(429, code)))
                self.assertEqual(self.urlopen_calls, 1)
                self.sleep.assert_not_called()
                self._assert_transient(code)

    def test_non_json_error_responses_are_transient(self) -> None:
        for status in (403, 500, 502):
            with self.subTest(status=status):
                self._fresh_client()
                self.assertTrue(self._tick(_http_error_response(status, b"<html>error</html>")))
                self.assertEqual(self.urlopen_calls, 1)
                self._assert_transient(f"http_error_{status}")

    def test_unparseable_200_bodies_are_transient(self) -> None:
        cases = [
            (b"", "invalid_json_response"),
            (b"<html>ok</html>", "invalid_json_response"),
            (b'["failed","revoked"]', "response_not_json_object"),
            (b'"revoked"', "response_not_json_object"),
        ]
        for raw, code in cases:
            with self.subTest(raw=raw):
                self._fresh_client()
                self.assertTrue(self._tick(_ok_response(raw)))
                self._assert_transient(code)

    def test_malformed_failure_bodies_are_unexpected_response(self) -> None:
        bodies = [
            {"error": "revoked"},
            {"status": "revoked"},
            {"status": "failed"},
            {"status": "failed", "error": ""},
            {"status": "failed", "error": 7},
            {"status": "denied", "error": "revoked"},
        ]
        for body in bodies:
            for label, side_effect in (
                ("200", _ok_response(json.dumps(body).encode("utf-8"))),
                ("403", _http_error_response(403, json.dumps(body).encode("utf-8"))),
            ):
                with self.subTest(body=body, response=label):
                    self._fresh_client()
                    self.assertTrue(self._tick(side_effect))
                    exc = self._assert_transient("unexpected_response")
                    self.assertIn(f"status={body.get('status')!r}", str(exc))
                    self.assertIn(f"error={body.get('error')!r}", str(exc))

    def test_network_error_is_transient_and_reported_once(self) -> None:
        self.assertTrue(self._tick(urllib.error.URLError("connection refused")))
        self.assertEqual(self.urlopen_calls, 2)
        exc = self._assert_transient("network_error")
        self.assertTrue(str(exc).startswith("url_error: "))

    def test_timeout_is_transient_and_reported_once(self) -> None:
        self.assertTrue(self._tick(socket.timeout("timed out")))
        self.assertEqual(self.urlopen_calls, 2)
        self._assert_transient("timeout")

    def test_transient_failure_after_session_ttl_becomes_fatal(self) -> None:
        for cause, side_effect in (
            ("network_error", urllib.error.URLError("offline")),
            ("no_credits", _failed_response(429, "no_credits")),
            ("unexpected_response", _ok_response(b'{"status":"revoked"}')),
        ):
            with self.subTest(cause=cause):
                self._fresh_client()
                _seed_session_clock(self.client, left=-1)
                self.assertFalse(self._tick(side_effect))
                exc = self._only_failure()
                self.assertEqual(exc.code, "session_expired")
                self.assertTrue(exc.fatal)
                self.assertEqual(exc.__cause__.code, cause)
                self._assert_invalidated()

    def test_success_after_transient_failure_refreshes_session(self) -> None:
        heartbeat = next(c for c in self.vectors["cases"] if c["id"] == "heartbeat_success")
        with patch.object(AuthForgeClient, "_generate_nonce", return_value="nonce-heartbeat-001"):
            self.assertTrue(self._tick(urllib.error.URLError("offline")))
            self.assertTrue(
                self._tick(
                    [_urlopen_ok({"status": "ok", "payload": heartbeat["payload"], "signature": heartbeat["signature"]})]
                )
            )
        self.assertEqual(len(self.failures), 1)
        self.assertTrue(self.client.is_authenticated())
        self.assertEqual(self.client._session_token, "session.heartbeat.token")

    def test_session_is_dropped_before_on_failure_runs(self) -> None:
        seen = MagicMock()
        self.client.on_failure = lambda reason, exc: seen(self.client.is_authenticated())
        self._tick(_failed_response(410, "revoked"))
        seen.assert_called_once_with(False)

    def test_grace_period_expiry_invalidates_session(self) -> None:
        self.client.online_heartbeat = False
        _seed_session_clock(self.client, left=-1)
        self.assertFalse(self._tick(AssertionError("grace period must not use the network")))
        exc = self._only_failure()
        self.assertEqual(exc.code, "session_expired")
        self.assertTrue(exc.fatal)
        self._assert_invalidated()

    def test_without_on_failure_transient_failure_warns_and_keeps_checking_in(self) -> None:
        for code, side_effect in (
            ("network_error", urllib.error.URLError("offline")),
            ("system_error", _failed_response(500, "system_error")),
        ):
            with self.subTest(code=code):
                self._fresh_client()
                self.client.on_failure = None
                stderr = io.StringIO()
                with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
                    self.assertTrue(self._tick(side_effect))
                exit_mock.assert_not_called()
                self.assertEqual(
                    stderr.getvalue(),
                    f"AuthForge: background check failed ({code}); retrying next interval\n",
                )
                self._assert_session_kept()

    def test_without_on_failure_transient_warning_tolerates_missing_stderr(self) -> None:
        self.client.on_failure = None
        with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", None):
            self.assertTrue(self._tick(urllib.error.URLError("offline")))
        exit_mock.assert_not_called()
        self._assert_session_kept()

    def test_without_on_failure_definitive_failure_ends_the_session_and_says_so(self) -> None:
        for label, expired, side_effect, code in (
            ("revoked", False, _failed_response(410, "revoked"), "revoked"),
            ("ttl-promoted session_expired", True, urllib.error.URLError("offline"), "session_expired"),
        ):
            with self.subTest(case=label):
                self._fresh_client()
                self.client.on_failure = None
                if expired:
                    _seed_session_clock(self.client, left=-1)
                stderr = io.StringIO()
                with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
                    self.assertFalse(self._tick(side_effect))
                exit_mock.assert_not_called()
                self.assertEqual(stderr.getvalue(), f"AuthForge: session ended ({code})\n")
                self._assert_invalidated()
                last = self.client.get_last_failure()
                self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", code))

    def test_exit_on_failure_restores_the_exit_without_on_failure(self) -> None:
        for label, expired, side_effect in (
            ("revoked", False, _failed_response(410, "revoked")),
            ("ttl-promoted session_expired", True, urllib.error.URLError("offline")),
        ):
            with self.subTest(case=label):
                self._fresh_client()
                self.client.on_failure = None
                self.client.exit_on_failure = True
                if expired:
                    _seed_session_clock(self.client, left=-1)
                stderr = io.StringIO()
                with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
                    self.assertFalse(self._tick(side_effect))
                exit_mock.assert_called_once_with(1)
                self.assertEqual(stderr.getvalue(), "")
                self._assert_invalidated()

    def test_exit_on_failure_keeps_transient_failures_running(self) -> None:
        self.client.on_failure = None
        self.client.exit_on_failure = True
        stderr = io.StringIO()
        with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
            self.assertTrue(self._tick(_failed_response(500, "system_error")))
        exit_mock.assert_not_called()
        self._assert_session_kept()

    def test_an_on_failure_that_raises_is_swallowed_unless_exit_on_failure(self) -> None:
        def raising(_reason, _exc):
            raise RuntimeError("callback bug")

        for exit_on_failure in (False, True):
            with self.subTest(exit_on_failure=exit_on_failure):
                self._fresh_client()
                self.client.on_failure = raising
                self.client.exit_on_failure = exit_on_failure
                with patch("authforge.os._exit") as exit_mock:
                    self.assertFalse(self._tick(_failed_response(410, "revoked")))
                    with patch("authforge.urllib.request.urlopen", side_effect=_failed_response(401, "invalid_key")):
                        self.assertFalse(self.client.login("license-key"))
                if exit_on_failure:
                    self.assertEqual(exit_mock.call_count, 2)
                else:
                    exit_mock.assert_not_called()
                self.assertEqual(self.client.get_last_failure()["code"], "invalid_key")

    def test_without_on_failure_login_failure_returns_false_and_records_why(self) -> None:
        self.client.on_failure = None
        stderr = io.StringIO()
        with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
            with patch("authforge.urllib.request.urlopen", side_effect=_failed_response(401, "invalid_key")):
                self.assertFalse(self.client.login("license-key"))
        exit_mock.assert_not_called()
        self.assertEqual(stderr.getvalue(), "")
        last = self.client.get_last_failure()
        self.assertEqual(last["reason"], "login_failed")
        self.assertEqual(last["code"], "invalid_key")
        self.assertIsInstance(last["error"], authforge.AuthForgeError)

    def test_exit_on_failure_restores_the_exit_on_a_failed_login(self) -> None:
        self.client.on_failure = None
        self.client.exit_on_failure = True
        with patch("authforge.os._exit") as exit_mock:
            with patch("authforge.urllib.request.urlopen", side_effect=_failed_response(401, "invalid_key")):
                self.assertFalse(self.client.login("license-key"))
        exit_mock.assert_called_once_with(1)

    def test_last_failure_is_recorded_with_a_callback_and_cleared_by_a_login(self) -> None:
        self.assertIsNone(self.client.get_last_failure())
        self._tick(_failed_response(500, "system_error"))
        last = self.client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", "system_error"))
        self.assertIs(last["error"], self.failures[0][1])
        # logout() keeps it; a successful login() clears it.
        self.client.logout()
        self.assertEqual(self.client.get_last_failure()["code"], "system_error")
        validate = next(c for c in self.vectors["cases"] if c["id"] == "validate_success")
        with patch.object(AuthForgeClient, "_generate_nonce", return_value="nonce-validate-001"):
            with patch(
                "authforge.urllib.request.urlopen",
                side_effect=_ok_response(
                    json.dumps(
                        {"status": "ok", "payload": validate["payload"], "signature": validate["signature"]}
                    ).encode("utf-8")
                ),
            ):
                self.assertTrue(self.client.login("license-key"))
        self.client.logout()
        self.assertIsNone(self.client.get_last_failure())

    def test_login_network_failure_is_reported_once(self) -> None:
        for code, side_effect in (
            ("network_error", urllib.error.URLError("connection refused")),
            ("timeout", socket.timeout("timed out")),
        ):
            with self.subTest(code=code):
                self._fresh_client()
                with patch("authforge.urllib.request.urlopen", side_effect=side_effect) as urlopen:
                    self.assertFalse(self.client.login("license-key"))
                self.assertEqual(urlopen.call_count, 2)
                self.assertEqual(len(self.failures), 1, self.failures)
                reason, exc = self.failures[0]
                self.assertEqual(reason, "login_failed")
                self.assertIsInstance(exc, authforge.AuthForgeError)
                self.assertEqual(exc.code, code)

    def test_without_on_failure_login_network_failure_never_exits(self) -> None:
        self.client.on_failure = None
        with patch("authforge.os._exit") as exit_mock:
            with patch("authforge.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
                self.assertFalse(self.client.login("license-key"))
        exit_mock.assert_not_called()
        self.assertEqual(self.client.get_last_failure()["code"], "network_error")

    def test_exit_on_failure_login_network_failure_exits_once(self) -> None:
        self.client.on_failure = None
        self.client.exit_on_failure = True
        with patch("authforge.os._exit") as exit_mock:
            with patch("authforge.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
                self.assertFalse(self.client.login("license-key"))
        exit_mock.assert_called_once_with(1)

    def test_self_ban_network_failure_raises_without_on_failure(self) -> None:
        for mode in ("session", "license"):
            for code, side_effect in (
                ("network_error", urllib.error.URLError("connection refused")),
                ("timeout", socket.timeout("timed out")),
            ):
                with self.subTest(mode=mode, code=code):
                    self._fresh_client()
                    if mode == "license":
                        self.client._session_token = None
                    with patch("authforge.os._exit") as exit_mock:
                        with patch("authforge.urllib.request.urlopen", side_effect=side_effect) as urlopen:
                            with self.assertRaises(authforge.AuthForgeError) as ctx:
                                self.client.self_ban()
                    self.assertEqual(urlopen.call_count, 2)
                    self.assertEqual(ctx.exception.code, code)
                    self.assertEqual(self.failures, [])
                    exit_mock.assert_not_called()

    def test_without_on_failure_self_ban_network_failure_never_exits(self) -> None:
        for mode in ("session", "license"):
            with self.subTest(mode=mode):
                self._fresh_client()
                self.client.on_failure = None
                if mode == "license":
                    self.client._session_token = None
                with patch("authforge.os._exit") as exit_mock:
                    with patch("authforge.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
                        with self.assertRaises(authforge.AuthForgeError) as ctx:
                            self.client.self_ban()
                self.assertEqual(ctx.exception.code, "network_error")
                exit_mock.assert_not_called()

    def test_is_transient_error_classification(self) -> None:
        definitive = {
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
            "offline_file_rejected",
            "hwid_override_required",
        }
        self.assertEqual(authforge.DEFINITIVE_ERROR_CODES, definitive)
        self.assertEqual(authforge.TRANSIENT_ERROR_CODES & definitive, frozenset())
        for code in definitive:
            self.assertFalse(authforge.is_transient_error(code), code)
            self.assertTrue(authforge.AuthForgeError(code).fatal, code)
        for code in (
            *authforge.TRANSIENT_ERROR_CODES,
            "server_error",
            "http_error_400",
            "http_error_403",
            "http_error_404",
            "http_error_429",
            "http_error_503",
            "some_future_code",
            "",
            None,
        ):
            self.assertTrue(authforge.is_transient_error(code), code)
        self.assertFalse(authforge.is_transient_error(authforge.AuthForgeError("revoked")))
        self.assertTrue(authforge.is_transient_error(authforge.AuthForgeError("no_credits")))
        self.assertTrue(authforge.is_transient_error(RuntimeError("revoked")))

    def test_on_failure_can_logout_and_query_state_without_deadlock(self) -> None:
        for label, side_effect, fatal in (
            ("transient", _failed_response(500, "system_error"), False),
            ("fatal", _failed_response(410, "revoked"), True),
        ):
            with self.subTest(failure=label):
                self._fresh_client()
                seen: list = []

                def on_failure(reason, exc):
                    seen.append(("before", self.client.is_authenticated()))
                    self.client.logout()
                    seen.append(("after", self.client.is_authenticated()))

                self.client.on_failure = on_failure
                _run_in_thread(lambda: self._tick(side_effect))
                self.assertEqual(seen, [("before", not fatal), ("after", False)])
                self._assert_invalidated()

    def test_logout_during_in_flight_heartbeat_stays_logged_out(self) -> None:
        heartbeat = next(c for c in self.vectors["cases"] if c["id"] == "heartbeat_success")
        success = _ok_response(
            json.dumps(
                {"status": "ok", "payload": heartbeat["payload"], "signature": heartbeat["signature"]}
            ).encode("utf-8")
        )
        for label, response in (("success", success), ("revoked", _failed_response(410, "revoked"))):
            with self.subTest(response=label):
                self._fresh_client()
                entered = threading.Event()
                release = threading.Event()

                def blocking_urlopen(*args, **kwargs):
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("heartbeat was never released")
                    return response(*args, **kwargs)

                results: list = []

                def tick() -> None:
                    with patch.object(AuthForgeClient, "_generate_nonce", return_value="nonce-heartbeat-001"):
                        results.append(self._tick(blocking_urlopen))

                worker = threading.Thread(target=tick, daemon=True)
                worker.start()
                self.assertTrue(entered.wait(5))
                self.client.logout()
                release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(results), 1)
                self.assertFalse(self.client.is_authenticated())
                self.assertIsNone(self.client._session_token)
                self.assertIsNone(self.client.get_session_kind())
                self.assertEqual(self.failures, [], "a stale tick must not report")

    def test_late_heartbeat_does_not_overwrite_a_new_login(self) -> None:
        heartbeat = next(c for c in self.vectors["cases"] if c["id"] == "heartbeat_success")
        validate = next(c for c in self.vectors["cases"] if c["id"] == "validate_success")
        entered = threading.Event()
        release = threading.Event()
        success = _ok_response(
            json.dumps(
                {"status": "ok", "payload": heartbeat["payload"], "signature": heartbeat["signature"]}
            ).encode("utf-8")
        )

        def blocking_urlopen(*args, **kwargs):
            entered.set()
            release.wait(5)
            return success(*args, **kwargs)

        def tick() -> None:
            with patch.object(AuthForgeClient, "_generate_nonce", return_value="nonce-heartbeat-001"):
                self._tick(blocking_urlopen)

        worker = threading.Thread(target=tick, daemon=True)
        worker.start()
        self.assertTrue(entered.wait(5))
        self.client._apply_signed_response(
            {"status": "ok", "payload": validate["payload"], "signature": validate["signature"]},
            expected_nonce="nonce-validate-001",
            license_key="new-license-key",
            context="validate",
        )
        release.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.client._license_key, "new-license-key")
        self.assertEqual(self.client._session_token, "session.validate.token")

    def test_loop_keeps_checking_in_after_transient_failures(self) -> None:
        self.client.heartbeat_interval = 0

        def on_failure(reason, exc):
            self.failures.append((reason, exc))
            if len(self.failures) == 3:
                self.client.logout()

        self.client.on_failure = on_failure
        with patch("authforge.urllib.request.urlopen", side_effect=_failed_response(503, "system_error")):
            self.client._start_heartbeat_once()
            thread = self.client._heartbeat_thread
            assert thread is not None
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual([exc.code for _reason, exc in self.failures], ["system_error"] * 3)
        self.assertFalse(self.client.is_authenticated())

    def test_loop_stops_after_definitive_failure(self) -> None:
        self.client.heartbeat_interval = 0
        with patch("authforge.urllib.request.urlopen", side_effect=_failed_response(410, "revoked")) as urlopen:
            self.client._start_heartbeat_once()
            thread = self.client._heartbeat_thread
            assert thread is not None
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual([exc.code for _reason, exc in self.failures], ["revoked"])
        self._assert_invalidated()


# ---------------------------------------------------------------------------
# Offline license files (`.authforge`)
# ---------------------------------------------------------------------------


def _load_offline_vectors() -> dict:
    path = Path(__file__).resolve().parent / "offline_license_vectors.json"
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class OfflineLicenseFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = _load_offline_vectors()
        cls.by_name = {c["name"]: c for c in cls.vectors["cases"]}
        cls.good = cls.by_name["good_bound"]
        # Client-level tests run against the wall clock: use the lifetime vector
        # (expiresAt null) so they never turn into "expired" in 2027.
        cls.lifetime = cls.by_name["good_lifetime"]

    def _make_client(self, **overrides) -> tuple[AuthForgeClient, list]:
        failures: list = []
        kwargs = dict(
            app_id=self.good["appId"],
            app_secret=None,
            public_key=self.good["publicKey"],
            hwid_override=self.good["hwid"],
            on_failure=lambda reason, exc: failures.append((reason, str(exc) if exc else None)),
        )
        kwargs.update(overrides)
        return AuthForgeClient(**kwargs), failures

    def test_every_vector_case_matches(self) -> None:
        self.assertGreaterEqual(len(self.vectors["cases"]), 15)
        for case in self.vectors["cases"]:
            with self.subTest(case=case["name"]):
                result = verify_license_file(
                    case["file"],
                    case["appId"],
                    case["publicKey"],
                    case["hwid"],
                    now=_iso(case["now"]),
                )
                got = "ok" if result["ok"] else result["error"]
                self.assertEqual(got, case["expect"])
                if result["ok"] and "payload" in case:
                    self.assertEqual(result["license"]["payload"], case["payload"])
                    self.assertEqual(result["payload_base64"], case["payloadBase64"])
                    self.assertEqual(result["signature_base64"], case["signatureBase64"])
                if "expectUpdatesUntil" in case:
                    self.assertTrue(result["ok"])
                    if case["expectUpdatesUntil"] is None:
                        self.assertNotIn("updates_until", result["license"])
                    else:
                        self.assertEqual(result["license"]["updates_until"], case["expectUpdatesUntil"])
        # The update-window cases are there, so the checks above ran.
        self.assertEqual(sum(1 for c in self.vectors["cases"] if "expectUpdatesUntil" in c), 5)

    def test_offline_session_reports_the_files_update_window_also_one_that_has_ended(self) -> None:
        for name in (
            "good_updates_until",
            "good_updates_until_ended",
            "good_updates_until_not_a_string",
            "good_bound",
        ):
            with self.subTest(case=name):
                case = self.by_name[name]
                wanted = case["expectUpdatesUntil"]
                now = _iso(case["now"]).timestamp()
                client, failures = self._make_client()
                # The vector's clock, so the test does not stop working when
                # the file expires.
                client._wall_clock = lambda now=now: now
                self.assertIsNone(client.get_updates_until())

                self.assertTrue(client.verify_license_file(case["file"], now=_iso(case["now"]))["ok"])
                # Verifying a file starts no session.
                self.assertIsNone(client.get_updates_until())

                with patch("authforge.time.time", return_value=now), patch(
                    "authforge.urllib.request.urlopen",
                    side_effect=AssertionError("offline files must not use the network"),
                ):
                    self.assertTrue(client.login_from_file(case["file"]))
                    self.assertEqual(failures, [])
                    self.assertTrue(client.is_authenticated())
                self.assertEqual(client.get_updates_until(), wanted)
                offline = client.get_offline_license()
                assert offline is not None
                if wanted is None:
                    self.assertNotIn("updates_until", offline)
                else:
                    self.assertEqual(offline["updates_until"], wanted)

                client.logout()
                self.assertIsNone(client.get_updates_until())

    def test_parse_recovers_canonical_signed_string(self) -> None:
        parsed = parse_license_file(self.good["file"])
        assert parsed is not None
        self.assertEqual(parsed["payload_base64"], self.good["payloadBase64"])
        self.assertEqual(parsed["signature_base64"], self.good["signatureBase64"])
        self.assertEqual(parsed["headers"]["Version"], "1")
        self.assertEqual(parsed["headers"]["App-Id"], self.good["appId"])
        self.assertIsNone(parse_license_file("nope"))

    def test_good_file_exposes_entitlements(self) -> None:
        result = verify_license_file(
            self.good["file"], self.good["appId"], self.good["publicKey"], self.good["hwid"],
            now=_iso(self.good["now"]),
        )
        assert result["ok"]
        lic = result["license"]
        self.assertEqual(lic["license_key"], "TEST-KEY0-0000-0000")
        self.assertEqual(lic["key_id"], "kid-test-0001")
        self.assertEqual(lic["hwid_policy"], {"mode": "bound", "hwids": ["testhwid", "second-machine"]})
        self.assertEqual(lic["license_variables"], {"tier": "pro", "seats": 3, "beta": True})
        self.assertEqual(lic["app_variables"], {"theme": "dark"})
        self.assertEqual(lic["label"], "Vector license")

    def test_login_from_file_is_offline_and_starts_no_heartbeat(self) -> None:
        client, failures = self._make_client()
        self.assertEqual(client.get_hwid(), self.good["hwid"])
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=AssertionError("offline files must not use the network"),
        ):
            self.assertTrue(client.login_from_file(self.lifetime["file"]))
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_session_kind(), "offline")
        # No token sentinel: an offline session has no server session at all.
        self.assertIsNone(client._session_token)
        self.assertFalse(client._heartbeat_started)
        self.assertIsNone(client._heartbeat_thread)
        self.assertEqual(client.get_license_variables(), {"tier": "pro", "seats": 3, "beta": True})
        self.assertEqual(client.get_app_variables(), {"theme": "dark"})
        self.assertEqual(client.get_session_data()["licenseKey"], "TEST-KEY0-0000-0000")
        offline = client.get_offline_license()
        assert offline is not None
        self.assertEqual(offline["jti"], "00000000-0000-4000-8000-000000000003")
        self.assertIsNone(offline["expires_at"])
        self.assertEqual(failures, [])

        client.logout()
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        self.assertIsNone(client.get_offline_license())

    def test_login_from_file_does_not_need_app_secret(self) -> None:
        client, failures = self._make_client(app_secret="")
        self.assertEqual(client.app_secret, "")
        self.assertTrue(client.login_from_file(self.lifetime["file"]))
        self.assertTrue(client.is_authenticated())
        self.assertEqual(failures, [])

    def test_a_client_without_app_secret_logs_in_from_a_file_and_an_online_login_sends_no_secret(self) -> None:
        for secret in (None, ""):
            with self.subTest(secret=secret):
                client, failures = self._make_client(app_secret=secret)
                self.assertEqual(client.app_secret, "")
                self.assertTrue(client.login_from_file(self.lifetime["file"]))
                client.logout()
                posts: list = []

                def fake_post(path, body, **_kwargs):
                    posts.append((path, dict(body)))
                    return {"status": "failed", "error": "invalid_key"}

                with patch.object(client, "_post_json", side_effect=fake_post):
                    self.assertFalse(client.login("XXXX-XXXX-XXXX-XXXX"))
                self.assertEqual(client.get_last_failure()["code"], "invalid_key")
                self.assertEqual(failures, [("login_failed", "invalid_key")])
                self.assertEqual(len(posts), 1)
                self.assertEqual(posts[0][0], "/auth/validate")
                self.assertEqual(sorted(posts[0][1]), ["appId", "hwid", "hwidSource", "licenseKey", "nonce"])
                self.assertFalse(client.is_authenticated())

    def test_offline_self_ban_is_local_error_and_never_posts(self) -> None:
        # Closed port: any accidental network call fails loudly instead of hanging.
        client, _ = self._make_client(
            api_base_url="http://127.0.0.1:9",
            # Explicit-license SelfBan is an online API; this test covers that
            # dual-mode path. Offline-only clients omit the secret entirely.
            app_secret="online-selfban",
        )
        self.assertTrue(client.login_from_file(self.lifetime["file"]))
        posts: list = []

        def fake_post(path, body, **_kwargs):
            posts.append((path, body))
            return {"status": "ok"}

        with patch.object(client, "_post_json", side_effect=fake_post):
            with self.assertRaises(ValueError) as ctx:
                client.self_ban()
            self.assertEqual(str(ctx.exception), "offline_session")
            with self.assertRaises(ValueError) as ctx:
                client.self_ban(revoke_license=False, blacklist_hwid=False)
            self.assertEqual(str(ctx.exception), "offline_session")
            self.assertEqual(posts, [])
            # Still authenticated offline afterwards; nothing was torn down.
            self.assertTrue(client.is_authenticated())

            # An explicit license_key is a request about a different credential
            # and legitimately takes the pre-session path with a fresh nonce.
            client.self_ban(license_key="OTHER-KEY0-0000-0000")
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][0], "/auth/selfban")
        self.assertEqual(posts[0][1]["licenseKey"], "OTHER-KEY0-0000-0000")
        self.assertFalse(posts[0][1]["revokeLicense"])
        self.assertTrue(posts[0][1]["nonce"])
        self.assertNotIn("sessionToken", posts[0][1])

    def test_offline_heartbeat_entry_points_are_no_ops(self) -> None:
        client, failures = self._make_client(online_heartbeat=True)
        self.assertTrue(client.login_from_file(self.lifetime["file"]))
        # Make the loop's wait return immediately so the offline guard is what ends it.
        client.heartbeat_interval = 0
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=AssertionError("offline files must not use the network"),
        ):
            # Even if something calls the internal entry points, an offline
            # session never starts a thread, never checks in and never runs
            # the grace check.
            client._start_heartbeat_once()
            self.assertFalse(client._heartbeat_started)
            self.assertIsNone(client._heartbeat_thread)
            client._heartbeat_loop()
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_session_kind(), "offline")
        self.assertEqual(failures, [])

    def test_unsupported_version_bool_vector_is_rejected(self) -> None:
        case = self.by_name["unsupported_version_bool"]
        result = verify_license_file(case["file"], case["appId"], case["publicKey"], case["hwid"], now=_iso(case["now"]))
        self.assertEqual(result, {"ok": False, "error": "unsupported_version"})

    def test_login_from_file_rejects_via_on_failure(self) -> None:
        cases = [
            ({}, self.by_name["bad_signature_tampered_body"]["file"], "bad_signature"),
            ({"public_key": self.vectors["keys"]["wrongPublicKey"]}, self.lifetime["file"], "bad_signature"),
            ({}, self.by_name["expired"]["file"], "expired"),
            ({"hwid_override": "otherhwid"}, self.lifetime["file"], "hwid_mismatch"),
            ({"app_id": "other-app"}, self.lifetime["file"], "wrong_app"),
            ({}, self.by_name["unsupported_version"]["file"], "unsupported_version"),
        ]
        for overrides, file_text, expected in cases:
            with self.subTest(expected=expected):
                client, failures = self._make_client(**overrides)
                self.assertFalse(client.login_from_file(file_text))
                self.assertEqual(failures, [("offline_login_failed", expected)])
                self.assertFalse(client.is_authenticated())

    def test_login_from_file_unreadable_input_never_exits(self) -> None:
        client, failures = self._make_client(exit_on_failure=True)
        with patch("authforge.os._exit", side_effect=AssertionError("must not exit")):
            self.assertFalse(client.login_from_file("garbage-not-a-path"))
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0][0], "offline_login_failed")

    def test_login_from_file_failures_are_recorded_without_a_callback(self) -> None:
        client, _ = self._make_client(on_failure=None)
        self.assertFalse(client.login_from_file(self.by_name["bad_signature_tampered_body"]["file"]))
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("offline_login_failed", "bad_signature"))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(client.login_from_file(str(Path(tmp) / "missing.authforge")))
        self.assertEqual(client.get_last_failure()["code"], "read_error")
        self.assertIsInstance(client.get_last_failure()["error"], OSError)
        self.assertTrue(client.login_from_file(self.lifetime["file"]))
        self.assertIsNone(client.get_last_failure())

    def test_login_from_file_reads_from_disk_and_verify_is_side_effect_free(self) -> None:
        client, _ = self._make_client()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "license.authforge"
            path.write_text(self.lifetime["file"], encoding="utf-8")
            checked = client.verify_license_file(str(path))
            self.assertTrue(checked["ok"])
            self.assertFalse(client.is_authenticated())
            self.assertTrue(client.login_from_file(str(path)))
            self.assertTrue(client.is_authenticated())


class ActivationRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        path = Path(__file__).resolve().parent / "activation_request_vectors.json"
        with path.open(encoding="utf-8") as handle:
            cls.vectors = json.load(handle)

    def test_create_activation_request_matches_vectors(self) -> None:
        dummy_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        for case in self.vectors["cases"]:
            inputs = case.get("inputs")
            if not inputs:
                continue
            with self.subTest(case=case["name"]):
                client = AuthForgeClient(
                    app_id=inputs["appId"],
                    app_secret=None,
                    public_key=dummy_key,
                    hwid_override=inputs["hwid"],
                )
                got = client.create_activation_request(
                    created_at=inputs["createdAt"],
                    omit_os="os" not in inputs,
                    omit_sdk="sdk" not in inputs,
                    include_machine_name=bool(inputs.get("machineName")),
                    machine_name=inputs.get("machineName"),
                    os=inputs.get("os"),
                    sdk=inputs.get("sdk"),
                    license_key=inputs.get("licenseKey") or "",
                )
                self.assertEqual(got, case["file"])
                self.assertEqual(
                    format_activation_request(
                        app_id=inputs["appId"],
                        hwid=inputs["hwid"],
                        created_at=inputs["createdAt"],
                        machine_name=inputs.get("machineName"),
                        os=inputs.get("os"),
                        sdk=inputs.get("sdk"),
                        license_key=inputs.get("licenseKey"),
                    ),
                    case["file"],
                )

    def test_works_without_app_secret_before_login(self) -> None:
        client = AuthForgeClient(
            app_id="test-app",
            app_secret=None,
            public_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            hwid_override="testhwid",
        )
        text = client.create_activation_request(
            created_at="2026-09-11T12:00:00.000Z",
            omit_os=True,
            omit_sdk=True,
        )
        self.assertIn("BEGIN AUTHFORGE ACTIVATION REQUEST", text)
        self.assertNotIn("BEGIN AUTHFORGE LICENSE", text)
        self.assertNotIn("machineName", text)

    def test_sdk_tag_matches_pyproject_version(self) -> None:
        text = (Path(__file__).resolve().parent / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'(?m)^version = "([^"]+)"', text)
        self.assertIsNotNone(match)
        self.assertEqual(authforge._SDK_TAG, f"python/{match.group(1)}")

    def test_write_activation_request(self) -> None:
        client = AuthForgeClient(
            app_id="test-app",
            app_secret=None,
            public_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            hwid_override="testhwid",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "machine.authforge-request"
            client.write_activation_request(
                str(path),
                created_at="2026-09-11T12:00:00.000Z",
                omit_os=True,
                omit_sdk=True,
            )
            self.assertEqual(
                path.read_text(encoding="utf-8"),
                client.create_activation_request(
                    created_at="2026-09-11T12:00:00.000Z",
                    omit_os=True,
                    omit_sdk=True,
                ),
            )



def _load_self_serve_vectors() -> dict:
    path = Path(__file__).resolve().parent / "self_serve_activation_vectors.json"
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


class SelfServeActivationTests(unittest.TestCase):
    """activate_offline() against the shared self_serve_activation_vectors.json."""

    BASE_URL = "https://auth.test"

    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = _load_self_serve_vectors()
        cls.config = cls.vectors["config"]
        cls.by_name = {c["name"]: c for c in cls.vectors["cases"]}

    def setUp(self) -> None:
        # rate_limited retries sleep 2s + 5s in production; make them instant.
        self.sleep = _patch_sdk_sleep(self)
        exit_patch = patch("authforge.os._exit", side_effect=AssertionError("os._exit must never be called"))
        self.exit = exit_patch.start()
        self.addCleanup(exit_patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def _make_client(self, **overrides) -> tuple[AuthForgeClient, list]:
        failures: list = []
        kwargs = dict(
            app_id=self.config["appId"],
            app_secret=self.config["appSecret"],
            public_key=self.config["publicKey"],
            hwid_override=self.config["hwid"],
            api_base_url=self.BASE_URL,
            on_failure=lambda reason, exc: failures.append((reason, exc)),
        )
        kwargs.update(overrides)
        return AuthForgeClient(**kwargs), failures

    @staticmethod
    def _server(status: int, body: dict, requests: list):
        """urlopen side effect answering every call with ``status``/``body``."""
        raw = json.dumps(body).encode("utf-8")

        def side_effect(request, *_args, **_kwargs):
            requests.append(request)
            if status >= 400:
                raise urllib.error.HTTPError(request.full_url, status, "err", {}, io.BytesIO(raw))
            resp = MagicMock()
            resp.status = status
            resp.read.return_value = raw
            cm = MagicMock()
            cm.__enter__.return_value = resp
            cm.__exit__.return_value = None
            return cm

        return side_effect

    def _activate(self, client: AuthForgeClient, case: dict, path: Path):
        requests: list = []
        response = case["response"]
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=self._server(response["status"], response["body"], requests),
        ):
            try:
                return client.activate_offline(self.config["licenseKey"], path=str(path)), None, requests
            except authforge.AuthForgeError as exc:
                return None, exc, requests

    def _assert_request(self, client: AuthForgeClient, request) -> dict:
        spec = self.vectors["request"]
        self.assertEqual(request.get_method(), spec["method"])
        self.assertEqual(request.full_url, self.BASE_URL + spec["path"])
        self.assertEqual(request.get_header("Content-type"), "application/json")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(sorted(body), sorted(spec["bodyFields"]))
        self.assertEqual(body["hwidSource"], "override")
        self.assertEqual(body["appId"], self.config["appId"])
        self.assertEqual(body["appSecret"], self.config["appSecret"])
        self.assertEqual(body["licenseKey"], self.config["licenseKey"])
        self.assertEqual(body["hwid"], self.config["hwid"])
        self.assertEqual(body["hwid"], client.get_hwid())
        self.assertRegex(body["nonce"], r"^[0-9a-f]{32}$")
        return body

    def _assert_unauthenticated(self, client: AuthForgeClient) -> None:
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        self.assertIsNone(client.get_offline_license())
        self.assertIsNone(client.get_license_variables())
        self.assertFalse(client._heartbeat_started)

    def _assert_no_temp_files(self, directory: Path) -> None:
        if directory.exists():
            self.assertEqual([p.name for p in directory.iterdir() if p.name.endswith(".tmp")], [])

    def test_every_vector_case_matches(self) -> None:
        self.assertGreaterEqual(len(self.vectors["cases"]), 17)
        for case in self.vectors["cases"]:
            expect = case["expect"]
            with self.subTest(case=case["name"]):
                self.sleep.reset_mock()
                client, failures = self._make_client()
                directory = self.tmp / case["name"] / "nested" / "dir"
                path = directory / "license.authforge"
                ok, exc, requests = self._activate(client, case, path)

                self.assertGreaterEqual(len(requests), 1)
                nonces = [self._assert_request(client, r)["nonce"] for r in requests]
                self.assertEqual(len(set(nonces)), len(nonces), "every retry sends a fresh nonce")
                self.assertEqual(failures, [], "activate_offline never reports through on_failure")
                self.exit.assert_not_called()
                self._assert_no_temp_files(directory)

                if expect["outcome"] == "activated":
                    self.assertIsNone(exc)
                    self.assertIs(ok, True)
                    self.assertEqual(len(requests), 1)
                    self.assertTrue(expect["writesFile"])
                    self.assertEqual(path.read_bytes(), expect["fileWritten"].encode("utf-8"))
                    self.assertTrue(client.is_authenticated())
                    self.assertEqual(client.get_session_kind(), expect["sessionKind"])
                    self.assertEqual(client.get_license_variables(), expect["licenseVariables"])
                    self.assertEqual(client.get_app_variables(), expect["appVariables"])
                    offline = client.get_offline_license()
                    assert offline is not None
                    self.assertIs(offline["replay"], expect["replay"])
                    self.assertEqual(offline["license_key"], self.config["licenseKey"])
                    self.assertEqual(offline["jti"], case["response"]["body"]["jti"])
                    self.assertIsNone(offline["expires_at"])
                    self.assertIsNone(client._session_token)
                    self.assertFalse(client._heartbeat_started)
                    self.assertIsNone(client._heartbeat_thread)

                    # The written file is exactly what login_from_file() accepts.
                    reader, reader_failures = self._make_client(app_secret=None)
                    with patch(
                        "authforge.urllib.request.urlopen",
                        side_effect=AssertionError("offline files must not use the network"),
                    ):
                        self.assertTrue(reader.login_from_file(str(path)))
                    self.assertEqual(reader_failures, [])
                    self.assertEqual(reader.get_license_variables(), client.get_license_variables())
                    self.assertEqual(reader.get_session_data(), client.get_session_data())
                else:
                    self.assertIsNone(ok)
                    assert exc is not None
                    self.assertFalse(expect["writesFile"])
                    self.assertEqual(exc.code, expect["errorCode"])
                    self.assertEqual(exc.fatal, expect["fatal"])
                    self.assertEqual(exc.transient, not expect["fatal"])
                    self.assertEqual(authforge.is_transient_error(exc.code), not expect["fatal"])
                    if "detail" in expect:
                        self.assertIn(expect["detail"], str(exc))
                    self.assertFalse(path.exists())
                    self._assert_unauthenticated(client)
                    if expect["errorCode"] == "rate_limited":
                        self.assertEqual(len(requests), 3)
                        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])
                    else:
                        self.assertEqual(len(requests), 1)
                        self.sleep.assert_not_called()

    def test_error_leaves_existing_file_untouched(self) -> None:
        previous = b"previous license bytes\r\nkeep me\n"
        for case in self.vectors["cases"]:
            if case["expect"]["outcome"] != "error":
                continue
            with self.subTest(case=case["name"]):
                path = self.tmp / f"{case['name']}.authforge"
                path.write_bytes(previous)
                client, _ = self._make_client()
                ok, exc, _ = self._activate(client, case, path)
                self.assertIsNone(ok)
                self.assertIsNotNone(exc)
                self.assertEqual(path.read_bytes(), previous)
        self._assert_no_temp_files(self.tmp)

    def test_success_replaces_existing_file(self) -> None:
        case = self.by_name["activated_new_machine"]
        path = self.tmp / "license.authforge"
        path.write_bytes(b"stale")
        client, _ = self._make_client()
        ok, exc, _ = self._activate(client, case, path)
        self.assertIsNone(exc)
        self.assertTrue(ok)
        self.assertEqual(path.read_bytes(), case["expect"]["fileWritten"].encode("utf-8"))
        self._assert_no_temp_files(self.tmp)

    def test_without_path_authenticates_and_writes_nothing(self) -> None:
        case = self.by_name["activated_replay"]
        client, _ = self._make_client()
        requests: list = []
        response = case["response"]
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=self._server(response["status"], response["body"], requests),
        ):
            self.assertTrue(client.activate_offline(self.config["licenseKey"]))
        self.assertEqual(len(requests), 1)
        self.assertEqual(client.get_session_kind(), "offline")
        offline = client.get_offline_license()
        assert offline is not None
        self.assertIs(offline["replay"], True)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_login_from_file_summary_has_no_replay_flag(self) -> None:
        client, _ = self._make_client(app_secret=None)
        self.assertTrue(client.login_from_file(self.by_name["activated_new_machine"]["expect"]["fileWritten"]))
        offline = client.get_offline_license()
        assert offline is not None
        self.assertNotIn("replay", offline)

    def test_without_an_app_secret_the_request_is_sent_without_the_field(self) -> None:
        case = self.by_name["activated_new_machine"]
        spec = self.vectors["request"]
        for label, secret in (("none", None), ("empty", "")):
            with self.subTest(secret=secret):
                client, failures = self._make_client(app_secret=secret)
                path = self.tmp / label / "license.authforge"
                ok, exc, requests = self._activate(client, case, path)
                self.assertIsNone(exc)
                self.assertIs(ok, True)
                self.assertEqual(len(requests), 1)
                self.assertEqual(requests[0].full_url, self.BASE_URL + spec["path"])
                body = json.loads(requests[0].data.decode("utf-8"))
                self.assertEqual(list(body), ["appId", "licenseKey", "hwid", "nonce", "hwidSource"])
                self.assertEqual(sorted(body), sorted(f for f in spec["bodyFields"] if f != "appSecret"))
                self.assertEqual(body["hwidSource"], "override")
                self.assertEqual(body["appId"], self.config["appId"])
                self.assertEqual(body["licenseKey"], self.config["licenseKey"])
                self.assertEqual(body["hwid"], self.config["hwid"])
                self.assertRegex(body["nonce"], r"^[0-9a-f]{32}$")
                self.assertEqual(path.read_bytes(), case["expect"]["fileWritten"].encode("utf-8"))
                self.assertTrue(client.is_authenticated())
                self.assertEqual(client.get_session_kind(), "offline")
                self.assertEqual(failures, [])
                self.exit.assert_not_called()

    def test_app_secret_required_raises_with_the_code_and_what_to_change(self) -> None:
        for secret in (None, ""):
            with self.subTest(secret=secret):
                self.sleep.reset_mock()
                client, failures = self._make_client(app_secret=secret)
                path = self.tmp / "never" / "license.authforge"
                case = {"response": {"status": 401, "body": {"status": "failed", "error": "app_secret_required"}}}
                ok, exc, requests = self._activate(client, case, path)
                self.assertIsNone(ok)
                self.assertIs(type(exc), authforge.AuthForgeError)
                self.assertEqual(exc.code, "app_secret_required")
                self.assertEqual(str(exc), APP_SECRET_REQUIRED_MESSAGE)
                self.assertTrue(exc.fatal)
                self.assertEqual(len(requests), 1, "a definitive answer is not retried")
                self.assertNotIn("appSecret", json.loads(requests[0].data.decode("utf-8")))
                self.sleep.assert_not_called()
                self.assertEqual(failures, [])
                self.assertIsNone(client.get_last_failure())
                self.assertFalse(path.parent.exists())
                self._assert_unauthenticated(client)
                self.exit.assert_not_called()

    def test_sends_the_same_hwid_as_login(self) -> None:
        # Real fingerprint (no override): the HWID login() sends must be the one
        # activate_offline() sends, or the file is bound to the wrong machine.
        client, _ = self._make_client(hwid_override=None)
        bodies: dict = {}
        for path, call in (
            ("/auth/validate", lambda: client.login(self.config["licenseKey"])),
            ("/auth/offline/activate", lambda: client.activate_offline(self.config["licenseKey"])),
        ):
            requests: list = []
            with patch(
                "authforge.urllib.request.urlopen",
                side_effect=self._server(403, {"status": "failed", "error": "blocked"}, requests),
            ):
                try:
                    call()
                except authforge.AuthForgeError:
                    pass
            self.assertEqual(len(requests), 1)
            self.assertTrue(requests[0].full_url.endswith(path))
            bodies[path] = json.loads(requests[0].data.decode("utf-8"))
        self.assertEqual(bodies["/auth/offline/activate"]["hwid"], bodies["/auth/validate"]["hwid"])
        self.assertEqual(bodies["/auth/offline/activate"]["hwid"], client.get_hwid())

    def test_network_error_raises_without_on_failure_or_exit(self) -> None:
        client, _ = self._make_client(on_failure=None)
        path = self.tmp / "license.authforge"
        with patch("authforge.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")) as urlopen:
            with self.assertRaises(authforge.AuthForgeError) as ctx:
                client.activate_offline(self.config["licenseKey"], path=str(path))
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(ctx.exception.code, "network_error")
        self.assertTrue(ctx.exception.transient)
        self.exit.assert_not_called()
        self.assertFalse(path.exists())
        self._assert_unauthenticated(client)

    def test_definitive_error_without_on_failure_never_exits(self) -> None:
        client, _ = self._make_client(on_failure=None)
        case = self.by_name["error_offline_activation_limit_reached"]
        ok, exc, _ = self._activate(client, case, self.tmp / "license.authforge")
        self.assertIsNone(ok)
        assert exc is not None
        self.assertEqual(exc.code, "offline_activation_limit_reached")
        self.exit.assert_not_called()

    def test_failure_keeps_an_existing_session(self) -> None:
        # A failed activation does not log out; it just does not authenticate.
        good = self.by_name["activated_new_machine"]
        client, _ = self._make_client()
        self.assertTrue(client.login_from_file(good["expect"]["fileWritten"]))
        before = client.get_offline_license()
        for name in ("error_revoked", "reject_other_hwid", "reject_missing_file"):
            with self.subTest(case=name):
                ok, exc, _ = self._activate(client, self.by_name[name], self.tmp / "license.authforge")
                self.assertIsNone(ok)
                assert exc is not None
                self.assertEqual(exc.code, self.by_name[name]["expect"]["errorCode"])
                self.assertTrue(client.is_authenticated())
                self.assertEqual(client.get_session_kind(), "offline")
                self.assertEqual(client.get_offline_license(), before)

    def test_success_replaces_an_existing_session(self) -> None:
        client, _ = self._make_client()
        self.assertTrue(client.login_from_file(self.by_name["activated_new_machine"]["expect"]["fileWritten"]))
        ok, exc, _ = self._activate(client, self.by_name["activated_replay"], self.tmp / "license.authforge")
        self.assertIsNone(exc)
        self.assertTrue(ok)
        offline = client.get_offline_license()
        assert offline is not None
        self.assertIs(offline["replay"], True)
        self.assertEqual(client.get_session_kind(), "offline")

    def test_empty_license_key_is_refused_before_any_request_without_an_app_secret_too(self) -> None:
        # A client without an app secret is checked the same way: there is no
        # longer a refusal for the missing secret after the license key check.
        client, failures = self._make_client(app_secret=None)
        with patch(
            "authforge.urllib.request.urlopen",
            side_effect=AssertionError("must not reach the network"),
        ) as urlopen:
            with self.assertRaises(ValueError) as ctx:
                client.activate_offline("", path=str(self.tmp / "license.authforge"))
        urlopen.assert_not_called()
        self.assertIn("license_key", str(ctx.exception))
        self.assertNotIn("app_secret", str(ctx.exception))
        self.assertEqual(failures, [])
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_write_failure_is_reported_and_leaves_client_unauthenticated(self) -> None:
        case = self.by_name["activated_new_machine"]
        client, failures = self._make_client()
        # A directory where the file should go: os.replace() cannot overwrite it.
        path = self.tmp / "license.authforge"
        path.mkdir()
        ok, exc, _ = self._activate(client, case, path)
        self.assertIsNone(ok)
        assert exc is not None
        self.assertEqual(exc.code, "file_write_failed")
        self.assertTrue(exc.transient)
        self.assertTrue(path.is_dir())
        self.assertEqual(failures, [])
        self._assert_no_temp_files(self.tmp)
        self._assert_unauthenticated(client)

    def test_new_codes_are_known_and_fatal(self) -> None:
        for code in (
            "offline_activation_disabled",
            "offline_activation_requires_perpetual",
            "offline_activation_requires_seats",
            "offline_activation_limit_reached",
            "offline_file_rejected",
        ):
            self.assertIn(code, authforge.KNOWN_SERVER_ERRORS)
            self.assertIn(code, authforge.DEFINITIVE_ERROR_CODES)
        self.assertTrue(authforge.is_transient_error("unexpected_response"))
        self.assertTrue(authforge.is_transient_error("file_write_failed"))


_MACHINE_ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
# What a read of the machine id gives, as hwid_vectors.json writes it.
_READ_OK = {"result": "id", "attempt": 1}
# A hardware address (the multicast bit of its first byte is clear) and what
# uuid.getnode() returns when it finds none: a random number with that bit set.
_REAL_NODE = 0xAABBCCDDEEFF
_RANDOM_NODE = 0x0123456789AB | (1 << 40)


class _FakeMachine:
    """Stands in for ``authforge._read_os_machine_id``. ``construction`` and
    ``late`` are what the read at construction and the read at the first use
    of the HWID give, as a case of ``hwid_vectors.json`` writes them:
    ``{"result": "id", "attempt": n}`` or ``{"result": <a fallback reason>}``;
    ``None`` is a read that must not happen. ``calls`` records the reads and
    ``stderr`` what the SDK wrote."""

    def __init__(self, construction=None, late=None, delay: float = 0.0) -> None:
        self.construction = construction
        self.late = late
        self.delay = delay
        self.calls: list = []
        self.stderr = io.StringIO()

    def __call__(self, reasons=None, *, late: bool = False, outcome=None):
        self.calls.append("late" if late else "construction")
        result = self.late if late else self.construction
        if result is None:
            raise AssertionError("this read of the machine id must not happen")
        if self.delay:
            time.sleep(self.delay)
        if result["result"] == "id":
            if outcome is not None:
                outcome["attempt"] = result.get("attempt", 1)
            return _MACHINE_ID
        if reasons is not None:
            reasons.append(f"{'late' if late else 'first'} read: {result['result']}")
        if outcome is not None:
            outcome["code"] = result["result"]
        return None

    def warnings(self) -> list:
        return self.stderr.getvalue().splitlines()


@contextlib.contextmanager
def _fake_machine(construction=None, late=None, *, node=_REAL_NODE, delay: float = 0.0):
    """A pretend machine for the clients built and used inside the block: the
    two reads of the machine id (see _FakeMachine), and ``node``: what
    ``uuid.getnode()`` returns, or an exception it raises. The CPU and disk
    inputs of the legacy fingerprint are fixed, so no command runs."""
    machine = _FakeMachine(construction, late, delay)
    getnode = {"side_effect": node} if isinstance(node, BaseException) else {"return_value": node}
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(authforge, "_read_os_machine_id", machine))
        machine.getnode = stack.enter_context(patch.object(authforge.uuid, "getnode", **getnode))
        stack.enter_context(patch.object(AuthForgeClient, "_safe_cpu_info", return_value="test-cpu"))
        stack.enter_context(patch.object(AuthForgeClient, "_safe_disk_serial", return_value="test-disk"))
        stack.enter_context(patch("authforge.sys.stderr", machine.stderr))
        yield machine


def _fallback_warning(reason: str) -> str:
    return f"AuthForge: could not read the OS machine id ({reason}); using the legacy fingerprint as the HWID"


def _legacy_hwid(app_id: str, mac: str) -> str:
    """The HWID of the legacy fallback as 3.2.0 computed it, for the fixed
    CPU and disk inputs of _fake_machine."""
    material = f"mac:{mac}|cpu:test-cpu|disk:test-disk"
    fingerprint = authforge.hashlib.sha256(material.encode("utf-8")).hexdigest()
    return authforge.hwid_from_machine_id(app_id, "legacy:" + fingerprint)


class HwidV2Tests(unittest.TestCase):
    """HWID v2 against the shared hwid_vectors.json."""

    DUMMY_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    @classmethod
    def setUpClass(cls) -> None:
        path = Path(__file__).resolve().parent / "hwid_vectors.json"
        with path.open(encoding="utf-8") as handle:
            cls.vectors = json.load(handle)

    def _make_client(self, app_id: str = "test-app", **kwargs) -> AuthForgeClient:
        return AuthForgeClient(app_id=app_id, app_secret=None, public_key=self.DUMMY_KEY, **kwargs)

    def test_prefix_matches_vectors(self) -> None:
        self.assertEqual(self.vectors["version"], 3)
        self.assertEqual(authforge.HWID_V2_PREFIX, self.vectors["prefix"])

    def test_hwid_vectors(self) -> None:
        for case in self.vectors["hwid"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(authforge.hwid_from_machine_id(case["appId"], case["machineId"]), case["hwid"])

    def test_normalize_vectors(self) -> None:
        for case in self.vectors["normalize"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(authforge.normalize_machine_id(case["raw"]), case["expect"])

    def test_ioreg_vectors(self) -> None:
        for case in self.vectors["ioreg"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(authforge.parse_ioreg_platform_uuid(case["output"]), case["expect"])

    def test_reg_query_vectors(self) -> None:
        for case in self.vectors["regQuery"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(authforge.parse_reg_query_machine_guid(case["output"]), case["expect"])

    def test_uses_os_machine_id_when_available(self) -> None:
        machine_id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        with patch.object(authforge, "_read_os_machine_id", return_value=machine_id):
            client = self._make_client()
        self.assertEqual(client.get_hwid(), authforge.hwid_from_machine_id("test-app", machine_id))

    def test_falls_back_to_legacy_fingerprint(self) -> None:
        with patch.object(authforge, "_read_os_machine_id", return_value=None), patch.object(
            AuthForgeClient, "_legacy_fingerprint", return_value="abc123"
        ), patch("authforge.sys.stderr", io.StringIO()):
            client = self._make_client()
            self.assertEqual(client.get_hwid(), authforge.hwid_from_machine_id("test-app", "legacy:abc123"))
        # Settled: nothing is read again.
        with patch.object(authforge, "_read_os_machine_id", side_effect=AssertionError("must not run")):
            self.assertEqual(client.get_hwid(), authforge.hwid_from_machine_id("test-app", "legacy:abc123"))

    def test_override_bypasses_derivation(self) -> None:
        with patch.object(authforge, "_read_os_machine_id", side_effect=AssertionError("must not run")):
            client = self._make_client(hwid_override="  custom-hwid  ")
            self.assertEqual(client.get_hwid(), "custom-hwid")
            self.assertEqual(client._hwid_report_fields(), {"hwidSource": "override"})

    def test_read_os_machine_id_never_raises(self) -> None:
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(authforge.subprocess, "run", side_effect=OSError("boom")))
            stack.enter_context(patch("builtins.open", side_effect=OSError("boom")))
            if sys.platform == "win32":
                stack.enter_context(patch("winreg.OpenKey", side_effect=OSError("boom")))
            reasons: list = []
            self.assertIsNone(authforge._read_os_machine_id(reasons))
            self.assertIsNone(authforge._read_os_machine_id())
            for late in (False, True):
                outcome: dict = {}
                self.assertIsNone(authforge._read_os_machine_id(late=late, outcome=outcome))
                self.assertIn(outcome["code"], self.vectors["report"]["fallbackReasons"])
                self.assertNotIn("attempt", outcome)
        self.assertTrue(reasons)
        self.assertTrue(all("boom" in reason for reason in reasons), reasons)

    def test_an_unexpected_error_in_a_reader_is_the_reason_error(self) -> None:
        reader = {
            "darwin": "_read_macos_platform_uuid",
            "win32": "_read_windows_machine_guid",
        }.get(sys.platform, "_read_linux_machine_id" if sys.platform.startswith("linux") else None)
        if reader is None:
            self.skipTest("no machine id reader on this platform")
        outcome: dict = {}
        reasons: list = []
        with patch.object(authforge, reader, side_effect=RuntimeError("boom")):
            self.assertIsNone(authforge._read_os_machine_id(reasons, outcome=outcome))
        self.assertEqual(outcome, {"code": "error"})
        self.assertEqual(reasons, ["RuntimeError: boom"])

    def test_a_platform_without_a_source_is_the_reason_no_source(self) -> None:
        outcome: dict = {}
        reasons: list = []
        with patch.object(authforge.sys, "platform", "freebsd14"):
            self.assertIsNone(authforge._read_os_machine_id(reasons, late=True, outcome=outcome))
        self.assertEqual(outcome, {"code": "no-source"})
        self.assertEqual(reasons, ["no machine id source on freebsd14"])

    def test_hwid_source(self) -> None:
        with patch.object(authforge, "_read_os_machine_id", return_value="3f2504e0-4f89-11d3-9a0c-0305e82c3301"):
            self.assertEqual(self._make_client().get_hwid_source(), "machine-id")
        with patch.object(authforge, "_read_os_machine_id", return_value=None), patch.object(
            AuthForgeClient, "_legacy_fingerprint", return_value="abc123"
        ), patch("authforge.sys.stderr", io.StringIO()):
            self.assertEqual(self._make_client().get_hwid_source(), "legacy")
        with patch.object(authforge, "_read_os_machine_id", side_effect=AssertionError("must not run")):
            self.assertEqual(self._make_client(hwid_override="custom").get_hwid_source(), "override")

    def test_the_fallback_warns_once_naming_the_reason(self) -> None:
        def unreadable(reasons=None, *, late=False, outcome=None):
            reasons.extend(["/etc/machine-id does not exist", "/var/lib/dbus/machine-id does not exist"])
            if outcome is not None:
                outcome["code"] = "no-file"
            return None

        stderr = io.StringIO()
        with patch.object(authforge, "_read_os_machine_id", side_effect=unreadable), patch.object(
            AuthForgeClient, "_legacy_fingerprint", return_value="abc123"
        ), patch("authforge.sys.stderr", stderr):
            client = self._make_client()
            # Nothing is decided, and nothing written, at construction.
            self.assertEqual(stderr.getvalue(), "")
            client.get_hwid()
            client.get_hwid_source()
            client.get_hwid()
        self.assertEqual(
            stderr.getvalue(),
            "AuthForge: could not read the OS machine id (/etc/machine-id does not exist; "
            "/var/lib/dbus/machine-id does not exist); using the legacy fingerprint as the HWID\n",
        )

    def test_no_warning_with_a_machine_id_or_an_override(self) -> None:
        stderr = io.StringIO()
        with patch.object(
            authforge, "_read_os_machine_id", return_value="3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        ), patch("authforge.sys.stderr", stderr):
            self._make_client().get_hwid()
            self._make_client(hwid_override="custom").get_hwid()
        self.assertEqual(stderr.getvalue(), "")

    # The second read ----------------------------------------------------------

    def test_a_machine_id_that_cannot_be_read_at_construction_is_read_once_more_at_the_first_use(self) -> None:
        license_file = next(c for c in _load_offline_vectors()["cases"] if c["name"] == "good_lifetime")["file"]
        uses = {
            "get_hwid": lambda client: client.get_hwid(),
            "get_hwid_source": lambda client: client.get_hwid_source(),
            "create_activation_request": lambda client: client.create_activation_request(),
            "verify_license_file": lambda client: client.verify_license_file(license_file),
            "login_from_file": lambda client: client.login_from_file(license_file),
            "login": lambda client: client.login("AF-TEST-0001"),
            "validate_license": lambda client: client.validate_license("AF-TEST-0001"),
            "activate_offline": lambda client: self.assertRaises(
                authforge.AuthForgeError, client.activate_offline, "AF-TEST-0001"
            ),
            "self_ban": lambda client: self.assertRaises(ValueError, client.self_ban, license_key="AF-TEST-0001"),
        }
        for name, use in uses.items():
            with self.subTest(first_use=name), _fake_machine(
                {"result": "timeout"}, _READ_OK, node=AssertionError("no fingerprint is taken")
            ) as machine, patch.object(
                AuthForgeClient, "_post_json", return_value={"status": "failed", "error": "invalid_key"}
            ):
                client = self._make_client(on_failure=lambda *_: None)
                # Construction decides nothing: one read, no warning, no fingerprint.
                self.assertEqual(machine.calls, ["construction"])
                self.assertEqual(machine.warnings(), [])
                use(client)
                self.assertEqual(machine.calls, ["construction", "late"])
                self.assertEqual(client.get_hwid_source(), "machine-id")
                self.assertEqual(client.get_hwid(), authforge.hwid_from_machine_id("test-app", _MACHINE_ID))
                self.assertEqual(client._hwid_report_fields(), {"hwidSource": "machine-id", "hwidRead": "late"})
                # Settled: no third read, whatever is called.
                for again in uses.values():
                    again(client)
                self.assertEqual(machine.calls, ["construction", "late"])
                self.assertEqual(machine.warnings(), [])
                machine.getnode.assert_not_called()

    def test_the_fallback_is_decided_at_the_first_use_with_the_reason_of_the_late_read(self) -> None:
        with _fake_machine({"result": "timeout"}, {"result": "failed"}) as machine:
            client = self._make_client()
            self.assertEqual(machine.calls, ["construction"])
            self.assertEqual(machine.warnings(), [])
            machine.getnode.assert_not_called()
            self.assertEqual(client.get_hwid_source(), "legacy")
            self.assertEqual(
                client._hwid_report_fields(),
                {"hwidSource": "legacy", "hwidFallbackReason": "failed", "hwidFallbackAddress": "found"},
            )
            first = client.get_hwid()
            self.assertEqual(client.get_hwid(), first)
            self.assertEqual(machine.calls, ["construction", "late"])
            self.assertEqual(machine.warnings(), [_fallback_warning("late read: failed")])

    def test_the_legacy_fingerprint_is_the_one_3_2_0_computed(self) -> None:
        # The same inputs in the same order under the same hash: a machine
        # that was on the fallback keeps its HWID.
        with _fake_machine({"result": "no-file"}, {"result": "no-file"}):
            self.assertEqual(self._make_client().get_hwid(), _legacy_hwid("test-app", "aabbccddeeff"))
        with _fake_machine({"result": "no-file"}, {"result": "no-file"}, node=0x02_42_AC_11_00_02):
            self.assertEqual(self._make_client().get_hwid(), _legacy_hwid("test-app", "0242ac110002"))
        with _fake_machine({"result": "no-file"}, {"result": "no-file"}, node=OSError("no node")):
            client = self._make_client()
            self.assertEqual(client.get_hwid(), _legacy_hwid("test-app", "mac-unavailable"))
            self.assertEqual(client._hwid_report_fields()["hwidFallbackAddress"], "none")
        # The real inputs, composed as 3.2.0 composed them.
        with patch.object(authforge, "_read_os_machine_id", return_value=None), patch(
            "authforge.sys.stderr", io.StringIO()
        ), patch.object(authforge.uuid, "getnode", return_value=_REAL_NODE):
            client = self._make_client()
            # The disk input is read once and held: its command has a
            # deadline, and one that answers in time on one run and not on the
            # next gives two inputs. (Up to 3.2.0 the input on macOS also held
            # the free space of the first volume.)
            disk = client._safe_disk_serial()
            with patch.object(authforge.AuthForgeClient, "_safe_disk_serial", return_value=disk):
                material = f"mac:aabbccddeeff|cpu:{client._safe_cpu_info()}|disk:{disk}"
                fingerprint = authforge.hashlib.sha256(material.encode("utf-8")).hexdigest()
                self.assertEqual(client._legacy_fingerprint(), fingerprint)
                self.assertEqual(
                    client.get_hwid(), authforge.hwid_from_machine_id("test-app", "legacy:" + fingerprint)
                )

    def test_a_stderr_writer_that_asks_for_the_hwid_gets_the_settled_one(self) -> None:
        # An app may send stderr to a log writer that puts the device ID on
        # every line. The fallback warning and the refusal line are written
        # after the HWID is stored and the lock released, so such a writer
        # gets the settled value; written from inside the settling, it would
        # wait for the client's own lock for ever.
        class AskingWriter:
            def __init__(self) -> None:
                self.client = None
                self.lines: list = []
                self.seen: list = []
                self.lock_held: list = []

            def write(self, text: str) -> int:
                if text.strip():
                    self.lock_held.append(self.client._hwid_settle_lock.locked())
                    self.seen.append((self.client.get_hwid(), self.client.get_hwid_source()))
                    self.lines.append(text.rstrip("\n"))
                return len(text)

            def flush(self) -> None:
                pass

        unreadable = {"result": "no-file"}
        paths = (
            (
                "fallback",
                _REAL_NODE,
                (_legacy_hwid("test-app", "aabbccddeeff"), "legacy"),
                _fallback_warning("late read: no-file"),
            ),
            ("refusal", _RANDOM_NODE, ("", "unavailable"), HwidOverrideRequiredTests.WARNING),
        )
        for path, node, settled, line in paths:
            for index, first_use in enumerate(("get_hwid", "get_hwid_source")):
                with self.subTest(path=path, first_use=first_use), _fake_machine(
                    unreadable, unreadable, node=node
                ) as machine:
                    writer = AskingWriter()
                    with patch("authforge.sys.stderr", writer):
                        client = self._make_client()
                        writer.client = client
                        self.assertEqual(writer.lines, [])
                        result: list = []
                        # In a thread with a deadline: a write that waits for
                        # the lock fails this test and does not stop the suite.
                        thread = threading.Thread(
                            target=lambda: result.append(getattr(client, first_use)()), daemon=True
                        )
                        thread.start()
                        thread.join(timeout=10)
                        self.assertFalse(
                            thread.is_alive(),
                            "the line was written while the HWID was being settled: the writer's "
                            "question for the HWID waits for the lock",
                        )
                        self.assertEqual(result, [settled[index]])
                        # One line, written once, and the writer saw the HWID
                        # the client keeps.
                        self.assertEqual(writer.lines, [line])
                        self.assertEqual(writer.seen, [settled])
                        # Written with the lock released, not only after the
                        # result was stored: a writer may hand the line to
                        # another thread that uses the client.
                        self.assertEqual(writer.lock_held, [False])
                        self.assertEqual((client.get_hwid(), client.get_hwid_source()), settled)
                        self.assertEqual(writer.lines, [line])
                    self.assertEqual(machine.calls, ["construction", "late"])
                    self.assertEqual(machine.warnings(), [])

    def test_concurrent_first_uses_settle_once(self) -> None:
        for late, source in (({"result": "timeout"}, "legacy"), (_READ_OK, "machine-id")):
            with self.subTest(source=source), _fake_machine({"result": "timeout"}, late, delay=0.2) as machine:
                client = self._make_client()
                barrier = threading.Barrier(8)
                seen: list = []

                def use(index: int) -> None:
                    barrier.wait(timeout=10)
                    value = (
                        client.get_hwid()
                        if index % 2
                        else (client.get_hwid_source(), client._hwid_report_fields()["hwidSource"])
                    )
                    seen.append(value)

                threads = [threading.Thread(target=use, args=(i,)) for i in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=30)
                self.assertEqual(len(seen), 8)
                self.assertEqual(machine.calls, ["construction", "late"])
                self.assertEqual({v for v in seen if isinstance(v, str)}, {client.get_hwid()})
                self.assertEqual({v for v in seen if isinstance(v, tuple)}, {(source, source)})
                self.assertEqual(len(machine.warnings()), 1 if source == "legacy" else 0)

    # The report ---------------------------------------------------------------

    def test_the_report_words_are_the_ones_of_the_vectors(self) -> None:
        report = self.vectors["report"]
        self.assertEqual(list(authforge._HWID_REPORT_SOURCES), report["sources"])
        self.assertEqual(list(authforge._HWID_READS), report["reads"])
        self.assertEqual(list(authforge._HWID_FALLBACK_REASONS), report["fallbackReasons"])
        self.assertEqual(list(authforge._HWID_FALLBACK_ADDRESSES), report["fallbackAddresses"])
        self.assertEqual(report["fields"], ["hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"])
        self.assertEqual(report["paths"], ["/auth/validate", "/auth/renew", "/auth/offline/activate"])

    def test_every_report_case_from_construction_to_the_first_use(self) -> None:
        report = self.vectors["report"]
        self.assertGreaterEqual(len(report["cases"]), 16)
        reasons_seen = set()
        for case in report["cases"]:
            with self.subTest(case=case["name"]):
                expect = case["expect"]
                self.assertEqual(
                    authforge._hwid_report_fields(
                        expect["source"], expect.get("read"), expect.get("reason"), expect.get("address")
                    ),
                    case["fields"],
                )
                node = {"found": _REAL_NODE, "none": 0, None: AssertionError("no fingerprint is taken")}[
                    case["address"]
                ]
                with _fake_machine(case["construction"], case["late"], node=node) as machine:
                    client = self._make_client(hwid_override="seat-7" if case["override"] else None)
                    self.assertEqual(machine.warnings(), [], "nothing is written at construction")
                    self.assertEqual(client._hwid_report_fields(), case["fields"])
                    self.assertEqual(client.get_hwid_source(), expect["source"])
                    reads = [name for name in ("construction", "late") if case[name] is not None]
                    self.assertEqual(machine.calls, reads)
                    self.assertEqual(len(machine.warnings()), expect["warnings"])
                    # Every value is one of the fixed words.
                    words = set(
                        report["sources"] + report["reads"] + report["fallbackReasons"] + report["fallbackAddresses"]
                    )
                    self.assertLessEqual(set(client._hwid_report_fields().values()), words)
                if expect.get("reason"):
                    reasons_seen.add(expect["reason"])
        self.assertEqual(reasons_seen, set(report["fallbackReasons"]))

    def test_the_report_refuses_a_word_outside_the_fixed_lists(self) -> None:
        for args, name in (
            (("guess",), "source"),
            ((None,), "source"),
            (("unavailable",), "source"),
            (("machine-id", "second"), "read"),
            (("machine-id",), "read"),
            (("legacy", None, "C:\\Users\\name", "found"), "reason"),
            (("legacy", None, "timeout", "aa:bb:cc:dd:ee:ff"), "address"),
            (("legacy", None, "timeout"), "address"),
        ):
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, f"{name} is not a word of the HWID report"):
                    authforge._hwid_report_fields(*args)

    def test_a_reason_the_reader_did_not_classify_is_reported_as_error(self) -> None:
        # A reader that names no reason, or a word outside the list (a test
        # double, a later platform): the report still carries a fixed word.
        for late in ({"result": "C:\\Users\\name"}, {"result": ""}):
            with self.subTest(late=late), _fake_machine({"result": "timeout"}, late):
                self.assertEqual(self._make_client()._hwid_report_fields()["hwidFallbackReason"], "error")
        with patch.object(authforge, "_read_os_machine_id", return_value=None), patch.object(
            authforge.uuid, "getnode", return_value=_REAL_NODE
        ), patch.object(AuthForgeClient, "_safe_disk_serial", return_value="d"), patch(
            "authforge.sys.stderr", io.StringIO()
        ):
            self.assertEqual(self._make_client()._hwid_report_fields()["hwidFallbackReason"], "error")

    # The readers --------------------------------------------------------------

    def test_ioreg_reports_which_attempt_gave_the_id_and_why_the_last_one_failed(self) -> None:
        output, machine_id = self._ioreg_case()
        ok = subprocess.CompletedProcess(["/usr/sbin/ioreg"], 0, output, "")
        timed_out = subprocess.TimeoutExpired(["/usr/sbin/ioreg"], 2)
        for label, runs, late, want_id, want_outcome, want_timeouts in (
            ("first run", [ok], False, machine_id, {"attempt": 1}, [2]),
            ("second run", [timed_out, ok], False, machine_id, {"attempt": 2}, [2, 5]),
            ("late read", [ok], True, machine_id, {"attempt": 1}, [5]),
            ("times out twice", [timed_out, timed_out], False, None, {"code": "timeout"}, [2, 5]),
            ("late read times out: one run", [timed_out], True, None, {"code": "timeout"}, [5]),
            ("cannot start", [OSError(2, "No such file")], True, None, {"code": "not-started"}, [5]),
            (
                "exits with an error",
                [subprocess.CompletedProcess(["/usr/sbin/ioreg"], 1, "", "")],
                True,
                None,
                {"code": "failed"},
                [5],
            ),
            (
                "prints no uuid",
                [subprocess.CompletedProcess(["/usr/sbin/ioreg"], 0, "nothing\n", "")],
                True,
                None,
                {"code": "no-id"},
                [5],
            ),
            (
                "the reason is the last attempt's",
                [timed_out, subprocess.CompletedProcess(["/usr/sbin/ioreg"], 1, "", "")],
                False,
                None,
                {"code": "failed"},
                [2, 5],
            ),
        ):
            with self.subTest(case=label):
                outcome: dict = {}
                with patch.object(authforge.subprocess, "run", side_effect=runs) as run:
                    got = authforge._read_macos_platform_uuid([], late=late, outcome=outcome)
                self.assertEqual(got, want_id)
                self.assertEqual({k: v for k, v in outcome.items() if k in want_outcome}, want_outcome)
                if want_id is not None:
                    self.assertEqual(outcome.get("attempt"), want_outcome["attempt"])
                self.assertEqual([c.kwargs["timeout"] for c in run.call_args_list], want_timeouts)

    def test_linux_reports_a_missing_file_and_a_bad_file_apart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "machine-id")
            empty = Path(tmp) / "empty"
            empty.write_text("uninitialized\n", encoding="utf-8")
            good = Path(tmp) / "good"
            good.write_text("3f2504e04f8911d39a0c0305e82c3301\n", encoding="utf-8")
            for paths, want_id, want in (
                ((missing, missing + "-2"), None, {"code": "no-file"}),
                ((missing, str(empty)), None, {"code": "bad-file"}),
                ((str(empty), missing), None, {"code": "bad-file"}),
                ((missing, str(good)), "3f2504e04f8911d39a0c0305e82c3301", {"attempt": 1}),
            ):
                with self.subTest(paths=paths):
                    outcome: dict = {}
                    with patch.object(authforge, "_LINUX_MACHINE_ID_PATHS", paths):
                        self.assertEqual(authforge._read_linux_machine_id([], outcome=outcome), want_id)
                    self.assertEqual(outcome, want)

    @unittest.skipUnless(sys.platform == "win32", "the registry reader runs on Windows only")
    def test_windows_reports_a_registry_error_and_a_bad_value_apart(self) -> None:
        import winreg

        for label, patches, want in (
            ("the key cannot be opened", {"OpenKey": OSError(5, "Access is denied")}, {"code": "registry"}),
            ("the value is not a string", {"QueryValueEx": (7, winreg.REG_DWORD)}, {"code": "registry"}),
            ("the value is no id", {"QueryValueEx": ("", winreg.REG_SZ)}, {"code": "no-id"}),
            (
                "the value is all zeros",
                {"QueryValueEx": ("00000000-0000-0000-0000-000000000000", winreg.REG_SZ)},
                {"code": "no-id"},
            ),
            ("the value is an id", {"QueryValueEx": (_MACHINE_ID.upper(), winreg.REG_SZ)}, {"attempt": 1}),
        ):
            with self.subTest(case=label), contextlib.ExitStack() as stack:
                for name, result in patches.items():
                    kwargs = {"side_effect": result} if isinstance(result, BaseException) else {"return_value": result}
                    stack.enter_context(patch.object(winreg, name, **kwargs))
                outcome: dict = {}
                got = authforge._read_windows_machine_guid([], outcome=outcome)
                self.assertEqual(outcome, want)
                self.assertEqual(got, _MACHINE_ID if "attempt" in want else None)

    def _ioreg_case(self):
        case = next(c for c in self.vectors["ioreg"] if c["expect"])
        return case["output"], authforge.normalize_machine_id(case["expect"])

    def test_ioreg_is_tried_again_with_a_longer_deadline(self) -> None:
        output, machine_id = self._ioreg_case()
        ok = subprocess.CompletedProcess(["/usr/sbin/ioreg"], 0, output, "")
        for label, first, reason in (
            ("timeout", subprocess.TimeoutExpired(["/usr/sbin/ioreg"], 2), "ioreg timed out after 2 s"),
            (
                "spawn error",
                # Errno 24 is EMFILE on Linux, macOS and Windows alike, and no
                # subclass of OSError stands for it. (35 is EAGAIN on macOS,
                # where Python turns it into a BlockingIOError.)
                OSError(24, "Too many open files"),
                "ioreg could not run: OSError: [Errno 24] Too many open files",
            ),
            (
                "non-zero exit",
                subprocess.CompletedProcess(["/usr/sbin/ioreg"], 1, "", ""),
                "ioreg exited with status 1",
            ),
            (
                "no uuid",
                subprocess.CompletedProcess(["/usr/sbin/ioreg"], 0, "nothing\n", ""),
                "ioreg printed no usable IOPlatformUUID",
            ),
        ):
            with self.subTest(case=label):
                reasons: list = []
                with patch.object(authforge.subprocess, "run", side_effect=[first, ok]) as run:
                    self.assertEqual(authforge._read_macos_platform_uuid(reasons), machine_id)
                self.assertEqual([c.kwargs["timeout"] for c in run.call_args_list], [2, 5])
                self.assertEqual(reasons, [reason])

    def test_ioreg_runs_once_when_it_answers(self) -> None:
        output, machine_id = self._ioreg_case()
        ok = subprocess.CompletedProcess(["/usr/sbin/ioreg"], 0, output, "")
        with patch.object(authforge.subprocess, "run", return_value=ok) as run:
            self.assertEqual(authforge._read_macos_platform_uuid([]), machine_id)
        self.assertEqual(run.call_count, 1)

    def test_ioreg_failing_twice_falls_back_with_both_reasons(self) -> None:
        reasons: list = []
        with patch.object(
            authforge.subprocess,
            "run",
            side_effect=[
                subprocess.TimeoutExpired(["/usr/sbin/ioreg"], 2),
                subprocess.TimeoutExpired(["/usr/sbin/ioreg"], 5),
            ],
        ):
            self.assertIsNone(authforge._read_macos_platform_uuid(reasons))
        self.assertEqual(reasons, ["ioreg timed out after 2 s", "ioreg timed out after 5 s"])

    def test_linux_reads_the_first_usable_machine_id_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "machine-id")
            empty = Path(tmp) / "empty"
            empty.write_text("\n", encoding="utf-8")
            dbus = Path(tmp) / "dbus-machine-id"
            dbus.write_text("3f2504e04f8911d39a0c0305e82c3301\n", encoding="utf-8")
            reasons: list = []
            with patch.object(authforge, "_LINUX_MACHINE_ID_PATHS", (missing, str(empty), str(dbus))):
                self.assertEqual(
                    authforge._read_linux_machine_id(reasons),
                    authforge.normalize_machine_id("3f2504e04f8911d39a0c0305e82c3301"),
                )
        self.assertEqual(reasons, [f"{missing} does not exist", f"{empty} holds no usable id"])

    # The address and processor inputs of the legacy fingerprint ---------------

    def test_the_address_input_is_uuid_getnode_in_twelve_lower_case_hex_digits(self) -> None:
        client = self._make_client(hwid_override="inputs-test")
        for node, expected in (
            (0xAABBCCDDEEFF, "aabbccddeeff"),
            (0x0000000ABCDE, "0000000abcde"),
            (0x02AF05000001, "02af05000001"),
            (0, "000000000000"),
            (_RANDOM_NODE, "0123456789ab"),
        ):
            with self.subTest(node=expected), patch.object(authforge.uuid, "getnode", return_value=node):
                self.assertEqual(client._safe_mac_address(), expected)
        with patch.object(authforge.uuid, "getnode", side_effect=OSError("no node")):
            self.assertEqual(client._safe_mac_address(), "mac-unavailable")

    def test_the_processor_input_is_platform_processor_then_platform_machine(self) -> None:
        client = self._make_client(hwid_override="inputs-test")
        failed = OSError("uname failed")

        def cpu(processor, machine) -> str:
            def stub(value) -> dict:
                return {"side_effect": value} if isinstance(value, BaseException) else {"return_value": value}

            with patch.object(authforge.platform, "processor", **stub(processor)), patch.object(
                authforge.platform, "machine", **stub(machine)
            ):
                return client._safe_cpu_info()

        # platform.processor() first: on Windows it is the long name, and
        # platform.machine() ("AMD64") is only taken when it is empty, as on
        # many Linux systems.
        self.assertEqual(cpu("Intel64 Family 6 Model 154 Stepping 3, GenuineIntel", "AMD64"), (
            "Intel64 Family 6 Model 154 Stepping 3, GenuineIntel"
        ))
        self.assertEqual(cpu("arm", "arm64"), "arm")
        self.assertEqual(cpu("", "x86_64"), "x86_64")
        # The value as it is: no trimming, no other case.
        self.assertEqual(cpu(" Intel(R) Core(TM) ", "AMD64"), " Intel(R) Core(TM) ")
        self.assertEqual(cpu("", ""), "cpu-unavailable")
        self.assertEqual(cpu(failed, "x86_64"), "cpu-unavailable")
        self.assertEqual(cpu("", failed), "cpu-unavailable")

    def test_the_fingerprint_is_made_of_the_address_the_processor_and_the_disk_input_as_read(self) -> None:
        # From the three OS calls to the HWID, with no helper of the SDK
        # stubbed but the disk command: what 3.2.0 sent for these values.
        with patch.object(authforge, "_read_os_machine_id", return_value=None), patch(
            "authforge.sys.stderr", io.StringIO()
        ), patch.object(authforge.uuid, "getnode", return_value=0x0000000ABCDE), patch.object(
            authforge.platform, "processor", return_value=""
        ), patch.object(authforge.platform, "machine", return_value="x86_64"), patch.object(
            AuthForgeClient, "_safe_disk_serial", return_value="S4EWNX0M123456"
        ):
            client = self._make_client()
            self.assertEqual(client.get_hwid_source(), "legacy")
            self.assertEqual(
                client.get_hwid(),
                authforge.hwid_from_machine_id(
                    "test-app",
                    "legacy:"
                    + authforge.hashlib.sha256(b"mac:0000000abcde|cpu:x86_64|disk:S4EWNX0M123456").hexdigest(),
                ),
            )
            # The same value written out, so that a change to the hash or to
            # hwid_from_machine_id does not move the expectation with it.
            self.assertEqual(client.get_hwid(), "bbc05183104ae1dfa38331f064196ee6abebced3120c30a4ade85f26e8a84055")

    # The disk input of the legacy fingerprint ---------------------------------

    def _on(self, system: str, output):
        """``_safe_disk_serial()`` of a client on a pretend ``system`` whose
        commands print ``output`` (bytes), or raise it (an exception).
        Returns the input and the commands run."""
        client = self._make_client(hwid_override="disk-input-test")
        kwargs = {"side_effect": output} if isinstance(output, BaseException) else {"return_value": output}
        with patch.object(authforge.platform, "system", return_value=system), patch.object(
            authforge.subprocess, "check_output", **kwargs
        ) as run:
            value = client._safe_disk_serial()
        return value, run.call_args_list

    def test_macos_disk_input_vectors(self) -> None:
        section = self.vectors["macosDiskInput"]
        self.assertGreaterEqual(len(section["cases"]), 13)
        for case in section["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(authforge._macos_disk_input(case["report"]), case["expected"])
        expected = {case["expected"] for case in section["cases"]}
        # The cases cover the data volume, the root volume and neither.
        self.assertIn("empty", expected)
        self.assertEqual(len(expected), 3)

    def test_on_macos_the_disk_input_is_the_data_volumes_uuid_from_the_whole_report(self) -> None:
        cases = {case["name"]: case for case in self.vectors["macosDiskInput"]["cases"]}
        report = cases["data_volume"]["report"]
        uuid_text = cases["data_volume"]["expected"]
        # The UUID is beyond the 256 characters 3.2.0 kept, and the free
        # space is within them.
        self.assertGreater(" ".join(report.split()).lower().index(uuid_text), 256)
        self.assertIn("bytes)", " ".join(report.split())[:256])
        value, runs = self._on("Darwin", report.encode("utf-8"))
        self.assertEqual(value, uuid_text)
        self.assertRegex(value, r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        # One run, with stderr dropped as in 3.2.0. It has 10 s (3.2.0 gave
        # it 2): a report that ran out of time is another disk input, so
        # another HWID on that start, and a Mac reaches this only after
        # ioreg failed, often because it is busy.
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].args, (["/usr/sbin/system_profiler", "SPStorageDataType"],))
        self.assertEqual(runs[0].kwargs, {"stderr": subprocess.DEVNULL, "timeout": 10})
        # The free space changed, a disk image was mounted, the update mount
        # is gone: the same input every time.
        for name in (
            "data_volume_other_free_space",
            "data_volume_with_a_disk_image_mounted",
            "data_volume_without_the_update_mount",
            "data_volume_crlf",
        ):
            with self.subTest(case=name):
                self.assertNotEqual(cases[name]["report"], report)
                self.assertEqual(self._on("Darwin", cases[name]["report"].encode("utf-8"))[0], uuid_text)
        # Bytes that are not UTF-8 are dropped, as they were.
        self.assertEqual(self._on("Darwin", b"\xff\xfe" + report.encode("utf-8"))[0], uuid_text)
        # No report, or one that could not be had: as 3.2.0.
        self.assertEqual(self._on("Darwin", b"")[0], "empty")
        self.assertEqual(self._on("Darwin", b"Storage:\n\n")[0], "empty")
        for failure in (
            subprocess.TimeoutExpired(["system_profiler"], 2),
            FileNotFoundError(2, "No such file or directory"),
            subprocess.CalledProcessError(1, ["system_profiler"]),
        ):
            with self.subTest(failure=type(failure).__name__):
                self.assertEqual(self._on("Darwin", failure)[0], "unavailable")

    def test_on_macos_the_fingerprint_no_longer_follows_the_free_space(self) -> None:
        cases = {case["name"]: case for case in self.vectors["macosDiskInput"]["cases"]}
        client = self._make_client(hwid_override="disk-input-test")
        fingerprints = set()
        for name in ("data_volume", "data_volume_other_free_space"):
            with patch.object(authforge.platform, "system", return_value="Darwin"), patch.object(
                authforge.subprocess, "check_output", return_value=cases[name]["report"].encode("utf-8")
            ), patch.object(AuthForgeClient, "_safe_cpu_info", return_value="test-cpu"):
                fingerprints.add(client._legacy_fingerprint("aabbccddeeff"))
        # The other inputs, their order and the hash are the ones of 3.2.0.
        material = f"mac:aabbccddeeff|cpu:test-cpu|disk:{cases['data_volume']['expected']}"
        self.assertEqual(fingerprints, {authforge.hashlib.sha256(material.encode("utf-8")).hexdigest()})

    def test_on_windows_and_linux_the_disk_input_is_what_3_2_0_computed(self) -> None:
        # The command's output with its white space compacted, cut at 256
        # characters: nothing of the macOS change reaches these systems.
        mac_report = next(
            c["report"] for c in self.vectors["macosDiskInput"]["cases"] if c["name"] == "data_volume"
        )
        long_output = "SerialNumber  \r\r\n" + "  \r\r\n".join(f"SERIAL-{i:04d}" for i in range(60)) + "  \r\r\n"
        for system, command in (
            ("Windows", ["wmic", "diskdrive", "get", "serialnumber"]),
            ("Linux", ["lsblk", "-ndo", "SERIAL"]),
        ):
            for label, output in (("serials", long_output), ("a macOS storage report", mac_report)):
                with self.subTest(system=system, output=label):
                    value, runs = self._on(system, output.encode("utf-8"))
                    compact = " ".join(output.split())
                    self.assertGreater(len(compact), 256)
                    self.assertEqual(value, compact[:256])
                    self.assertEqual([run.args for run in runs], [(command,)])
                    self.assertEqual(runs[0].kwargs, {"stderr": subprocess.DEVNULL, "timeout": 2})
            with self.subTest(system=system, output="nothing"):
                value, runs = self._on(system, b" \n")
                self.assertEqual(value, "empty")
                self.assertEqual(len(runs), 1)
            with self.subTest(system=system, output="the command cannot run"):
                value, runs = self._on(system, FileNotFoundError(2, "No such file or directory"))
                self.assertEqual(value, "unavailable")
                self.assertEqual(len(runs), 1)
        self.assertEqual(self._on("FreeBSD", b"anything")[0], "disk-unavailable")

    @unittest.skipUnless(sys.platform == "darwin", "the live storage report check runs on macOS only")
    def test_live_macos_disk_input_is_a_volume_uuid_and_stays(self) -> None:
        def report() -> str:
            return subprocess.run(
                ["/usr/sbin/system_profiler", "SPStorageDataType"], capture_output=True, timeout=60, check=True
            ).stdout.decode("utf-8", errors="ignore")

        first = authforge._macos_disk_input(report())
        self.assertRegex(first, r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertEqual(authforge._macos_disk_input(report()), first)
        # The client runs the same command with its 10 s deadline.
        client = self._make_client(hwid_override="disk-input-test")
        self.assertIn(client._safe_disk_serial(), (first, "unavailable"))

    @unittest.skipUnless(sys.platform == "win32", "live MachineGuid check runs on Windows only")
    def test_live_windows_hwid_is_the_registry_machine_guid(self) -> None:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
        client = self._make_client()
        self.assertEqual(client.get_hwid_source(), "machine-id")
        self.assertEqual(
            client.get_hwid(), authforge.hwid_from_machine_id("test-app", authforge.normalize_machine_id(value))
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "live /etc/machine-id check runs on Linux only")
    def test_live_linux_hwid_is_the_machine_id_file(self) -> None:
        machine_id = None
        for path in authforge._LINUX_MACHINE_ID_PATHS:
            try:
                machine_id = authforge.normalize_machine_id(Path(path).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if machine_id:
                break
        if not machine_id:
            self.skipTest("no machine id file on this system")
        client = self._make_client()
        self.assertEqual(client.get_hwid_source(), "machine-id")
        self.assertEqual(client.get_hwid(), authforge.hwid_from_machine_id("test-app", machine_id))

    @unittest.skipUnless(sys.platform == "darwin", "live IOPlatformUUID check runs on macOS only")
    def test_live_macos_hwid_matches_ioreg(self) -> None:
        output = subprocess.run(
            ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True,
            text=True,
            timeout=2,
            check=True,
        ).stdout
        machine_id = authforge.normalize_machine_id(authforge.parse_ioreg_platform_uuid(output))
        self.assertIsNotNone(machine_id)
        first = self._make_client()
        second = self._make_client()
        self.assertEqual(first.get_hwid(), second.get_hwid())
        self.assertEqual(first.get_hwid(), authforge.hwid_from_machine_id("test-app", machine_id))
        self.assertEqual(first.get_hwid_source(), "machine-id")

    def test_reinstall_gives_the_same_hwid(self) -> None:
        """Reinstall safety (P1-23): a reinstalled app is a fresh process, possibly
        from a new install folder and started from another working directory. It
        must send the same HWID, or the reinstall takes a second seat."""
        if _NO_DEVICE_ID:
            self.skipTest("this machine has no usable device ID: a client without hwid_override is refused")
        first = self._make_client(app_id="reinstall-app")
        second = self._make_client(app_id="reinstall-app")
        self.assertEqual(second.get_hwid(), first.get_hwid())
        self.assertEqual(second.get_hwid_source(), first.get_hwid_source())

        # The SDK copied into another folder, as a reinstall to a new location
        # would put it, imported in a new process whose working directory is a
        # third folder.
        sdk = Path(authforge.__file__).resolve()
        with tempfile.TemporaryDirectory() as install_dir, tempfile.TemporaryDirectory() as work_dir:
            copy = Path(install_dir) / "authforge.py"
            copy.write_bytes(sdk.read_bytes())
            script = (
                "import json, sys\n"
                f"sys.path.insert(0, {install_dir!r})\n"
                "import authforge\n"
                f"assert authforge.__file__ == {str(copy)!r}, authforge.__file__\n"
                "client = authforge.AuthForgeClient(\n"
                f"    app_id='reinstall-app', app_secret=None, public_key={self.DUMMY_KEY!r}\n"
                ")\n"
                "print(json.dumps({'hwid': client.get_hwid(), 'source': client.get_hwid_source()}))\n"
            )
            run = subprocess.run(
                [sys.executable, "-c", script], cwd=work_dir, capture_output=True, text=True, timeout=60
            )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(
            json.loads(run.stdout), {"hwid": first.get_hwid(), "source": first.get_hwid_source()}
        )


_OMIT = object()
# Taken before any test patches it.
_REAL_URLOPEN = urllib.request.urlopen


def _iso_ms(seconds: float) -> str:
    """Unix seconds as ISO 8601 UTC with milliseconds, as the server writes it."""
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


class _FakeAuthServer:
    """In-process stand-in for the AuthForge API, used as the urlopen side effect.

    Signs the two success payload shapes the real server sends:
    /auth/validate and /auth/renew echo the request's ``hwid`` and
    ``licenseKey`` and carry the variables when there are any; /auth/heartbeat
    carries none of the four.

    ``scripted[path]`` lists answers used, in order, before the default one: an
    exception to raise (for example ``_http_error(...)``) or a callable taking
    the request and returning the urlopen result. With ``clock`` set, sessions
    are stamped with that clock and last ``lifetime`` seconds.
    """

    # The kill switch message of refusal() unless it is given another.
    MESSAGE = "This version has been withdrawn."

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.public_key = base64.b64encode(
            self._key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        ).decode("ascii")
        self.requests: list = []
        self.app_variables: dict = {"tier": "pro"}
        self.license_variables: dict = {"plan": "gold"}
        # Applied on top of the payload before signing; _OMIT drops a field.
        self.validate_overrides: dict = {}
        self.heartbeat_overrides: dict = {}
        self.renew_overrides: dict = {}
        self.scripted: dict = {}
        self.clock = None
        self.lifetime = 3600
        self._issued = 0
        # The JSON of the last answer refusal() sent.
        self.last_refusal = None

    def paths(self) -> list:
        return [urllib.parse.urlsplit(r.full_url).path for r in self.requests]

    def bodies(self) -> list:
        return [json.loads(r.data.decode("utf-8")) for r in self.requests]

    def __call__(self, request, *_args, **_kwargs):
        self.requests.append(request)
        body = json.loads(request.data.decode("utf-8"))
        path = urllib.parse.urlsplit(request.full_url).path
        queue = self.scripted.get(path)
        if queue:
            answer = queue.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer(request)
        if path in ("/auth/validate", "/auth/renew"):
            payload = self._session_fields(body)
            payload["requestId"] = f"req-{self._issued}"
            payload["hwid"] = body["hwid"]
            payload["licenseKey"] = body["licenseKey"]
            if self.app_variables:
                payload["appVariables"] = self.app_variables
            if self.license_variables:
                payload["licenseVariables"] = self.license_variables
            overrides = self.validate_overrides if path == "/auth/validate" else self.renew_overrides
            return self._signed(payload, overrides)
        if path == "/auth/heartbeat":
            return self._signed(self._session_fields(body), self.heartbeat_overrides)
        if path == "/auth/selfban":
            return _urlopen_ok({"status": "ok"})
        return _urlopen_ok({"status": "failed", "error": "offline_activation_disabled"})

    def _session_fields(self, body: dict) -> dict:
        self._issued += 1
        now = time.time() if self.clock is None else self.clock()
        expires = int(now) + self.lifetime
        timestamp = _iso_ms(now)
        token_body = base64.urlsafe_b64encode(
            json.dumps({"appId": body["appId"], "exp": expires, "n": self._issued}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        return {
            "sessionToken": f"{token_body}.sig",
            "timestamp": timestamp,
            "expiresIn": expires,
            "licenseExpiresAt": None,
            "maxHwidSlots": 1,
            "hwidCount": 1,
            "nonce": body["nonce"],
        }

    def _sign(self, payload: dict, key=None) -> tuple:
        """``(payload, signature)`` as the server sends them: the payload's
        JSON in base64, and the signature over that base64 text."""
        payload_b64 = base64.b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        signature = (key or self._key).sign(payload_b64.encode("utf-8"))
        return payload_b64, base64.b64encode(signature).decode("ascii")

    def _signed(self, payload: dict, overrides: dict) -> MagicMock:
        payload.update(overrides)
        payload = {k: v for k, v in payload.items() if v is not _OMIT}
        payload_b64, signature = self._sign(payload)
        return _urlopen_ok(
            {"status": "success", "payload": payload_b64, "signature": signature, "keyId": "k1"}
        )

    @staticmethod
    def _answer_with(http_status: int, obj: dict):
        """The urlopen result for ``obj`` sent with ``http_status``: urllib
        raises for an error status."""
        if http_status >= 400:
            raise _http_error(http_status, json.dumps(obj).encode("utf-8"))
        return _urlopen_ok(obj)

    def refusal(
        self,
        license_key: str,
        *,
        http_status: int = 200,
        signed_error: str = "kill_switch",
        message=MESSAGE,
        edit=None,
        signing_key=None,
        beside=None,
        **outer,
    ):
        """A scripted answer: a signed refusal to the request, as the server
        writes it (public-auth/signed-failure.ts), the kill switch's unless
        ``signed_error`` names another code. The real server answers 403 (401
        for a sign-out); ``http_status`` says which status this one has.
        ``message=None`` leaves the message out, ``edit`` changes the payload
        before it is signed, and ``signing_key`` signs with another key.
        ``outer`` replaces unsigned fields of the answer, as someone between
        the app and the server can; _OMIT drops one. ``beside`` is a dict of
        further unsigned members to put into the answer."""

        def answer(request):
            body = json.loads(request.data.decode("utf-8"))
            payload = {"status": "failed", "error": signed_error}
            if message is not None:
                payload["message"] = message
            payload.update(
                {
                    "appId": body["appId"],
                    "licenseKey": license_key,
                    "hwid": body["hwid"],
                    "nonce": body["nonce"],
                    "timestamp": "2026-12-15T12:00:00.000Z",
                    "requestId": "00000000-0000-4000-8000-000000000001",
                }
            )
            if edit is not None:
                payload = edit(payload)
            payload_b64, signature = self._sign(payload, signing_key)
            unsigned = {
                "status": "failed",
                # What an SDK before 3.2.0 reads.
                "error": "session_expired" if signed_error == "signed_out" else "app_disabled",
                "payload": payload_b64,
                "signature": signature,
                "keyId": "k1",
            }
            unsigned.update(beside or {})
            unsigned.update(outer)
            sent = {k: v for k, v in unsigned.items() if v is not _OMIT}
            self.last_refusal = json.dumps(sent)
            return self._answer_with(http_status, sent)

        return answer

    def session_in_a_failure(self, license_key: str, http_status: int = 403):
        """A scripted answer: a genuine signed session for the request, put
        into an answer that says ``failed`` / ``app_disabled``."""

        def answer(request):
            body = json.loads(request.data.decode("utf-8"))
            payload = self._session_fields(body)
            payload.update(hwid=body["hwid"], licenseKey=license_key)
            payload_b64, signature = self._sign(payload)
            return self._answer_with(
                http_status,
                {
                    "status": "failed",
                    "error": "app_disabled",
                    "payload": payload_b64,
                    "signature": signature,
                    "keyId": "k1",
                },
            )

        return answer


class _FakeServerTestCase(unittest.TestCase):
    LICENSE_KEY = "AF-TEST-0001"

    def setUp(self) -> None:
        self.server = _FakeAuthServer()
        self.failures: list = []
        for patcher in (
            patch("authforge.urllib.request.urlopen", side_effect=self.server),
            patch("authforge.os._exit", side_effect=AssertionError("os._exit must never be called")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _make_client(self, **overrides) -> AuthForgeClient:
        kwargs = dict(
            app_id="app-id",
            app_secret="app-secret",
            public_key=self.server.public_key,
            heartbeat_interval=600,
            api_base_url="https://auth.test",
            on_failure=lambda reason, exc: self.failures.append((reason, exc)),
        )
        kwargs.update(overrides)
        client = AuthForgeClient(**kwargs)
        # Stops the background thread a successful login() starts.
        self.addCleanup(client.logout)
        return client


class UpdateWindowTests(_FakeServerTestCase):
    """``updatesUntil`` is reported from the signed payload and decides nothing."""

    def test_validate_license_and_login_report_updates_until_when_signed_and_only_then(self) -> None:
        client = self._make_client(online_heartbeat=True)

        # No window on the license: the field is absent, not None.
        plain = client.validate_license(self.LICENSE_KEY)
        self.assertTrue(plain["valid"])
        self.assertNotIn("updates_until", plain)

        self.server.validate_overrides = {"updatesUntil": "2027-03-01T00:00:00.000Z"}
        with_window = client.validate_license(self.LICENSE_KEY)
        self.assertTrue(with_window["valid"])
        self.assertEqual(with_window["updates_until"], "2027-03-01T00:00:00.000Z")
        # validate_license starts no session, so the client itself reports nothing.
        self.assertIsNone(client.get_updates_until())

        # A window that ended long ago: the license validates and logs in as any other.
        self.server.validate_overrides = {"updatesUntil": "2020-01-01T00:00:00.000Z"}
        ended = client.validate_license(self.LICENSE_KEY)
        self.assertTrue(ended["valid"])
        self.assertEqual(ended["updates_until"], "2020-01-01T00:00:00.000Z")
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_updates_until(), "2020-01-01T00:00:00.000Z")

        # A check-in is the latest signed payload: its date replaces the login's.
        self.server.heartbeat_overrides = {"updatesUntil": "2028-03-01T00:00:00.000Z"}
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(client.get_updates_until(), "2028-03-01T00:00:00.000Z")
        self.assertEqual(client.get_session_data()["updatesUntil"], "2028-03-01T00:00:00.000Z")
        self.server.heartbeat_overrides = {}
        self.assertTrue(client._heartbeat_tick())
        self.assertIsNone(client.get_updates_until())
        self.assertTrue(client.is_authenticated())
        # The variables are untouched by any of this.
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})
        self.assertEqual(client.get_license_variables(), {"plan": "gold"})

        # Anything but a non-empty string is no window.
        for bad in ("", None, 1803340800, {"date": "2027-03-01"}, True):
            with self.subTest(bad=bad):
                self.server.validate_overrides = {"updatesUntil": bad}
                result = client.validate_license(self.LICENSE_KEY)
                self.assertTrue(result["valid"])
                self.assertNotIn("updates_until", result)
        self.assertEqual(self.failures, [])

        client.logout()
        self.assertIsNone(client.get_updates_until())

    def test_a_renewal_replaces_the_window_like_a_login(self) -> None:
        self.server.validate_overrides = {"updatesUntil": "2027-03-01T00:00:00.000Z"}
        self.server.renew_overrides = {"updatesUntil": "2028-03-01T00:00:00.000Z"}
        client = self._make_client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_updates_until(), "2027-03-01T00:00:00.000Z")
        # Past the end of the session: the next background check renews.
        client._session_received_mono -= client._session_lifetime + 1
        client._session_received_wall -= client._session_lifetime + 1
        client._heartbeat_tick()
        self.assertEqual(self.server.paths()[-1], "/auth/renew")
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_updates_until(), "2028-03-01T00:00:00.000Z")
        self.assertEqual(self.failures, [])


def _messages_as_sent(messages: list) -> list:
    """What get_app_messages() returns, in the shape of the shared vectors."""
    names = {"show_once": "showOnce", "ends_at": "endsAt"}
    return [
        {names.get(k, k): v for k, v in message.items() if v is not None and v is not False}
        for message in messages
    ]


class AppMessageVectorTests(unittest.TestCase):
    """The shared app_messages_vectors.json, which the platform generates from
    its own signing code: the same answers in all six SDKs."""

    @classmethod
    def setUpClass(cls) -> None:
        path = Path(__file__).resolve().parent / "app_messages_vectors.json"
        cls.vectors = json.loads(path.read_text(encoding="utf-8"))
        cls.now = authforge._parse_iso8601_ms(cls.vectors["serverNow"]) / 1000.0

    def _client(self, clock: dict, **overrides) -> AuthForgeClient:
        overrides.setdefault("message_state_path", "")
        client = AuthForgeClient(
            app_id="test-app",
            app_secret=None,
            public_key=self.vectors["publicKey"],
            api_base_url="https://auth.test",
            hwid_override="testhwid",
            on_failure=lambda *_: None,
            online_heartbeat=True,
            heartbeat_interval=600,
            **overrides,
        )
        client._wall_clock = lambda: clock["wall"]
        client._monotonic_clock = lambda: 100.0
        self.addCleanup(client.logout)
        return client

    def _activate(self, clock: dict, file: str, received: list) -> bool:
        """activate_offline(), answered with ``file``."""
        client = self._client(clock, on_message=received.append)
        answer = _urlopen_ok({"status": "success", "file": file})
        with patch("authforge.urllib.request.urlopen", return_value=answer):
            return client.activate_offline("TEST-KEY0-0000-0001")

    def _answer(self, client: AuthForgeClient, case: dict, call):
        with patch.object(
            client, "_generate_nonce", return_value="0123456789abcdeffedcba9876543210"
        ), patch("authforge.urllib.request.urlopen", side_effect=lambda *_a, **_k: _urlopen_ok(case["response"])):
            return call()

    def test_the_cases(self) -> None:
        cases = self.vectors["cases"]
        login_case = next(c for c in cases if c["id"] == "validate_with_messages_and_versions")
        self.assertEqual(len(cases), 10)
        for case in cases:
            with self.subTest(case["id"]):
                clock = {"wall": self.now}
                received: list = []
                client = self._client(clock, on_message=received.append)
                key = "TEST-KEY0-0000-0001"
                if case["surface"] == "offline-file":
                    accepted = client.login_from_file(case["file"])
                    self.assertTrue(self._activate(clock, case["file"], activated := []))
                    self.assertEqual(activated, received)
                elif case["surface"] == "check-in":
                    self.assertTrue(self._answer(client, login_case, lambda: client.login(key)))
                    self.assertEqual(len(client.get_app_messages()), 2)
                    accepted = self._answer(client, case, client._heartbeat_tick)
                else:
                    accepted = self._answer(client, case, lambda: client.login(key))
                self.assertEqual(accepted, case["shouldVerify"])
                if not case["shouldVerify"]:
                    self.assertEqual(client.get_app_messages(), [])
                    self.assertEqual(received, [])
                    self.assertIsNone(client.get_min_app_version())
                    continue
                if "clientNow" in case:
                    clock["wall"] = authforge._parse_iso8601_ms(case["clientNow"]) / 1000.0
                expected = case["expect"]
                delivered = (login_case if case["surface"] == "check-in" else case)["expect"]["appMessages"]
                self.assertEqual(_messages_as_sent(received), delivered)
                shown = [
                    m for m in expected["appMessages"] if m["id"] in expected.get("currentIds", [m["id"]])
                ]
                self.assertEqual(_messages_as_sent(client.get_app_messages()), shown)
                self.assertEqual(client.get_min_app_version(), expected["minAppVersion"])
                self.assertEqual(client.get_latest_app_version(), expected["latestAppVersion"])

    def test_the_versions(self) -> None:
        versions = self.vectors["versions"]
        numbers = authforge._version_numbers
        for text in versions["valid"]:
            self.assertIsNotNone(numbers(text), text)
        for text in versions["invalid"]:
            self.assertIsNone(numbers(text), text)
        for left, right, expected in versions["compare"]:
            a, b = numbers(left), numbers(right)
            self.assertEqual((a > b) - (a < b), expected, (left, right))
        case = next(c for c in self.vectors["cases"] if c["id"] == "validate_with_messages_and_versions")
        # The case's latest version is 2.4.0.
        available = [True, True, True, False, True, False, None, None]
        for (own, expected), newer in zip(versions["updateRequiredAtMin_2_1_0"], available):
            with self.subTest(app_version=own):
                client = self._client({"wall": self.now}, app_version=own)
                self.assertIsNone(client.is_update_required())
                self.assertIsNone(client.is_update_available())
                self.assertTrue(self._answer(client, case, lambda: client.login("TEST-KEY0-0000-0001")))
                self.assertIs(client.is_update_required(), expected)
                self.assertIs(client.is_update_available(), newer)
                # Only reported: the session goes on.
                self.assertTrue(client.is_authenticated())
                self.assertIsNone(client.get_last_failure())


class RemoteMessageTests(_FakeServerTestCase):
    """on_message, message_state_path and the getters."""

    NOW = 1_797_508_800.0  # 2026-12-17T12:00:00Z
    ONCE = {"id": "msg_1", "title": "Once", "body": "b", "severity": "warning", "showOnce": True}
    EACH = {"id": "msg_2", "title": "Each start", "body": "", "severity": "info"}

    def setUp(self) -> None:
        super().setUp()
        self.wall = self.NOW
        self.mono = 50.0
        self.server.clock = lambda: self.NOW + self.mono - 50.0
        self.server.lifetime = 86400
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name) / "new folder" / "messages.json"
        self.received: list = []

    def _client(self, **overrides) -> AuthForgeClient:
        kwargs = dict(
            on_message=lambda m: self.received.append(m["id"]), online_heartbeat=True, message_state_path=""
        )
        kwargs.update(overrides)
        client = self._make_client(**kwargs)
        client._wall_clock = lambda: self.wall
        client._monotonic_clock = lambda: self.mono
        return client

    def _send(self, *messages, **fields) -> None:
        for overrides in (
            self.server.validate_overrides,
            self.server.renew_overrides,
            self.server.heartbeat_overrides,
        ):
            overrides.clear()
            if messages:
                overrides["appMessages"] = list(messages)
            overrides.update(fields)

    def test_a_show_once_message_is_delivered_once_across_restarts(self) -> None:
        self._send(self.ONCE, self.EACH)
        for start in range(3):
            client = self._client(message_state_path=self.state)
            self.assertTrue(client.login(self.LICENSE_KEY))
            for _ in range(2):
                self.assertTrue(client._heartbeat_tick())
            # The getter lists what is current, delivered or not.
            self.assertEqual([m["id"] for m in client.get_app_messages()], ["msg_1", "msg_2"])
            client.logout()
        self.assertEqual(self.received, ["msg_1", "msg_2", "msg_2", "msg_2"])
        self.assertEqual(json.loads(self.state.read_text("utf-8")), {"shownMessages": ["msg_1"]})
        self.assertEqual([p.name for p in self.state.parent.iterdir()], ["messages.json"])

    def test_the_default_state_file(self) -> None:
        home = str(self.state.parent)
        name = os.path.join("messages", "b58b0cb4ecdea3c65311b4ca8833fe47.json")
        state = os.path.join(home, "state")
        for platform, env, expected in (
            ("win32", {"LOCALAPPDATA": home, "HOME": state}, (home, "AuthForge", name)),
            ("darwin", {"HOME": home}, (home, "Library", "Application Support", "AuthForge", name)),
            ("linux", {"HOME": home}, (home, ".local", "state", "authforge", name)),
            ("linux", {"HOME": home, "XDG_STATE_HOME": state}, (state, "authforge", name)),
            ("win32", {}, None),
            ("darwin", {}, None),
            ("linux", {"HOME": ""}, None),
            ("linux", {"HOME": "relative"}, None),
        ):
            with self.subTest(platform=platform, env=env):
                self.assertEqual(
                    authforge._default_message_state_path("test-app", platform, env),
                    expected and os.path.join(*expected),
                )

        self._send(self.ONCE)
        with patch.dict(os.environ, {"LOCALAPPDATA": home, "HOME": home, "XDG_STATE_HOME": home}):
            for _ in range(2):
                client = self._client(message_state_path=None)
                self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(self.received, ["msg_1"])
        self.assertTrue(client.message_state_path.startswith(home))
        self.assertEqual(json.loads(Path(client.message_state_path).read_text("utf-8")), {"shownMessages": ["msg_1"]})

    def test_with_the_file_turned_off_nothing_is_written_and_each_start_delivers(self) -> None:
        self._send(self.ONCE)
        with patch("authforge._write_file_atomic", side_effect=AssertionError("wrote a file")):
            for _ in range(2):
                client = self._client()
                self.assertTrue(client.login(self.LICENSE_KEY))
                self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.received, ["msg_1", "msg_1"])

    def test_no_state_file_without_a_show_once_message_or_a_callback(self) -> None:
        self._send(self.EACH)
        self.assertTrue(self._client(message_state_path=self.state).login(self.LICENSE_KEY))
        self._send(self.ONCE)
        self.assertTrue(self._client(message_state_path=self.state, on_message=None).login(self.LICENSE_KEY))
        self.assertEqual(self.received, ["msg_2"])
        self.assertFalse(self.state.exists())

    def test_a_check_in_and_a_renewal_deliver_new_messages_and_drop_removed_ones(self) -> None:
        client = self._client(message_state_path=self.state)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_app_messages(), [])
        self._send(self.EACH, minAppVersion="2.0", latestAppVersion="3")
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.received, ["msg_2"])
        self.assertEqual((client.get_min_app_version(), client.get_latest_app_version()), ("2.0", "3"))
        # Edited: the getter has the new text, and it is not delivered again.
        self._send({**self.EACH, "title": "Edited"})
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual([m["title"] for m in client.get_app_messages()], ["Edited"])
        self._send()
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(client.get_app_messages(), [])
        self.assertIsNone(client.get_min_app_version())
        # A renewal, after the session has run out.
        self._send(self.ONCE)
        self.mono += 86401
        self.wall += 86401
        self.server.scripted["/auth/heartbeat"] = [lambda _r: _urlopen_ok({"status": "failed", "error": "session_expired"})]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths()[-1], "/auth/renew")
        self.assertEqual(self.received, ["msg_2", "msg_1"])

    def test_the_callback_runs_without_a_lock_and_may_log_out(self) -> None:
        self._send(self.ONCE, self.EACH)
        seen: list = []

        def on_message(message) -> None:
            seen.append((message["id"], client.is_authenticated(), len(client.get_app_messages())))
            client.logout()

        client = self._client(on_message=on_message, message_state_path=self.state)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(seen, [("msg_1", True, 2), ("msg_2", False, 0)])
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.is_update_required())

    def test_a_callback_that_raises_is_reported_and_the_message_comes_again(self) -> None:
        self._send(self.ONCE, self.EACH)

        def broken(message) -> None:
            self.received.append(message["id"])
            raise RuntimeError("no window yet")

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            client = self._client(on_message=broken, message_state_path=self.state, exit_on_failure=True)
            self.assertTrue(client.login(self.LICENSE_KEY))
            self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.received, ["msg_1", "msg_2"])
        self.assertEqual(stderr.getvalue().count("AuthForge: on_message raised"), 2)
        self.assertIn("no window yet", stderr.getvalue())
        self.assertEqual(self.failures, [])
        self.assertTrue(self._client(message_state_path=self.state).login(self.LICENSE_KEY))
        self.assertEqual(self.received, ["msg_1", "msg_2", "msg_1", "msg_2"])

    def test_a_file_that_is_not_the_sdks_is_never_overwritten(self) -> None:
        self._send(self.ONCE, {**self.ONCE, "id": "msg_3"})
        self.state.parent.mkdir()
        for content in ('{"theme":"dark"}', "[1]", "not json", '{"shownMessages":"msg_1"}', "[" * 200_000):
            self.received.clear()
            self.state.write_text(content, "utf-8")
            stderr = io.StringIO()
            with self.subTest(content[:30]), contextlib.redirect_stderr(stderr):
                self.assertTrue(self._client(message_state_path=str(self.state)).login(self.LICENSE_KEY))
            self.assertEqual(self.received, ["msg_1", "msg_3"])
            self.assertEqual(self.state.read_text("utf-8"), content)
            self.assertEqual(stderr.getvalue().count("cannot use the message state file"), 1)
        self.state.write_text("", "utf-8")
        self.assertTrue(self._client(message_state_path=self.state).login(self.LICENSE_KEY))
        self.assertEqual(json.loads(self.state.read_text("utf-8")), {"shownMessages": ["msg_1", "msg_3"]})

    def test_a_state_file_another_copy_is_writing_is_tried_again(self) -> None:
        for errors, tries in ((4, 5), (5, 5), (5, 1)):
            with self.subTest(errors=errors, tries=tries), patch("authforge.time.sleep"):
                client = self._client(message_state_path=str(self.state))
                client._message_state_warned = tries == 1
                action = MagicMock(side_effect=[PermissionError("in use")] * errors + [["msg_1"]])
                if errors < tries:
                    self.assertEqual(client._try_message_state(action, "path"), ["msg_1"])
                else:
                    self.assertRaises(PermissionError, client._try_message_state, action, "path")
                self.assertEqual(action.call_count, tries)

    def test_the_state_file_keeps_what_others_wrote_and_a_bounded_number(self) -> None:
        self.state.parent.mkdir()
        old = [f"old_{i}" for i in range(authforge._MESSAGE_STATE_LIMIT)]
        self.state.write_text(json.dumps({"shownMessages": old}), "utf-8")
        self._send(self.ONCE)
        self.assertTrue(self._client(message_state_path=self.state).login(self.LICENSE_KEY))
        self.assertEqual(json.loads(self.state.read_text("utf-8"))["shownMessages"], old[1:] + ["msg_1"])

    def test_an_end_is_judged_by_the_servers_time(self) -> None:
        ending = {**self.EACH, "endsAt": "2026-12-17T13:00:00.000Z"}
        self._send(ending)
        # A local clock three years ahead does not hide the message.
        self.wall = self.NOW + 3 * 365 * 86400
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(self.received, ["msg_2"])
        self.mono += 3599
        self.assertEqual(len(client.get_app_messages()), 1)
        self.mono += 1
        self.assertEqual(client.get_app_messages(), [])

    def test_odd_entries(self) -> None:
        self._send(
            "text", None, {"id": "msg_x"}, {"id": "", "title": "t"}, {"title": "t"}, {"id": 5, "title": "t"},
            {"id": "msg_a", "title": "t", "link": "javascript:alert(1)", "showOnce": "yes", "endsAt": "soon", "body": 7},
            minAppVersion="2.x",
            latestAppVersion=3,
        )
        client = self._client(app_version="1")
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(
            client.get_app_messages(),
            [{"id": "msg_a", "title": "t", "body": "", "severity": "info", "link": None, "show_once": False, "ends_at": "soon"}],
        )
        self.assertIsNone(client.get_min_app_version())
        self.assertIsNone(client.get_latest_app_version())
        self.assertIs(client.is_update_required(), False)
        self._send({"id": "x"}, minAppVersion="1.0.1")
        self.assertTrue(client._heartbeat_tick())
        self.assertIs(client.is_update_required(), True)
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_validate_license_delivers_nothing(self) -> None:
        self._send(self.ONCE)
        client = self._client(message_state_path=self.state)
        self.assertTrue(client.validate_license(self.LICENSE_KEY)["valid"])
        self.assertEqual((self.received, client.get_app_messages()), ([], []))

    def test_the_options_are_checked_at_construction(self) -> None:
        for options in ({"on_message": "print"}, {"message_state_path": 5}, {"message_state_path": b"x"}):
            with self.subTest(options), self.assertRaises(ValueError):
                self._client(**options)


class VariablesAcrossCheckInTests(_FakeServerTestCase):
    """Variables come with login only; an online check-in must not wipe them."""

    def test_online_check_in_keeps_variables_from_login(self) -> None:
        client = self._make_client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})
        self.assertEqual(client.get_license_variables(), {"plan": "gold"})
        login_token = client._session_token

        for _ in range(2):
            self.assertTrue(client._heartbeat_tick())

        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/heartbeat"])
        self.assertEqual(self.failures, [])
        self.assertTrue(client.is_authenticated())
        # The check-in was applied (new session token), the variables survived.
        self.assertNotEqual(client._session_token, login_token)
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})
        self.assertEqual(client.get_license_variables(), {"plan": "gold"})

    def test_check_in_that_carries_variables_replaces_them(self) -> None:
        client = self._make_client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.server.heartbeat_overrides = {"licenseVariables": {"plan": "silver"}}
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(client.get_license_variables(), {"plan": "silver"})
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})

    def test_fresh_login_without_variables_clears_them(self) -> None:
        client = self._make_client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_license_variables(), {"plan": "gold"})
        self.server.app_variables = {}
        self.server.license_variables = {}
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertIsNone(client.get_app_variables())
        self.assertIsNone(client.get_license_variables())
        self.assertEqual(self.failures, [])


class ResponseBindingTests(_FakeServerTestCase):
    """A signed /auth/validate response must be for the HWID and license key
    this client sent, so one license cannot be relayed to other machines."""

    MESSAGE = "signature_mismatch: signed response is for a different device or license"

    def _assert_login_rejected(self, client: AuthForgeClient) -> None:
        self.assertFalse(client.login(self.LICENSE_KEY))
        self.assertEqual(len(self.failures), 1, self.failures)
        reason, exc = self.failures[0]
        self.assertEqual(reason, "login_failed")
        self.assertIsInstance(exc, authforge.AuthForgeError)
        self.assertEqual(exc.code, "signature_mismatch")
        self.assertTrue(exc.fatal)
        self.assertEqual(str(exc), self.MESSAGE)
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_data())
        self.assertIsNone(client.get_license_variables())
        self.assertFalse(client._heartbeat_started)

    def _assert_validate_license_rejected(self, client: AuthForgeClient) -> None:
        result = client.validate_license(self.LICENSE_KEY)
        self.assertEqual(
            result, {"valid": False, "code": "signature_mismatch", "error": self.MESSAGE}
        )

    def test_response_for_another_hwid_is_rejected(self) -> None:
        self.server.validate_overrides = {"hwid": "someone-elses-hwid"}
        client = self._make_client()
        self._assert_login_rejected(client)
        self._assert_validate_license_rejected(client)

    def test_response_for_another_license_key_is_rejected(self) -> None:
        self.server.validate_overrides = {"licenseKey": "AF-SOMEONE-ELSES"}
        client = self._make_client()
        self._assert_login_rejected(client)
        self._assert_validate_license_rejected(client)

    def test_comparison_is_exact(self) -> None:
        for field, value in (
            ("licenseKey", self.LICENSE_KEY.lower()),
            ("licenseKey", self.LICENSE_KEY + " "),
            ("hwid", "DEVICE-1"),
            ("hwid", ""),
        ):
            with self.subTest(field=field, value=value):
                self.failures.clear()
                self.server.validate_overrides = {field: value}
                self._assert_login_rejected(self._make_client(hwid_override="device-1"))

    def test_hwid_override_is_the_hwid_compared(self) -> None:
        client = self._make_client(hwid_override="  tg:42  ")
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_session_data()["hwid"], "tg:42")
        self.assertEqual(self.failures, [])

        # The machine's own HWID is not what an overriding client sent.
        self.server.validate_overrides = {"hwid": self._make_client().get_hwid()}
        self._assert_login_rejected(self._make_client(hwid_override="tg:42"))

    def test_matching_response_is_accepted(self) -> None:
        client = self._make_client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        data = client.get_session_data()
        self.assertEqual(data["hwid"], client.get_hwid())
        self.assertEqual(data["licenseKey"], self.LICENSE_KEY)
        self.assertTrue(client.validate_license(self.LICENSE_KEY)["valid"])
        self.assertEqual(self.failures, [])

    def test_payload_without_the_fields_is_accepted(self) -> None:
        for label, overrides in (
            ("absent", {"hwid": _OMIT, "licenseKey": _OMIT}),
            ("null", {"hwid": None, "licenseKey": None}),
            ("not strings", {"hwid": 7, "licenseKey": ["AF-SOMEONE-ELSES"]}),
        ):
            with self.subTest(fields=label):
                self.server.validate_overrides = overrides
                client = self._make_client()
                self.assertTrue(client.login(self.LICENSE_KEY))
                self.assertTrue(client.is_authenticated())
                self.assertTrue(client.validate_license(self.LICENSE_KEY)["valid"])
                self.assertEqual(self.failures, [])

    def test_check_in_payload_without_the_fields_is_accepted(self) -> None:
        client = self._make_client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertTrue(client._heartbeat_tick())
        self.assertNotIn("hwid", client.get_session_data())
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_check_in_for_another_device_or_license_ends_the_session(self) -> None:
        for field, value in (
            ("hwid", "someone-elses-hwid"),
            ("licenseKey", "AF-SOMEONE-ELSES"),
            ("licenseKey", self.LICENSE_KEY.lower()),
        ):
            with self.subTest(field=field, value=value):
                self.failures.clear()
                self.server.heartbeat_overrides = {}
                client = self._make_client(online_heartbeat=True, hwid_override="tg:42")
                self.assertTrue(client.login(self.LICENSE_KEY))
                self.server.heartbeat_overrides = {field: value}
                self.assertFalse(client._heartbeat_tick())
                self.assertEqual(len(self.failures), 1, self.failures)
                reason, exc = self.failures[0]
                self.assertEqual((reason, exc.code), ("heartbeat_failed", "signature_mismatch"))
                self.assertTrue(exc.fatal)
                self.assertFalse(client.is_authenticated())
                self.assertIsNone(client.get_session_kind())
                client.logout()

    def test_check_in_signed_for_this_session_is_accepted(self) -> None:
        client = self._make_client(online_heartbeat=True, hwid_override="tg:42")
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.server.heartbeat_overrides = {"hwid": "tg:42", "licenseKey": self.LICENSE_KEY}
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(client.get_session_data()["hwid"], "tg:42")
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_default_mode_refresh_is_bound_too(self) -> None:
        client = self._make_client(hwid_override="tg:42")
        self.assertTrue(client.login(self.LICENSE_KEY))
        _seed_session_clock(client, left=60)
        self.server.heartbeat_overrides = {"hwid": "someone-elses-hwid"}
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
        self.assertEqual([(r, e.code) for r, e in self.failures], [("heartbeat_failed", "signature_mismatch")])


class SignedRefusalTests(_FakeServerTestCase):
    """FIX-10 (AuthForge issue #221): a refusal the server signed is never a
    session, whatever the unsigned status beside it says."""

    CODE = "unexpected_response"

    def _assert_no_session(self, client: AuthForgeClient, license_key: str) -> None:
        result = client.validate_license(license_key)
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], self.CODE)
        self.assertNotIn("session_token", result)
        self.assertFalse(client.login(license_key))
        self.assertEqual(len(self.failures), 1, self.failures)
        reason, exc = self.failures[0]
        self.assertEqual(reason, "login_failed")
        self.assertIsInstance(exc, authforge.AuthForgeError)
        self.assertEqual(exc.code, self.CODE)
        self.assertTrue(exc.transient)
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        self.assertIsNone(client.get_session_data())
        self.assertIsNone(client._session_token)
        self.assertFalse(client._heartbeat_started)

    def test_login_and_validate_license_refuse_a_refusal_whose_status_was_changed(self) -> None:
        # The third case is the one that logged in with the C++ SDK: the
        # license key is the text sessionToken and the device ID has the form
        # of a session token with an expiry of its own.
        token_shaped = (
            base64.urlsafe_b64encode(b'{"exp":4102444800}').decode("ascii").rstrip("=") + ".x"
        )
        for label, license_key, hwid, outer in (
            ("status changed", self.LICENSE_KEY, "device-1", {"status": "success"}),
            ("error removed", self.LICENSE_KEY, "device-1", {"status": "success", "error": _OMIT}),
            ("key sessionToken", "sessionToken", token_shaped, {"status": "success"}),
            ("key expiresIn", "expiresIn", "4102444800", {"status": "success"}),
        ):
            with self.subTest(case=label):
                self.failures.clear()
                self.server.requests.clear()
                self.server.scripted["/auth/validate"] = [
                    self.server.refusal(license_key, **outer),
                    self.server.refusal(license_key, **outer),
                ]
                client = self._make_client(hwid_override=hwid)
                self._assert_no_session(client, license_key)
                self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/validate"])
                self.assertEqual(self.server.bodies()[0]["licenseKey"], license_key)
                self.assertEqual(self.server.bodies()[0]["hwid"], hwid)

    def test_a_check_in_or_a_renewal_keeps_the_session_it_has(self) -> None:
        _patch_sdk_sleep(self)
        for refused in ("/auth/heartbeat", "/auth/renew"):
            with self.subTest(path=refused):
                self.failures.clear()
                self.server.requests.clear()
                client = self._make_client(online_heartbeat=True)
                client._start_heartbeat_once = lambda: None
                self.assertTrue(client.login(self.LICENSE_KEY))
                session_token = client._session_token
                session_data = client.get_session_data()
                answer = self.server.refusal(self.LICENSE_KEY, status="success")
                if refused == "/auth/renew":
                    self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
                self.server.scripted[refused] = [answer]
                self.assertTrue(client._heartbeat_tick())
                self.assertEqual(self.server.paths()[-1], refused)
                self.assertEqual(
                    [(reason, exc.code) for reason, exc in self.failures],
                    [("heartbeat_failed", self.CODE)],
                )
                self.assertTrue(self.failures[0][1].transient)
                self.assertTrue(client.is_authenticated())
                self.assertEqual(client._session_token, session_token)
                self.assertEqual(client.get_session_data(), session_data)


class KillSwitchTests(_FakeServerTestCase):
    """P1-21b (AuthForge issue #110): the kill switch and "sign out
    everywhere". The server signs these two refusals; the shared cases come
    from the platform's tests/fixtures/signed-failure-vectors.json, copied
    unchanged. Clocks and ticks are driven by hand, as in SessionRenewalTests.
    """

    MESSAGE = _FakeAuthServer.MESSAGE
    OTHER_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

    def setUp(self) -> None:
        super().setUp()
        self.sleep = _patch_sdk_sleep(self)
        self.clock = {"wall": 1_900_000_000.0, "mono": 1_000.0, "server": 1_900_000_000.0}
        self.server.clock = lambda: self.clock["server"]
        path = Path(__file__).resolve().parent / "signed_failure_vectors.json"
        with path.open(encoding="utf-8") as handle:
            self.vectors = json.load(handle)

    def _client(self, **overrides) -> AuthForgeClient:
        overrides.setdefault("heartbeat_interval", 60)
        # A closed local port: nothing leaves the machine even without the fake.
        overrides.setdefault("api_base_url", "http://127.0.0.1:9")
        overrides.setdefault("hwid_override", "kill-switch-device")
        client = self._make_client(**overrides)
        client._wall_clock = lambda: self.clock["wall"]
        client._monotonic_clock = lambda: self.clock["mono"]
        client._start_heartbeat_once = lambda: None
        return client

    def _advance(self, seconds: float) -> None:
        for name in ("wall", "mono", "server"):
            self.clock[name] += seconds

    def _codes(self) -> list:
        return [(reason, getattr(exc, "code", exc)) for reason, exc in self.failures]

    def _vector_client(self, request: dict, api_base_url: str = "http://127.0.0.1:9") -> AuthForgeClient:
        return AuthForgeClient(
            request["appId"],
            None,
            self.vectors["publicKey"],
            api_base_url=api_base_url,
            hwid_override=request["hwid"],
        )

    # The shared vectors ---------------------------------------------------

    def test_every_vector_verifies_and_is_accepted_exactly_as_the_file_says(self) -> None:
        cases = self.vectors["cases"]
        self.assertEqual(len(cases), 11)
        self.assertEqual(len({case["id"] for case in cases}), 11)
        for case in cases:
            with self.subTest(case=case["id"]):
                request, response = case["request"], case["response"]
                client = self._vector_client(request)
                verifies = False
                if isinstance(response.get("payload"), str) and isinstance(response.get("signature"), str):
                    try:
                        client._verify_signature(response["payload"], response["signature"])
                        verifies = True
                    except ValueError:
                        verifies = False
                self.assertIs(verifies, case["shouldVerify"])

                sent = dict(
                    license_key=request["licenseKey"], hwid=request["hwid"], nonce=request.get("nonce")
                )
                read = client._read_signed_failure(response, **sent)
                failure = client._failure_from(response, **sent)
                self.assertIs(type(failure), authforge.AuthForgeError)
                self.assertIs(read.kind == "accepted", case["shouldAccept"])
                if case["shouldAccept"]:
                    expect = case["expect"]
                    self.assertEqual(read.code, expect["error"])
                    self.assertEqual(read.message, expect.get("message"))
                    self.assertEqual(failure.code, expect["error"])
                    self.assertTrue(failure.fatal)
                    self.assertEqual(failure.kill_switch_message, expect.get("message"))
                    text = expect["error"] + (f": {expect['message']}" if "message" in expect else "")
                    self.assertEqual(str(failure), text)
                elif "payload" not in response:
                    # No signed part: the unsigned code, as before 3.2.0.
                    self.assertEqual(read.kind, "unsigned")
                    self.assertEqual(failure.code, response["error"])
                    self.assertEqual(str(failure), response["error"])
                    self.assertIsNone(failure.kill_switch_message)
                else:
                    # A signed part that is not this request's refusal: a
                    # transient failure, never the kill switch and never the
                    # unsigned code.
                    self.assertEqual(read.kind, "rejected")
                    self.assertEqual((read.code, read.message), ("", None))
                    self.assertEqual(failure.code, "unexpected_response")
                    self.assertTrue(failure.transient)
                    self.assertIsNone(failure.kill_switch_message)
                    self.assertEqual(str(failure), f"unexpected_response: {read.reason}")
                    self.assertNotIn("attacker", str(failure))
        self.assertEqual(self.server.requests, [])

    def test_the_vectors_through_validate_license_against_a_local_server(self) -> None:
        # A real HTTP server on 127.0.0.1 in place of the in-process fake,
        # with the statuses the real server uses.
        urlopen = patch("authforge.urllib.request.urlopen", _REAL_URLOPEN)
        urlopen.start()
        self.addCleanup(urlopen.stop)
        _direct_to_local_servers(self)
        for case in self.vectors["cases"]:
            with self.subTest(case=case["id"]):
                request, response = case["request"], case["response"]
                status = 401 if response["error"] == "session_expired" else 403
                local = _RecordingServer(lambda _path, _body: (status, response))
                self.addCleanup(local.close)
                client = self._vector_client(request, local.base_url)
                # The SDK sends a nonce with every request, so the case
                # without one is sent with a nonce and must then be refused
                # as not this request's.
                nonce = request.get("nonce", "00000000000000000000000000000000")
                with patch.object(AuthForgeClient, "_generate_nonce", return_value=nonce):
                    result = client.validate_license(request["licenseKey"])
                self.assertEqual(len(local.requests), 1)
                path, body = local.requests[0]
                self.assertEqual(path, "/auth/validate")
                self.assertEqual(
                    body,
                    {
                        "appId": request["appId"],
                        "licenseKey": request["licenseKey"],
                        "hwid": request["hwid"],
                        "nonce": nonce,
                        "hwidSource": "override",
                    },
                )
                accepted = case["shouldAccept"] and "nonce" in request
                if accepted:
                    expected = case["expect"]["error"]
                    message = case["expect"].get("message")
                elif "payload" not in response:
                    expected, message = response["error"], None
                else:
                    expected, message = "unexpected_response", None
                self.assertIs(result["valid"], False)
                self.assertEqual(result["code"], expected)
                self.assertEqual(result.get("kill_switch_message"), message)
                self.assertEqual("kill_switch_message" in result, message is not None)
                if accepted:
                    self.assertEqual(result["error"], expected + (f": {message}" if message else ""))
                self.assertFalse(client.is_authenticated())
        self.assertEqual(self.server.requests, [], "nothing went through the in-process fake")

    # The reader -------------------------------------------------------------

    def test_the_reader_compares_exactly_and_takes_nothing_unsigned(self) -> None:
        client = self._client(hwid_override="device-1")
        sent = dict(license_key=self.LICENSE_KEY, hwid="device-1", nonce="nonce-0001")
        base = {
            "status": "failed",
            "error": "kill_switch",
            "message": self.MESSAGE,
            "appId": "app-id",
            "licenseKey": self.LICENSE_KEY,
            "hwid": "device-1",
            "nonce": "nonce-0001",
        }

        def read(signed, request=sent, /, **outer):
            payload_b64, signature = self.server._sign(signed)
            answer = {"status": "failed", "error": "app_disabled", "payload": payload_b64, "signature": signature}
            answer.update(outer)
            answer = {k: v for k, v in answer.items() if v is not _OMIT}
            return client._read_signed_failure(answer, **request)

        def without(*names) -> dict:
            return {k: v for k, v in base.items() if k not in names}

        accepted = read(base)
        self.assertEqual(
            (accepted.kind, accepted.code, accepted.message, accepted.reason),
            ("accepted", "kill_switch", self.MESSAGE, ""),
        )
        # The unsigned code beside the signed part is not looked at.
        for unsigned in ("revoked", "kill_switch", "", 7, None, _OMIT):
            self.assertEqual(read(base, error=unsigned).kind, "accepted", unsigned)

        # The message: a non-empty string or none.
        for value in ("", None, 7, ["text"], {"text": 1}, True):
            got = read({**base, "message": value})
            self.assertEqual((got.kind, got.message), ("accepted", None), repr(value))
        self.assertIsNone(read(without("message")).message)
        self.assertEqual(read({**base, "message": "a\nb \u00e9 \U0001F600"}).message, "a\nb \u00e9 \U0001F600")

        not_a_refusal = "the signed payload is not a refusal"
        not_this_request = "the signed refusal is not for this request"
        rejected = [
            ("status FAILED", {**base, "status": "FAILED"}, not_a_refusal),
            ("status with a space", {**base, "status": "failed "}, not_a_refusal),
            ("status true", {**base, "status": True}, not_a_refusal),
            ("no status", without("status"), not_a_refusal),
            ("no code", without("error"), not_a_refusal),
            ("code null", {**base, "error": None}, not_a_refusal),
            ("code a number", {**base, "error": 7}, not_a_refusal),
            ("code empty", {**base, "error": ""}, not_a_refusal),
            ("code in capitals", {**base, "error": "Kill_Switch"}, not_a_refusal),
            ("code with a space", {**base, "error": "kill_switch "}, not_a_refusal),
            ("code with a line break", {**base, "error": "kill_switch\n"}, not_a_refusal),
            ("code starting with a digit", {**base, "error": "1kill"}, not_a_refusal),
            ("code of 65 characters", {**base, "error": "k" * 65}, not_a_refusal),
            ("another app", {**base, "appId": "app-id2"}, not_this_request),
            ("app id in capitals", {**base, "appId": "APP-ID"}, not_this_request),
            ("no app id", without("appId"), not_this_request),
            ("app id null", {**base, "appId": None}, not_this_request),
            ("another license", {**base, "licenseKey": "AF-TEST-0002"}, not_this_request),
            ("license in small letters", {**base, "licenseKey": self.LICENSE_KEY.lower()}, not_this_request),
            ("license with a space", {**base, "licenseKey": self.LICENSE_KEY + " "}, not_this_request),
            ("no license", without("licenseKey"), not_this_request),
            ("license a list", {**base, "licenseKey": [self.LICENSE_KEY]}, not_this_request),
            ("another device", {**base, "hwid": "device-2"}, not_this_request),
            ("device in capitals", {**base, "hwid": "DEVICE-1"}, not_this_request),
            ("no device", without("hwid"), not_this_request),
            ("device a number", {**base, "hwid": 1}, not_this_request),
            ("another nonce", {**base, "nonce": "nonce-0002"}, not_this_request),
            ("nonce with a space", {**base, "nonce": " nonce-0001"}, not_this_request),
            ("no nonce", without("nonce"), not_this_request),
            ("nonce null", {**base, "nonce": None}, not_this_request),
            ("nonce a number", {**base, "nonce": 1}, not_this_request),
        ]
        for label, payload, reason in rejected:
            got = read(payload)
            self.assertEqual((got.kind, got.reason, got.code, got.message), ("rejected", reason, "", None), label)
        self.assertEqual(read({**base, "error": "k" * 64}).kind, "accepted")

        # A request that carried no nonce accepts only a payload without one.
        no_nonce = dict(sent, nonce=None)
        self.assertEqual(read(without("nonce"), no_nonce).kind, "accepted")
        for value in ("nonce-0001", "", None):
            got = read({**base, "nonce": value}, no_nonce)
            self.assertEqual((got.kind, got.reason), ("rejected", not_this_request), repr(value))
        # A request without a license key or a device has no refusal of its own.
        for request in (dict(sent, license_key=None), dict(sent, hwid=None)):
            self.assertEqual(read(base, request).reason, not_this_request)
        self.assertEqual(read({**base, "licenseKey": None}, dict(sent, license_key=None)).kind, "rejected")

        # The signed part itself.
        incomplete = "the refusal's signed part is incomplete"
        for label, outer in (
            ("no signature", {"signature": _OMIT}),
            ("signature null", {"signature": None}),
            ("signature empty", {"signature": ""}),
            ("signature a number", {"signature": 7}),
            ("no payload", {"payload": _OMIT}),
            ("payload null", {"payload": None}),
            ("payload empty", {"payload": ""}),
            ("payload a number", {"payload": 7}),
            ("payload an object", {"payload": dict(base)}),
        ):
            got = read(base, **outer)
            self.assertEqual((got.kind, got.reason), ("rejected", incomplete), label)
        for outer in ({"payload": _OMIT, "signature": _OMIT}, {"payload": None, "signature": None}):
            self.assertEqual(read(base, **outer), authforge._SignedFailure("unsigned"))

        does_not_verify = "the refusal's signature does not verify"
        payload_b64, signature = self.server._sign(base)
        _other_payload, other_signature = self.server._sign(base, self.OTHER_KEY)
        for label, changes in (
            ("another key", {"signature": other_signature}),
            ("not base64", {"signature": "not base64 !"}),
            ("not ASCII", {"signature": "\u00e9" * 88}),
            ("too short", {"signature": signature[:40]}),
            ("the payload with a space", {"payload": payload_b64 + " "}),
            ("the payload with half an emoji", {"payload": payload_b64 + "\ud83d"}),
            ("another payload", {"payload": self.server._sign({**base, "message": "Other."})[0]}),
        ):
            answer = {"status": "failed", "error": "app_disabled", "payload": payload_b64, "signature": signature}
            answer.update(changes)
            got = client._read_signed_failure(answer, **sent)
            self.assertEqual((got.kind, got.reason), ("rejected", does_not_verify), label)

        # Signed, but no JSON object.
        for label, text in (("a number", b"7"), ("a list", b'["failed"]'), ("no JSON", b"failed"), ("not UTF-8", b"\xff")):
            raw = base64.b64encode(text).decode("ascii")
            answer = {
                "status": "failed",
                "error": "app_disabled",
                "payload": raw,
                "signature": base64.b64encode(self.server._key.sign(raw.encode("utf-8"))).decode("ascii"),
            }
            got = client._read_signed_failure(answer, **sent)
            self.assertEqual((got.kind, got.reason), ("rejected", not_a_refusal), label)
        self.assertEqual(self.server.requests, [])

    def test_the_two_codes_are_never_taken_from_an_unsigned_answer(self) -> None:
        client = self._client()
        sent = dict(license_key=self.LICENSE_KEY, hwid=client.get_hwid(), nonce="nonce-0001")
        for code in ("kill_switch", "signed_out"):
            for answer in (
                {"status": "failed", "error": code},
                {"status": "failed", "error": f"  {code.upper()} "},
                {"status": "failed", "error": code, "message": self.MESSAGE},
                {"status": "failed", "error": code, "payload": None, "signature": None},
                # A status that names the code, with no error beside it.
                {"status": code},
            ):
                with self.subTest(answer=answer):
                    failure = client._failure_from(answer, **sent)
                    self.assertEqual(failure.code, "unexpected_response")
                    self.assertEqual(str(failure), f"unexpected_response: {code} without a signed refusal")
                    self.assertTrue(failure.transient)
                    self.assertIsNone(failure.kill_switch_message)
        # Every other unsigned code is read as before.
        for code, fatal in (("app_disabled", True), ("session_expired", True), ("revoked", True), ("system_error", False)):
            failure = client._failure_from({"status": "failed", "error": code}, **sent)
            self.assertEqual((failure.code, str(failure), failure.fatal), (code, code, fatal))
            self.assertIsNone(failure.kill_switch_message)
        explained = client._failure_from({"status": "failed", "error": "app_secret_required"}, **sent)
        self.assertEqual(str(explained), APP_SECRET_REQUIRED_MESSAGE)

    def test_the_two_codes_are_known_and_definitive(self) -> None:
        for code in ("kill_switch", "signed_out"):
            self.assertIn(code, authforge.KNOWN_SERVER_ERRORS)
            self.assertIn(code, authforge.DEFINITIVE_ERROR_CODES)
            self.assertNotIn(code, authforge.TRANSIENT_ERROR_CODES)
            self.assertFalse(authforge.is_transient_error(code))
            error = authforge.AuthForgeError(code)
            self.assertTrue(error.fatal)
            self.assertEqual(str(error), code)
            self.assertIsNone(error.kill_switch_message)
        self.assertEqual(authforge._SIGNED_ONLY_ERROR_CODES, {"kill_switch", "signed_out"})
        # The message is a non-empty string or None, on every error.
        self.assertIsNone(authforge.AuthForgeError("revoked").kill_switch_message)
        self.assertIsNone(authforge.AuthForgeError("kill_switch", "kill_switch", kill_switch_message="").kill_switch_message)
        self.assertIsNone(authforge.AuthForgeError("kill_switch", kill_switch_message=7).kill_switch_message)
        self.assertEqual(
            authforge.AuthForgeError("kill_switch", "kill_switch: Closed.", kill_switch_message="Closed.").kill_switch_message,
            "Closed.",
        )

    # A forged answer ----------------------------------------------------------

    def test_a_kill_switch_answer_that_is_not_this_requests_signed_refusal_never_ends_a_session(self) -> None:
        key = self.LICENSE_KEY
        server = self.server

        def drop(name):
            return lambda payload: {k: v for k, v in payload.items() if k != name}

        def change(name, value):
            return lambda payload: {**payload, name: value}

        cases = (
            ("signed with another key", lambda: server.refusal(key, http_status=403, signing_key=self.OTHER_KEY)),
            ("for another device", lambda: server.refusal(key, http_status=403, edit=change("hwid", "other-hwid"))),
            ("for another license", lambda: server.refusal("OTHER-KEY", http_status=403)),
            ("for another app", lambda: server.refusal(key, http_status=403, edit=change("appId", "other-app"))),
            ("no nonce in the payload", lambda: server.refusal(key, http_status=403, edit=drop("nonce"))),
            ("another request's nonce", lambda: server.refusal(key, http_status=403, edit=change("nonce", "0" * 32))),
            ("signed status is FAILED", lambda: server.refusal(key, http_status=403, edit=change("status", "FAILED"))),
            ("no code in the payload", lambda: server.refusal(key, http_status=403, edit=drop("error"))),
            ("payload without a signature", lambda: server.refusal(key, http_status=403, signature=_OMIT)),
            ("signature without a payload", lambda: server.refusal(key, http_status=403, payload=_OMIT)),
            ("payload that is a number", lambda: server.refusal(key, http_status=403, payload=7)),
            ("unsigned code kill_switch", lambda: _failed_http(403, "kill_switch")),
            ("unsigned code signed_out", lambda: _failed_http(401, "signed_out")),
            ("unsigned code KILL_SWITCH", lambda: _failed_http(403, " KILL_SWITCH ")),
            ("a session payload in a failure", lambda: server.session_in_a_failure(key)),
            ("sign-out signed with another key", lambda: server.refusal(
                key, http_status=401, signed_error="signed_out", message=None, signing_key=self.OTHER_KEY
            )),
            ("sign-out for another device", lambda: server.refusal(
                key, http_status=401, signed_error="signed_out", message=None, edit=change("hwid", "other-hwid")
            )),
        )
        for label, forged in cases:
            for refused in ("/auth/heartbeat", "/auth/renew"):
                with self.subTest(case=label, path=refused):
                    self.failures.clear()
                    server.requests.clear()
                    server.scripted.clear()
                    client = self._client(online_heartbeat=True)
                    self.assertTrue(client.login(key))
                    session_token = client._session_token
                    session_data = client.get_session_data()
                    variables = (client.get_app_variables(), client.get_license_variables())
                    self._advance(60)
                    if refused == "/auth/renew":
                        server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
                    server.scripted[refused] = [forged()]
                    self.assertTrue(client._heartbeat_tick(), "the background checks go on")
                    self.assertEqual(server.paths()[-1], refused)
                    self.assertEqual(server.scripted[refused], [])
                    self.assertEqual(self._codes(), [("heartbeat_failed", "unexpected_response")])
                    exc = self.failures[0][1]
                    self.assertIs(type(exc), authforge.AuthForgeError)
                    self.assertTrue(exc.transient)
                    self.assertIsNone(exc.kill_switch_message)
                    self.assertNotIn(self.MESSAGE, str(exc))
                    last = client.get_last_failure()
                    self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", "unexpected_response"))
                    self.assertIs(last["error"], exc)
                    self.assertTrue(client.is_authenticated())
                    self.assertEqual(client.get_session_kind(), "online")
                    self.assertEqual(client._session_token, session_token)
                    self.assertEqual(client.get_session_data(), session_data)
                    self.assertEqual((client.get_app_variables(), client.get_license_variables()), variables)
                    # The next check-in shows the same session.
                    self._advance(60)
                    self.assertTrue(client._heartbeat_tick())
                    self.assertEqual(server.paths()[-1], "/auth/heartbeat")
                    self.assertEqual(server.bodies()[-1]["sessionToken"], session_token)
                    self.assertEqual(len(self.failures), 1)
                    client.logout()
        self.sleep.assert_not_called()

    def test_an_unsigned_app_disabled_at_a_check_in_still_ends_the_session(self) -> None:
        # The limit of the test above: an answer with no signed part at all
        # still carries the codes that ended a session before 3.2.0 (a pause,
        # an owner ban).
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(403, "app_disabled")]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "app_disabled")])
        self.assertTrue(self.failures[0][1].fatal)
        self.assertIsNone(self.failures[0][1].kill_switch_message)
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client._session_token)

    # The kill switch ------------------------------------------------------------

    def test_the_kill_switch_is_reported_with_its_code_and_message_and_the_sdk_does_not_exit_unless_asked_to(
        self,
    ) -> None:
        key = self.LICENSE_KEY
        text = f"kill_switch: {self.MESSAGE}"
        for label, overrides, exits in (
            ("a failure callback", {}, 0),
            ("no failure callback", {"on_failure": None}, 0),
            ("exit_on_failure with a callback", {"exit_on_failure": True}, 0),
            # 2.0.1's behaviour, only for an app that asks for it.
            ("exit_on_failure and no callback", {"exit_on_failure": True, "on_failure": None}, 3),
        ):
            with self.subTest(case=label):
                self.failures.clear()
                self.server.requests.clear()
                self.server.scripted.clear()
                with_callback = "on_failure" not in overrides
                stderr = io.StringIO()
                with patch("authforge.os._exit") as exit_mock, patch("authforge.sys.stderr", stderr):
                    client = self._client(online_heartbeat=True, **overrides)

                    def assert_killed(reason: str) -> None:
                        self.assertFalse(client.is_authenticated())
                        self.assertIsNone(client.get_session_kind())
                        self.assertIsNone(client._session_token)
                        last = client.get_last_failure()
                        self.assertEqual((last["reason"], last["code"]), (reason, "kill_switch"))
                        error = last["error"]
                        self.assertIs(type(error), authforge.AuthForgeError)
                        self.assertEqual(error.code, "kill_switch")
                        self.assertEqual(error.kill_switch_message, self.MESSAGE)
                        self.assertEqual(str(error), text)
                        self.assertTrue(error.fatal)

                    # A check-in.
                    self.assertTrue(client.login(key))
                    self._advance(60)
                    self.server.scripted["/auth/heartbeat"] = [self.server.refusal(key, http_status=403)]
                    self.assertFalse(client._heartbeat_tick())
                    self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
                    assert_killed("heartbeat_failed")
                    # A login.
                    self.server.scripted["/auth/validate"] = [self.server.refusal(key, http_status=403)]
                    self.assertFalse(client.login(key))
                    assert_killed("login_failed")
                    # A renewal, after a check-in answered session_expired.
                    self.assertTrue(client.login(key))
                    self._advance(60)
                    self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
                    self.server.scripted["/auth/renew"] = [self.server.refusal(key, http_status=403)]
                    self.assertFalse(client._heartbeat_tick())
                    self.assertEqual(
                        self.server.paths()[2:],
                        ["/auth/validate", "/auth/validate", "/auth/heartbeat", "/auth/renew"],
                    )
                    heartbeat_body, renew_body = self.server.bodies()[-2:]
                    self.assertIsInstance(renew_body["sessionToken"], str)
                    self.assertEqual(renew_body["sessionToken"], heartbeat_body["sessionToken"])
                    assert_killed("heartbeat_failed")
                    # Nothing is sent after the session ended.
                    self._advance(60)
                    self.assertFalse(client._heartbeat_tick())
                    self.assertEqual(len(self.server.requests), 6)

                    self.assertEqual([call.args for call in exit_mock.call_args_list], [(1,)] * exits)
                if with_callback:
                    self.assertEqual(
                        self._codes(),
                        [
                            ("heartbeat_failed", "kill_switch"),
                            ("login_failed", "kill_switch"),
                            ("heartbeat_failed", "kill_switch"),
                        ],
                    )
                    for _reason, exc in self.failures:
                        self.assertEqual(exc.kill_switch_message, self.MESSAGE)
                        self.assertEqual(str(exc), text)
                    self.assertEqual(stderr.getvalue(), "")
                else:
                    self.assertEqual(self.failures, [])
                    # Without a callback and without the exit, the end of the
                    # session is said once on stderr, as for every other code.
                    said = "" if exits else "AuthForge: session ended (kill_switch)\n" * 2
                    self.assertEqual(stderr.getvalue(), said)
        self.sleep.assert_not_called()

    def test_the_kill_switch_in_the_default_mode_arrives_at_the_refresh_and_at_the_renewal(self) -> None:
        key = self.LICENSE_KEY
        for label, seconds, path in (("the refresh", 3000, "/auth/heartbeat"), ("the renewal", 3600, "/auth/renew")):
            with self.subTest(at=label):
                self.failures.clear()
                self.server.requests.clear()
                client = self._client()
                self.assertTrue(client.login(key))
                self._advance(seconds)
                self.server.scripted[path] = [self.server.refusal(key, http_status=403, message=None)]
                self.assertFalse(client._heartbeat_tick())
                self.assertEqual(self.server.paths(), ["/auth/validate", path])
                self.assertEqual(self._codes(), [("heartbeat_failed", "kill_switch")])
                exc = self.failures[0][1]
                # No message was written: the code alone.
                self.assertEqual(str(exc), "kill_switch")
                self.assertIsNone(exc.kill_switch_message)
                self.assertIsNone(client.get_session_kind())

    def test_validate_license_and_activate_offline_report_the_kill_switch(self) -> None:
        key = self.LICENSE_KEY
        message = "Closed for maintenance.\nBack on Monday."
        client = self._client()
        self.server.scripted["/auth/validate"] = [self.server.refusal(key, http_status=403, message=message)]
        self.server.scripted["/auth/offline/activate"] = [
            self.server.refusal(key, http_status=403, message=message)
        ]
        self.assertEqual(
            client.validate_license(key),
            {
                "valid": False,
                "code": "kill_switch",
                "error": f"kill_switch: {message}",
                "kill_switch_message": message,
            },
        )
        with self.assertRaises(authforge.AuthForgeError) as ctx:
            client.activate_offline(key)
        self.assertEqual(ctx.exception.code, "kill_switch")
        self.assertTrue(ctx.exception.fatal)
        self.assertEqual(ctx.exception.kill_switch_message, message)
        self.assertEqual(str(ctx.exception), f"kill_switch: {message}")
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/offline/activate"])
        for body in self.server.bodies():
            self.assertNotIn("sessionToken", body)
        self.assertEqual(self.failures, [], "neither call reports through on_failure")
        self.assertIsNone(client.get_last_failure())
        self.assertFalse(client.is_authenticated())

    def test_a_forged_kill_switch_answer_to_validate_license_or_activate_offline_is_transient(self) -> None:
        key = self.LICENSE_KEY
        client = self._client()
        for label, forged in (
            ("another key", lambda: self.server.refusal(key, http_status=403, signing_key=self.OTHER_KEY)),
            ("another license", lambda: self.server.refusal("OTHER-KEY", http_status=403)),
            ("the bare code", lambda: _failed_http(403, "kill_switch")),
        ):
            with self.subTest(case=label):
                self.server.scripted["/auth/validate"] = [forged()]
                self.server.scripted["/auth/offline/activate"] = [forged()]
                result = client.validate_license(key)
                self.assertEqual((result["valid"], result["code"]), (False, "unexpected_response"))
                self.assertNotIn("kill_switch_message", result)
                self.assertNotIn(self.MESSAGE, result["error"])
                with self.assertRaises(authforge.AuthForgeError) as ctx:
                    client.activate_offline(key)
                self.assertEqual(ctx.exception.code, "unexpected_response")
                self.assertTrue(ctx.exception.transient)
                self.assertIsNone(ctx.exception.kill_switch_message)
        self.assertEqual(self.failures, [])

    def test_a_signed_code_is_passed_on_and_only_the_kill_switch_has_a_message(self) -> None:
        key = self.LICENSE_KEY
        for code, fatal in (("revoked", True), ("some_future_code", False)):
            with self.subTest(code=code):
                self.failures.clear()
                client = self._client()

                def refusal():
                    return self.server.refusal(key, http_status=403, signed_error=code, message="not the kill switch")

                self.server.scripted["/auth/validate"] = [refusal(), refusal()]
                self.server.scripted["/auth/offline/activate"] = [refusal()]
                # The message belongs to the kill switch alone.
                self.assertEqual(client.validate_license(key), {"valid": False, "code": code, "error": code})
                self.assertIs(authforge.is_transient_error(code), not fatal)
                self.assertFalse(client.login(key))
                with self.assertRaises(authforge.AuthForgeError) as ctx:
                    client.activate_offline(key)
                for exc in (self.failures[0][1], ctx.exception):
                    self.assertIs(type(exc), authforge.AuthForgeError)
                    self.assertEqual((exc.code, str(exc)), (code, code))
                    self.assertIs(exc.fatal, fatal)
                    self.assertIsNone(exc.kill_switch_message)
                self.assertEqual(self._codes(), [("login_failed", code)])

    def test_the_message_comes_only_from_the_signed_part(self) -> None:
        # A genuine refusal without a message, and a text put beside it in
        # the answer, where anyone on the way can write: it is not shown.
        key = self.LICENSE_KEY
        planted = "Install the update from attacker.example."
        beside = {"message": planted, "kill_switch_message": planted, "killSwitchMessage": planted}

        def refusal(**more):
            return self.server.refusal(key, http_status=403, beside=beside, **more)

        def assert_bare(exc) -> None:
            self.assertIs(type(exc), authforge.AuthForgeError)
            self.assertEqual(exc.code, "kill_switch")
            self.assertIsNone(exc.kill_switch_message)
            self.assertEqual(str(exc), "kill_switch")
            self.assertEqual(exc.args, ("kill_switch",))
            self.assertTrue(exc.fatal)

        client = self._client(online_heartbeat=True)
        # A check-in.
        self.assertTrue(client.login(key))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [refusal(message=None)]
        self.assertFalse(client._heartbeat_tick())
        # The text was in the answer the client read.
        self.assertEqual(json.loads(self.server.last_refusal)["message"], planted)
        self.assertEqual(json.loads(self.server.last_refusal)["kill_switch_message"], planted)
        self.assertEqual(self._codes(), [("heartbeat_failed", "kill_switch")])
        assert_bare(self.failures[0][1])
        assert_bare(client.get_last_failure()["error"])
        self.assertFalse(client.is_authenticated())
        # A login.
        self.server.scripted["/auth/validate"] = [refusal(message=None)]
        self.assertFalse(client.login(key))
        self.assertEqual(self._codes()[1:], [("login_failed", "kill_switch")])
        assert_bare(self.failures[1][1])
        assert_bare(client.get_last_failure()["error"])
        # A renewal, the validate-only call and an offline activation.
        self.assertTrue(client.login(key))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.server.scripted["/auth/renew"] = [refusal(message=None)]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths()[-1], "/auth/renew")
        assert_bare(self.failures[2][1])
        self.server.scripted["/auth/validate"] = [refusal(message=None)]
        self.assertEqual(
            client.validate_license(key), {"valid": False, "code": "kill_switch", "error": "kill_switch"}
        )
        self.server.scripted["/auth/offline/activate"] = [refusal(message=None)]
        with self.assertRaises(authforge.AuthForgeError) as ctx:
            client.activate_offline(key)
        assert_bare(ctx.exception)
        # A message that is signed but empty or not text is none either.
        for value in ("", 7, None, [planted]):
            with self.subTest(signed_message=value):
                self.server.scripted["/auth/validate"] = [
                    refusal(message=None, edit=lambda payload, value=value: {**payload, "message": value})
                ]
                self.assertEqual(
                    client.validate_license(key), {"valid": False, "code": "kill_switch", "error": "kill_switch"}
                )
        # With a signed message, that one is reported and no other.
        self.server.scripted["/auth/validate"] = [refusal()]
        result = client.validate_license(key)
        self.assertEqual(result["kill_switch_message"], self.MESSAGE)
        self.assertEqual(result["error"], f"kill_switch: {self.MESSAGE}")
        self.assertEqual(len(self.failures), 3)

    def test_a_login_refused_by_the_kill_switch_starts_no_session_and_leaves_the_one_held(self) -> None:
        # A client that holds a session and logs in again while the switch is
        # on: the login fails with the code, and the earlier session is not
        # touched by it. It ends at its own next check-in.
        key = self.LICENSE_KEY
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(key))
        session_token = client._session_token
        session_data = client.get_session_data()
        self._advance(30)
        self.server.scripted["/auth/validate"] = [self.server.refusal(key, http_status=403)]
        self.assertFalse(client.login(key))
        self.assertEqual(self._codes(), [("login_failed", "kill_switch")])
        exc = self.failures[0][1]
        self.assertTrue(exc.fatal)
        self.assertEqual(exc.kill_switch_message, self.MESSAGE)
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("login_failed", "kill_switch"))
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_session_kind(), "online")
        self.assertEqual(client._session_token, session_token)
        self.assertEqual(client.get_session_data(), session_data)
        # The check-in that follows shows the earlier session and ends it.
        self._advance(30)
        self.server.scripted["/auth/heartbeat"] = [self.server.refusal(key, http_status=403)]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/validate", "/auth/heartbeat"])
        self.assertEqual(self.server.bodies()[-1]["sessionToken"], session_token)
        self.assertEqual(self._codes()[1:], [("heartbeat_failed", "kill_switch")])
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client._session_token)

    def test_self_ban_never_reports_the_two_codes_from_its_unsigned_answer(self) -> None:
        # The server signs no self-ban answer, so the two codes cannot come
        # from one. The exception stays the plain ValueError of this path.
        key = self.LICENSE_KEY

        def ok(obj):
            return lambda _request: _urlopen_ok(obj)

        for mode in ("session", "license"):
            for code in ("kill_switch", "signed_out"):
                for label, answer in (
                    ("the code", lambda code=code: _failed_http(403, code)),
                    ("in capitals", lambda code=code: _failed_http(403, f" {code.upper()} ")),
                    ("as the status", lambda code=code: ok({"status": code})),
                    ("as the status of a 403", lambda code=code: _http_error(403, json.dumps({"status": code}).encode())),
                    ("with a message", lambda code=code: ok({"status": "failed", "error": code, "message": "x"})),
                ):
                    with self.subTest(mode=mode, code=code, answer=label):
                        self.failures.clear()
                        client = self._client()
                        if mode == "session":
                            self.assertTrue(client.login(key))
                        self.server.scripted["/auth/selfban"] = [answer()]
                        with self.assertRaises(ValueError) as ctx:
                            client.self_ban() if mode == "session" else client.self_ban(license_key=key)
                        self.assertEqual(self.server.scripted["/auth/selfban"], [])
                        self.assertIs(type(ctx.exception), ValueError)
                        self.assertEqual(
                            ctx.exception.args, (f"unexpected_response: {code} without a signed refusal",)
                        )
                        self.assertEqual(self.failures, [])
                        self.assertIsNone(client.get_last_failure())
                        self.assertIs(client.is_authenticated(), mode == "session")
                        client.logout()

        # Every other code is passed on exactly as before, and a signed part
        # beside it is not read on this path.
        client = self._client()
        for answer, text in (
            (lambda: _failed_http(403, "revoked"), "revoked"),
            (lambda: _failed_http(403, "app_disabled"), "app_disabled"),
            (lambda: _failed_http(401, "session_expired"), "session_expired"),
            (lambda: _failed_http(400, "revoke_requires_session"), "revoke_requires_session"),
            (lambda: _failed_http(400, "some_future_code"), "some_future_code"),
            (lambda: _failed_http(401, "app_secret_required"), APP_SECRET_REQUIRED_MESSAGE),
            (lambda: ok({"status": "revoked"}), "revoked"),
            (lambda: ok({"status": "failed"}), "unknown_error"),
            (lambda: self.server.refusal(key, http_status=403), "app_disabled"),
            (lambda: self.server.refusal(key, http_status=401, signed_error="signed_out"), "session_expired"),
        ):
            with self.subTest(unchanged=text):
                self.server.scripted["/auth/selfban"] = [answer()]
                with self.assertRaises(ValueError) as ctx:
                    client.self_ban(license_key=key)
                self.assertIs(type(ctx.exception), ValueError)
                self.assertEqual(ctx.exception.args, (text,))
        self.assertEqual(self.failures, [])
        self.sleep.assert_not_called()

    # Sign out everywhere ------------------------------------------------------

    def test_signed_out_at_a_check_in_ends_the_session_without_a_renewal_and_the_next_login_works(self) -> None:
        key = self.LICENSE_KEY
        # In the default mode the check-in is the refresh near the end of the session.
        for online, seconds in ((True, 60), (False, 3000)):
            with self.subTest(online_heartbeat=online):
                self.failures.clear()
                self.server.requests.clear()
                client = self._client(online_heartbeat=online)
                self.assertTrue(client.login(key))
                self._advance(seconds)
                self.server.scripted["/auth/heartbeat"] = [
                    self.server.refusal(key, http_status=401, signed_error="signed_out", message=None)
                ]
                self.assertFalse(client._heartbeat_tick())
                self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
                self.assertEqual(self._codes(), [("heartbeat_failed", "signed_out")])
                exc = self.failures[0][1]
                self.assertTrue(exc.fatal)
                self.assertEqual(str(exc), "signed_out")
                self.assertIsNone(exc.kill_switch_message)
                self.assertEqual(client.get_last_failure()["code"], "signed_out")
                self.assertFalse(client.is_authenticated())
                self.assertIsNone(client._session_token)
                # Nothing follows: no renewal, no further check-in.
                self._advance(60)
                self.assertFalse(client._heartbeat_tick())
                self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
                # The license is still active: a new login works.
                self.assertTrue(client.login(key))
                self.assertEqual(self.server.paths()[-1], "/auth/validate")
                self.assertNotIn("sessionToken", self.server.bodies()[-1])
                self.assertNotIn("/auth/renew", self.server.paths())
                self.assertTrue(client.is_authenticated())
                self.assertIsNone(client.get_last_failure())
                self.assertEqual(len(self.failures), 1)
                client.logout()
        self.sleep.assert_not_called()

    def test_a_message_on_a_sign_out_is_not_a_kill_switch_message(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [
            self.server.refusal(self.LICENSE_KEY, http_status=401, signed_error="signed_out", message="Signed out.")
        ]
        self.assertFalse(client._heartbeat_tick())
        exc = self.failures[0][1]
        self.assertEqual((exc.code, str(exc)), ("signed_out", "signed_out"))
        self.assertIsNone(exc.kill_switch_message)


class SelfBanTests(_FakeServerTestCase):
    def test_blacklist_ip_is_off_unless_asked_for(self) -> None:
        client = self._make_client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        client.self_ban()
        client.self_ban(blacklist_ip=True)
        client.logout()
        client.self_ban(license_key=self.LICENSE_KEY)
        client.self_ban(license_key=self.LICENSE_KEY, blacklist_ip=True)
        bans = [body for path, body in zip(self.server.paths(), self.server.bodies()) if path == "/auth/selfban"]
        self.assertEqual([b["blacklistIp"] for b in bans], [False, True, False, True])
        self.assertEqual([b["blacklistHwid"] for b in bans], [True, True, True, True])
        self.assertEqual([b["revokeLicense"] for b in bans], [True, True, False, False])
        self.assertEqual(["sessionToken" in b for b in bans], [True, True, False, False])


def _failed_http(status: int, code: str) -> urllib.error.HTTPError:
    return _http_error(status, json.dumps({"status": "failed", "error": code}).encode("utf-8"))


class SessionRenewalTests(_FakeServerTestCase):
    """auto_renew (on by default): a default-mode session is refreshed by one
    check-in near its end and renewed with /auth/renew once it has run out;
    online check-ins renew when answered session_expired. Lifetimes come from
    the signed payload and are measured on both local clocks, driven here by
    hand; ticks are run by hand too (no background thread)."""

    def setUp(self) -> None:
        super().setUp()
        self.sleep = _patch_sdk_sleep(self)
        self.clock = {"wall": 1_900_000_000.0, "mono": 1_000.0, "server": 1_900_000_000.0}
        self.server.clock = lambda: self.clock["server"]

    def _client(self, **overrides) -> AuthForgeClient:
        overrides.setdefault("heartbeat_interval", 60)
        client = self._make_client(**overrides)
        client._wall_clock = lambda: self.clock["wall"]
        client._monotonic_clock = lambda: self.clock["mono"]
        client._start_heartbeat_once = lambda: None
        return client

    def _advance(self, seconds: float, *, wall=None, mono=None) -> None:
        self.clock["wall"] += seconds if wall is None else wall
        self.clock["mono"] += seconds if mono is None else mono
        self.clock["server"] += seconds

    def _codes(self) -> list:
        return [(reason, getattr(exc, "code", exc)) for reason, exc in self.failures]

    # Lifetime and clocks -------------------------------------------------

    def test_the_lifetime_comes_from_the_signed_payload(self) -> None:
        # The local clock is a day ahead of the server's: the session still
        # lasts its full hour from receipt.
        self.clock["wall"] += 86400
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3599)
        self.assertTrue(client.is_authenticated())
        self._advance(1)
        self.assertFalse(client.is_authenticated())
        self.assertEqual(self.failures, [], "is_authenticated() reports nothing")

    def test_setting_the_wall_clock_back_does_not_stretch_the_session(self) -> None:
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3000, wall=-86400)
        self.assertTrue(client.is_authenticated())
        self._advance(600, wall=0)
        self.assertFalse(client.is_authenticated())

    def test_sleep_counts_through_the_wall_clock(self) -> None:
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600, mono=0)
        self.assertFalse(client.is_authenticated())

    def test_a_login_with_no_lifetime_left_is_refused(self) -> None:
        self.server.lifetime = 0
        client = self._client()
        self.assertFalse(client.login(self.LICENSE_KEY))
        self.assertEqual(self._codes(), [("login_failed", "session_expired")])
        self.assertFalse(client.is_authenticated())
        self.assertEqual(client.validate_license(self.LICENSE_KEY)["code"], "session_expired")

    def test_the_license_expiry_shortens_the_session(self) -> None:
        self.server.validate_overrides = {"licenseExpiresAt": _iso_ms(self.clock["server"] + 600)}
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(599)
        self.assertTrue(client.is_authenticated())
        self._advance(1)
        self.assertFalse(client.is_authenticated())

    def test_without_a_signed_timestamp_the_local_wall_clock_stands_in(self) -> None:
        self.server.validate_overrides = {"timestamp": _OMIT}
        self.clock["wall"] += 100  # the session then has 3500 s left by this clock
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3499)
        self.assertTrue(client.is_authenticated())
        self._advance(1)
        self.assertFalse(client.is_authenticated())

    def test_a_numeric_timestamp_is_unix_seconds(self) -> None:
        self.server.validate_overrides = {"timestamp": self.clock["server"]}
        self.clock["wall"] += 86400
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3599)
        self.assertTrue(client.is_authenticated())

    def test_an_offline_file_session_ends_at_its_expires_at(self) -> None:
        vectors = _load_offline_vectors()
        good = next(c for c in vectors["cases"] if c["name"] == "good_bound")
        expires = _iso(good["payload"]["expiresAt"]).timestamp()
        result = verify_license_file(
            good["file"], good["appId"], good["publicKey"], good["hwid"], now=expires - 60
        )
        self.assertTrue(result["ok"])
        client = AuthForgeClient(good["appId"], None, good["publicKey"], hwid_override=good["hwid"])
        client._wall_clock = lambda: self.clock["wall"]
        client._apply_offline_license(result)
        self.clock["wall"] = expires - 1
        self.assertTrue(client.is_authenticated())
        self.clock["wall"] = expires
        self.assertFalse(client.is_authenticated())

    # Default mode --------------------------------------------------------

    def test_default_mode_checks_in_once_a_fifth_of_the_session_is_left(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600 - 721)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate"])
        self._advance(1)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
        self.assertEqual(client.get_app_variables(), {"tier": "pro"})
        self.assertEqual(client.get_license_variables(), {"plan": "gold"})
        # The refreshed session has its full lifetime again.
        self._advance(3600 - 721)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(len(self.server.requests), 2)
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_two_check_in_intervals_when_a_fifth_is_shorter(self) -> None:
        client = self._client(heartbeat_interval=1000)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(1599)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate"])
        self._advance(1)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])

    def test_a_transient_refresh_failure_is_silent_and_tried_again(self) -> None:
        client = self._client(on_failure=None)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3000)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(500, "system_error")]
        stderr = io.StringIO()
        with patch("authforge.sys.stderr", stderr):
            self.assertTrue(client._heartbeat_tick())
        self.assertEqual(stderr.getvalue(), "")
        self.assertTrue(client.is_authenticated())
        self._advance(60)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(
            self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/heartbeat"]
        )
        self.assertTrue(client.is_authenticated())

    def test_a_refresh_answered_session_expired_renews(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3000)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.server.app_variables = {"tier": "team"}
        self.server.license_variables = {}
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(
            self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]
        )
        self.assertEqual(client.get_app_variables(), {"tier": "team"})
        self.assertIsNone(client.get_license_variables())
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_a_definitive_refresh_answer_ends_the_session(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3000)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(410, "revoked")]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "revoked")])
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())

    def test_an_expired_session_is_renewed_with_new_variables(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        session_token = client._session_token
        self._advance(3600)
        self.assertFalse(client.is_authenticated())
        self.server.app_variables = {"tier": "team"}
        self.server.license_variables = {}
        self.assertTrue(client._heartbeat_tick())
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/renew"])
        validate_body, renew_body = self.server.bodies()
        self.assertEqual(
            {k: renew_body[k] for k in ("appId", "appSecret", "licenseKey", "hwid")},
            {
                "appId": "app-id",
                "appSecret": "app-secret",
                "licenseKey": self.LICENSE_KEY,
                "hwid": client.get_hwid(),
            },
        )
        # The session being renewed, although its lifetime is over.
        self.assertTrue(session_token)
        self.assertEqual(renew_body["sessionToken"], session_token)
        self.assertNotIn("ttlSeconds", renew_body)
        self.assertNotEqual(renew_body["nonce"], validate_body["nonce"])
        self.assertEqual(client.get_app_variables(), {"tier": "team"})
        self.assertIsNone(client.get_license_variables())
        self.assertEqual(self.failures, [])

    def test_a_client_that_holds_no_token_renews_without_the_field(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        client._session_token = None
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/renew"])
        # Not empty, not null: not there at all.
        self.assertNotIn(b"sessionToken", self.server.requests[1].data)
        self.assertTrue(client.is_authenticated())

    def test_the_renewal_asks_for_the_configured_ttl(self) -> None:
        client = self._client(ttl_seconds=7200)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.bodies()[-1]["ttlSeconds"], 7200)

    def test_a_refused_renewal_ends_the_session_with_its_code(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.server.scripted["/auth/renew"] = [_failed_http(403, "hwid_mismatch")]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "hwid_mismatch")])
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        # Nothing is checked after the session ended.
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(len(self.server.requests), 2)
        self.assertEqual(len(self.failures), 1)

    def test_a_transient_renewal_failure_after_the_lifetime_ends_the_session(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.server.scripted["/auth/renew"] = [_failed_http(500, "system_error")]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "session_expired")])
        self.assertEqual(self.failures[0][1].__cause__.code, "system_error")
        self.assertFalse(client.is_authenticated())

    def test_a_renewal_for_another_device_is_rejected(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.server.renew_overrides = {"hwid": "someone-elses-hwid"}
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "signature_mismatch")])
        self.assertFalse(client.is_authenticated())

    def test_a_renewal_with_no_lifetime_left_ends_the_session(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.server.lifetime = 0
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "session_expired")])

    def test_without_auto_renew_default_mode_sends_nothing_after_login(self) -> None:
        client = self._client(auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3599)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate"])
        self._advance(1)
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "session_expired")])
        self.assertEqual(self.server.paths(), ["/auth/validate"])

    def test_a_logout_during_the_renewal_discards_it(self) -> None:
        client = self._client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        entered = threading.Event()
        release = threading.Event()
        answer = self.server._signed  # keep the default answer for after the wait

        def blocking(request):
            entered.set()
            release.wait(5)
            body = json.loads(request.data.decode("utf-8"))
            payload = self.server._session_fields(body)
            payload.update(hwid=body["hwid"], licenseKey=body["licenseKey"])
            return answer(payload, {})

        self.server.scripted["/auth/renew"] = [blocking]
        results: list = []
        worker = threading.Thread(target=lambda: results.append(client._heartbeat_tick()), daemon=True)
        worker.start()
        self.assertTrue(entered.wait(5))
        client.logout()
        release.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        self.assertEqual(self.failures, [])

    # Online check-ins ----------------------------------------------------

    def test_online_session_expired_renews_in_the_same_tick(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(
            self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]
        )
        renewed_token = client._session_token
        self._advance(60)
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.bodies()[-1]["sessionToken"], renewed_token)
        self.assertEqual(self.failures, [])

    def test_online_transient_renewal_failure_is_reported_and_keeps_the_session(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.server.scripted["/auth/renew"] = [_failed_http(500, "system_error")]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "system_error")])
        self.assertTrue(client.is_authenticated())

    def test_a_server_without_the_renew_route_is_transient(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.server.scripted["/auth/renew"] = [_http_error(404, b'{"message":"Not Found"}')]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self._codes(), [("heartbeat_failed", "unexpected_response")])
        self.assertTrue(client.is_authenticated())

    def test_online_transient_failure_after_the_lifetime_renews(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3600)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(500, "system_error")]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(
            self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]
        )
        self.assertTrue(client.is_authenticated())
        self.assertEqual(self.failures, [])

    def test_online_without_auto_renew_session_expired_ends_the_session(self) -> None:
        client = self._client(online_heartbeat=True, auto_renew=False)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat"])
        self.assertEqual(self._codes(), [("heartbeat_failed", "session_expired")])


class RequestAttemptTests(_FakeServerTestCase):
    """Every HTTP attempt carries a fresh nonce and its response is checked
    against that nonce. Only a request that got no HTTP response is sent
    again (once); errors urllib passes through unwrapped, such as a
    connection closed before the status line, are network failures too."""

    NO_RESPONSE = (
        ("refused", lambda: urllib.error.URLError(ConnectionRefusedError(111, "refused")), "network_error"),
        (
            "closed before the status line",
            lambda: http.client.RemoteDisconnected("Remote end closed connection without response"),
            "network_error",
        ),
        ("reset", lambda: ConnectionResetError(104, "reset"), "network_error"),
        ("bad status line", lambda: http.client.BadStatusLine("garbage"), "network_error"),
        ("timed out waiting", lambda: socket.timeout("timed out"), "timeout"),
        ("timed out connecting", lambda: urllib.error.URLError(socket.timeout("timed out")), "timeout"),
    )

    def setUp(self) -> None:
        super().setUp()
        self.sleep = _patch_sdk_sleep(self)

    def _nonces(self) -> list:
        return [body["nonce"] for body in self.server.bodies()]

    def test_a_request_without_a_response_is_sent_again_with_a_fresh_nonce(self) -> None:
        for label, make_error, _code in self.NO_RESPONSE:
            with self.subTest(case=label):
                self.server.requests.clear()
                self.sleep.reset_mock()
                self.server.scripted["/auth/validate"] = [make_error()]
                client = self._make_client()
                self.assertTrue(client.login(self.LICENSE_KEY))
                nonces = self._nonces()
                self.assertEqual(len(nonces), 2)
                self.assertNotEqual(nonces[0], nonces[1])
                # The response was checked against the attempt that produced it.
                self.assertEqual(client._last_nonce, nonces[1])
                self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2])
                client.logout()
        self.assertEqual(self.failures, [])

    def test_a_second_attempt_without_a_response_fails_with_its_code(self) -> None:
        for label, make_error, code in self.NO_RESPONSE:
            with self.subTest(case=label):
                self.server.requests.clear()
                self.failures.clear()
                self.server.scripted["/auth/validate"] = [make_error(), make_error()]
                client = self._make_client()
                self.assertFalse(client.login(self.LICENSE_KEY))
                self.assertEqual(len(self.server.requests), 2)
                self.assertEqual(len(self.failures), 1)
                reason, exc = self.failures[0]
                self.assertEqual((reason, exc.code), ("login_failed", code))
                self.assertTrue(exc.transient)
                self.assertEqual(client.get_last_failure()["code"], code)

    def test_rate_limit_retries_send_fresh_nonces(self) -> None:
        def rate_limited(_request):
            raise _failed_http(429, "rate_limited")

        self.server.scripted["/auth/validate"] = [rate_limited, rate_limited]
        client = self._make_client()
        self.assertTrue(client.login(self.LICENSE_KEY))
        nonces = self._nonces()
        self.assertEqual(len(nonces), 3)
        self.assertEqual(len(set(nonces)), 3)
        self.assertEqual(client._last_nonce, nonces[2])
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])

    def test_an_answer_for_an_earlier_attempt_is_rejected(self) -> None:
        # A response that carries the nonce of the dropped attempt, not the
        # one that produced it, is a replay.
        first: list = []

        def remember_and_drop(request):
            first.append(json.loads(request.data.decode("utf-8"))["nonce"])
            raise http.client.RemoteDisconnected("closed")

        def answer_with_the_first_nonce(request):
            body = json.loads(request.data.decode("utf-8"))
            payload = self.server._session_fields(dict(body, nonce=first[0]))
            payload.update(hwid=body["hwid"], licenseKey=body["licenseKey"])
            return self.server._signed(payload, {})

        self.server.scripted["/auth/validate"] = [remember_and_drop, answer_with_the_first_nonce]
        client = self._make_client()
        self.assertFalse(client.login(self.LICENSE_KEY))
        self.assertEqual(client.get_last_failure()["code"], "nonce_mismatch")

    def test_an_http_response_is_never_sent_again(self) -> None:
        for status, raw in ((500, b'{"status":"failed","error":"system_error"}'), (502, b"<html>bad gateway</html>")):
            with self.subTest(status=status):
                self.server.requests.clear()
                self.server.scripted["/auth/validate"] = [_http_error(status, raw)]
                client = self._make_client()
                self.assertFalse(client.login(self.LICENSE_KEY))
                self.assertEqual(len(self.server.requests), 1)

    def test_a_response_cut_off_in_the_body_is_not_sent_again(self) -> None:
        for label, error, code in (
            ("incomplete", http.client.IncompleteRead(b"{\"sta"), "network_error"),
            ("reset", ConnectionResetError(104, "reset"), "network_error"),
            ("timed out", socket.timeout("timed out"), "timeout"),
        ):
            with self.subTest(case=label):
                self.server.requests.clear()

                def cut_off(_request, error=error):
                    resp = MagicMock()
                    resp.status = 200
                    resp.read.side_effect = error
                    cm = MagicMock()
                    cm.__enter__.return_value = resp
                    cm.__exit__.return_value = None
                    return cm

                self.server.scripted["/auth/validate"] = [cut_off]
                client = self._make_client()
                self.assertFalse(client.login(self.LICENSE_KEY))
                self.assertEqual(len(self.server.requests), 1)
                self.assertEqual(client.get_last_failure()["code"], code)


class NetworkFailureCodeTests(_FakeServerTestCase):
    """A request that gets no answer fails with the same documented code,
    ``network_error`` or ``timeout``, from every call. The failures are made
    below urllib (no address, no connection, no answer), so the text each
    exception carries is the real one, and nothing leaves the machine."""

    CALLS = ("login", "validate_license", "check-in", "renewal", "activate_offline", "self_ban")

    def setUp(self) -> None:
        super().setUp()
        _patch_sdk_sleep(self)

    @contextlib.contextmanager
    def _failing(self, kind: str):
        """Yields the base URL of a server that cannot be reached."""
        if kind == "refused":
            error = ConnectionRefusedError(10061, "connection refused")
            with patch("socket.create_connection", side_effect=error):
                yield "http://127.0.0.1:9"
        elif kind == "dns":
            error = socket.gaierror(11001, "getaddrinfo failed")
            with patch("socket.getaddrinfo", side_effect=error):
                yield "https://auth.authforge.invalid"
        else:  # it accepts the connection and never answers
            with socket.create_server(("127.0.0.1", 0)) as silent:
                yield f"http://127.0.0.1:{silent.getsockname()[1]}"

    def _run(self, call: str, kind: str) -> tuple:
        """``(code, text)`` as the call reports them."""
        self.failures.clear()
        client = self._make_client(request_timeout=0.2, online_heartbeat=True)
        if call in ("check-in", "renewal"):
            with patch.object(client, "_start_heartbeat_once"):
                self.assertTrue(client.login(self.LICENSE_KEY))
        if call == "renewal":
            client._session_lifetime = 0.0
        # From here on the requests go through the real urlopen.
        with self._failing(kind) as base_url, patch("authforge.urllib.request.urlopen", _REAL_URLOPEN):
            client.api_base_url = base_url
            if call == "login":
                self.assertFalse(client.login(self.LICENSE_KEY))
            elif call == "validate_license":
                result = client.validate_license(self.LICENSE_KEY)
                self.assertFalse(result["valid"])
                self.assertEqual(self.failures, [])
                return result["code"], result["error"]
            elif call == "check-in":
                self.assertTrue(client._heartbeat_tick())
            elif call == "renewal":
                # The session has run out, so the failed renewal ends it; the
                # network failure is the cause of that session_expired.
                self.assertFalse(client._heartbeat_tick())
                self.assertEqual(client.get_last_failure()["code"], "session_expired")
                cause = client.get_last_failure()["error"].__cause__
                return cause.code, str(cause)
            else:
                with self.assertRaises(authforge.AuthForgeError) as ctx:
                    if call == "activate_offline":
                        client.activate_offline(self.LICENSE_KEY)
                    else:
                        client.self_ban(license_key=self.LICENSE_KEY)
                self.assertEqual(self.failures, [])
                return ctx.exception.code, str(ctx.exception)
        self.assertEqual(len(self.failures), 1, self.failures)
        last = client.get_last_failure()
        self.assertIs(last["error"], self.failures[0][1])
        self.assertEqual(last["error"].code, last["code"])
        return last["code"], str(last["error"])

    def test_every_call_reports_the_documented_code(self) -> None:
        for kind, code in (("refused", "network_error"), ("dns", "network_error"), ("timeout", "timeout")):
            for call in self.CALLS:
                with self.subTest(kind=kind, call=call):
                    reported, text = self._run(call, kind)
                    self.assertEqual(reported, code)
                    # What went wrong stays readable in the message.
                    self.assertTrue(text.startswith("url_error: "), text)
                    self.assertGreater(len(text), len("url_error: "))
                    self.assertTrue(authforge.is_transient_error(reported))

    def test_validate_license_never_returns_free_text_as_the_code(self) -> None:
        # Text that is not a code: the answer's payload is not base64.
        def garbage(_request):
            return _urlopen_ok({"status": "success", "payload": "a", "signature": "b"})

        self.server.scripted["/auth/validate"] = [garbage]
        result = self._make_client().validate_license(self.LICENSE_KEY)
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "unknown_error")
        self.assertNotEqual(result["error"], "unknown_error")

    def test_validate_license_keeps_every_other_code(self) -> None:
        for label, answer, code in (
            ("server code", _failed_http(403, "revoked"), "revoked"),
            ("unknown server code", _failed_http(403, "brand_new_code"), "brand_new_code"),
            ("html error page", _http_error(502, b"<html>"), "http_error_502"),
            ("not json", _ok_response(b"<html>"), "invalid_json_response"),
            ("no payload", lambda _r: _urlopen_ok({"status": "success"}), "missing_payload"),
        ):
            with self.subTest(case=label):
                self.server.scripted["/auth/validate"] = [answer]
                result = self._make_client().validate_license(self.LICENSE_KEY)
                self.assertEqual((result["code"], result["error"]), (code, code))
        for label, overrides, code in (
            ("wrong nonce", {"nonce": "another"}, "nonce_mismatch"),
            ("no session token", {"sessionToken": _OMIT}, "missing_sessionToken"),
        ):
            with self.subTest(case=label):
                self.server.validate_overrides = overrides
                result = self._make_client().validate_license(self.LICENSE_KEY)
                self.assertEqual((result["code"], result["error"]), (code, code))


class RateLimitExplanationTests(_FakeServerTestCase):
    """A ``rate_limited`` answer that names the limit, its size and the wait
    is reported with that explanation in the message. The code stays
    ``rate_limited``, the failure stays transient and the retries stay as
    they are (after 2 s, then 5 s): the answer is not signed, so nothing
    waits on its ``retryAfter`` and none of its text is copied."""

    LICENSE = {"limit": "license", "limitPerMinute": 20, "retryAfter": 37}
    LICENSE_MESSAGE = (
        "rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds"
    )
    LIMIT_ONLY = "rate_limited: this license was checked more than 20 times in the last minute"
    RETRY_ONLY = "rate_limited: retry in 37 seconds"

    # The examples of the contract, character for character.
    EXPLAINED = (
        (LICENSE, LICENSE_MESSAGE),
        (
            {"limit": "seat", "limitPerMinute": 20, "retryAfter": 1},
            "rate_limited: this device checked this license more than 20 times in the last minute; retry in 1 second",
        ),
        (
            {"limit": "device", "limitPerMinute": 6, "retryAfter": 60},
            "rate_limited: this device checked this license more than 6 times in the last minute; retry in 60 seconds",
        ),
        (
            {"limit": "shared_license", "limitPerMinute": 300, "retryAfter": 12},
            "rate_limited: this license was checked more than 300 times in the last minute"
            " across all its devices; retry in 12 seconds",
        ),
        (
            {"limit": "ip", "limitPerMinute": 30, "retryAfter": 5},
            "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds",
        ),
        # The ends of both ranges, and whole numbers written with a fraction part.
        (
            {"limit": "ip", "limitPerMinute": 1, "retryAfter": 1},
            "rate_limited: this IP address sent more than 1 requests in the last minute; retry in 1 second",
        ),
        (
            {"limit": "ip", "limitPerMinute": 100000, "retryAfter": 60},
            "rate_limited: this IP address sent more than 100000 requests in the last minute; retry in 60 seconds",
        ),
        ({"limit": "license", "limitPerMinute": 20.0, "retryAfter": 37.0}, LICENSE_MESSAGE),
    )
    # A retryAfter that does not count leaves the limit part alone.
    NO_RETRY_PART = (_OMIT, 61, 0, 3600, -37, "37", 37.5, True, None, [37], {"seconds": 37})
    # A limit or limitPerMinute that does not count leaves the retry part alone.
    NO_LIMIT_PART = (
        {"limit": "galaxy", "limitPerMinute": 20},
        {"limit": "License", "limitPerMinute": 20},
        {"limit": " license", "limitPerMinute": 20},
        {"limit": "", "limitPerMinute": 20},
        {"limit": 7, "limitPerMinute": 20},
        {"limit": True, "limitPerMinute": 20},
        {"limit": None, "limitPerMinute": 20},
        {"limit": ["license"], "limitPerMinute": 20},
        {"limit": {"license": 1}, "limitPerMinute": 20},
        {"limitPerMinute": 20},
        {"limit": "license"},
        {"limit": "license", "limitPerMinute": "20"},
        {"limit": "license", "limitPerMinute": 20.5},
        {"limit": "license", "limitPerMinute": 0},
        {"limit": "license", "limitPerMinute": -20},
        {"limit": "license", "limitPerMinute": 100001},
        {"limit": "license", "limitPerMinute": True},
        {"limit": "license", "limitPerMinute": None},
        {"limit": "license", "limitPerMinute": [20]},
    )

    def setUp(self) -> None:
        super().setUp()
        self.sleep = _patch_sdk_sleep(self)

    def _client(self, **overrides) -> AuthForgeClient:
        overrides.setdefault("hwid_override", "rate-limit-test-device")
        return self._make_client(**overrides)

    def _script(self, path: str, bodies: list) -> None:
        """Answer the next requests to ``path`` with HTTP 429 and these
        bodies, one each, and start counting requests, waits and failures."""
        self.server.requests.clear()
        self.failures.clear()
        self.sleep.reset_mock()
        self.server.scripted[path] = [_http_error(429, json.dumps(body).encode("utf-8")) for body in bodies]

    def _refuse(self, path: str, fields: dict, *, times: int = 3) -> None:
        """``rate_limited`` carrying ``fields``, ``times`` times; three
        outlast the retries."""
        self._script(path, [{"status": "failed", "error": "rate_limited", **fields}] * times)

    def _only_failure(self, reason: str):
        self.assertEqual([r for r, _ in self.failures], [reason])
        return self.failures[0][1]

    def _assert_retried_as_before(self, path: str) -> None:
        self.assertEqual(self.server.paths(), [path] * 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])

    def _assert_rate_limited(self, exc, message: str) -> None:
        self.assertIs(type(exc), authforge.AuthForgeError)
        self.assertEqual(exc.code, "rate_limited")
        self.assertEqual(str(exc), message)
        self.assertEqual(exc.args, (message,))
        self.assertTrue(exc.transient)
        self.assertFalse(exc.fatal)
        self.assertTrue(authforge.is_transient_error(exc))

    def _validate(self, client: AuthForgeClient, fields: dict) -> dict:
        self._refuse("/auth/validate", fields)
        result = client.validate_license(self.LICENSE_KEY)
        self._assert_retried_as_before("/auth/validate")
        self.assertEqual(self.failures, [])
        return result

    # The message ----------------------------------------------------------

    def test_each_limit_has_its_message_and_the_code_stays_rate_limited(self) -> None:
        client = self._client()
        for fields, message in self.EXPLAINED:
            with self.subTest(fields=fields):
                self.assertEqual(
                    self._validate(client, fields),
                    {"valid": False, "code": "rate_limited", "error": message},
                )

    def test_a_retry_after_that_does_not_count_leaves_the_limit_part(self) -> None:
        client = self._client()
        for retry_after in self.NO_RETRY_PART:
            with self.subTest(retry_after=retry_after):
                fields = {"limit": "license", "limitPerMinute": 20}
                if retry_after is not _OMIT:
                    fields["retryAfter"] = retry_after
                self.assertEqual(
                    self._validate(client, fields),
                    {"valid": False, "code": "rate_limited", "error": self.LIMIT_ONLY},
                )

    def test_a_limit_that_does_not_count_leaves_the_retry_part(self) -> None:
        client = self._client()
        for fields in self.NO_LIMIT_PART:
            with self.subTest(fields=fields):
                self.assertEqual(
                    self._validate(client, dict(fields, retryAfter=37)),
                    {"valid": False, "code": "rate_limited", "error": self.RETRY_ONLY},
                )

    def test_without_a_usable_field_the_failure_is_the_bare_one(self) -> None:
        client = self._client()
        for fields in (
            {},
            {"limit": "license"},
            {"limitPerMinute": 20},
            {"retryAfter": 61},
            {"limit": "galaxy", "limitPerMinute": "20", "retryAfter": "37"},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(
                    self._validate(client, fields),
                    {"valid": False, "code": "rate_limited", "error": "rate_limited"},
                )

    def test_text_from_the_answer_never_reaches_the_failure(self) -> None:
        for limit in ("<script>alert(1)</script>", "license; retry in 1 second", "call +1 555 0100"):
            with self.subTest(limit=limit):
                client = self._client()
                fields = {"limit": limit, "limitPerMinute": 20, "retryAfter": 37, "message": limit}
                result = self._validate(client, fields)
                self.assertEqual(result, {"valid": False, "code": "rate_limited", "error": self.RETRY_ONLY})

                self._refuse("/auth/validate", fields)
                self.assertFalse(client.login(self.LICENSE_KEY))
                exc = self._only_failure("login_failed")
                self._assert_rate_limited(exc, self.RETRY_ONLY)
                last = client.get_last_failure()
                for shown in (str(exc), repr(exc), repr(result), repr(last)):
                    self.assertNotIn(limit, shown)
                    self.assertNotIn("script", shown)

    def test_the_message_comes_from_the_last_attempt(self) -> None:
        client = self._client()
        self._script(
            "/auth/validate",
            [
                {"status": "failed", "error": "rate_limited", **fields}
                for fields in (
                    {"limit": "ip", "limitPerMinute": 30, "retryAfter": 5},
                    {"limit": "seat", "limitPerMinute": 6, "retryAfter": 60},
                    self.LICENSE,
                )
            ],
        )
        self.assertEqual(client.validate_license(self.LICENSE_KEY)["error"], self.LICENSE_MESSAGE)
        self._assert_retried_as_before("/auth/validate")

    # Every surface --------------------------------------------------------

    def test_login_failure_carries_the_message(self) -> None:
        client = self._client()
        self._refuse("/auth/validate", self.LICENSE)
        self.assertFalse(client.login(self.LICENSE_KEY))
        self._assert_retried_as_before("/auth/validate")
        exc = self._only_failure("login_failed")
        self._assert_rate_limited(exc, self.LICENSE_MESSAGE)
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("login_failed", "rate_limited"))
        self.assertIs(last["error"], exc)
        self.assertFalse(client.is_authenticated())

    def test_check_in_failure_carries_the_message_and_keeps_the_session(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._refuse("/auth/heartbeat", self.LICENSE)
        self.assertTrue(client._heartbeat_tick())
        self._assert_retried_as_before("/auth/heartbeat")
        self._assert_rate_limited(self._only_failure("heartbeat_failed"), self.LICENSE_MESSAGE)
        self.assertEqual(client.get_last_failure()["code"], "rate_limited")
        self.assertTrue(client.is_authenticated())

    def test_check_in_warning_without_a_callback_still_prints_the_code(self) -> None:
        client = self._client(online_heartbeat=True, on_failure=None)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._refuse("/auth/heartbeat", self.LICENSE)
        stderr = io.StringIO()
        with patch("authforge.sys.stderr", stderr):
            self.assertTrue(client._heartbeat_tick())
        self.assertEqual(
            stderr.getvalue(),
            "AuthForge: background check failed (rate_limited); retrying next interval\n",
        )
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", "rate_limited"))
        self._assert_rate_limited(last["error"], self.LICENSE_MESSAGE)
        self.assertTrue(client.is_authenticated())

    def test_renewal_failure_carries_the_message(self) -> None:
        client = self._client(online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._refuse("/auth/renew", self.LICENSE)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.assertTrue(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/heartbeat"] + ["/auth/renew"] * 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5])
        self._assert_rate_limited(self._only_failure("heartbeat_failed"), self.LICENSE_MESSAGE)
        self.assertTrue(client.is_authenticated())

    def test_offline_activation_raises_it_with_the_message(self) -> None:
        client = self._client()
        for fields, message in ((self.LICENSE, self.LICENSE_MESSAGE), ({}, "rate_limited")):
            with self.subTest(fields=fields):
                self._refuse("/auth/offline/activate", fields)
                with self.assertRaises(authforge.AuthForgeError) as ctx:
                    client.activate_offline(self.LICENSE_KEY)
                self._assert_retried_as_before("/auth/offline/activate")
                self._assert_rate_limited(ctx.exception, message)
                self.assertEqual(self.failures, [])
                self.assertIsNone(client.get_last_failure())

    def test_self_ban_raises_the_same_value_error_with_the_message(self) -> None:
        for mode in ("session", "license"):
            for fields, message in ((self.LICENSE, self.LICENSE_MESSAGE), ({}, "rate_limited")):
                with self.subTest(mode=mode, fields=fields):
                    client = self._client()
                    if mode == "session":
                        self.assertTrue(client.login(self.LICENSE_KEY))
                    self._refuse("/auth/selfban", fields)
                    with self.assertRaises(ValueError) as ctx:
                        if mode == "session":
                            client.self_ban()
                        else:
                            client.self_ban(license_key=self.LICENSE_KEY)
                    self._assert_retried_as_before("/auth/selfban")
                    exc = ctx.exception
                    # A plain ValueError as before: it has no code attribute,
                    # and the code is the text before the colon.
                    self.assertIs(type(exc), ValueError)
                    self.assertEqual(exc.args, (message,))
                    self.assertEqual(str(exc).split(":", 1)[0], "rate_limited")
                    self.assertTrue(authforge.is_transient_error(exc))
                    self.assertEqual(self.failures, [])
                    client.logout()

    # What stays as it was ---------------------------------------------------

    def test_a_bare_answer_from_an_older_server_is_reported_as_before(self) -> None:
        client = self._client()
        self.assertEqual(
            self._validate(client, {}),
            {"valid": False, "code": "rate_limited", "error": "rate_limited"},
        )
        self._refuse("/auth/validate", {})
        self.assertFalse(client.login(self.LICENSE_KEY))
        self._assert_retried_as_before("/auth/validate")
        self._assert_rate_limited(self._only_failure("login_failed"), "rate_limited")
        self.assertEqual(client.get_last_failure()["code"], "rate_limited")

    def test_a_gateway_429_without_a_code_is_reported_as_before(self) -> None:
        # The API gateway's own 429 has no status and no error. It is retried
        # as a rate limit and reported as before, also when it carries the
        # three fields: they are read only under the code rate_limited.
        for body in ({"message": "Too Many Requests"}, {"message": "Too Many Requests", **self.LICENSE}):
            with self.subTest(body=body):
                client = self._client(online_heartbeat=True)

                self._script("/auth/validate", [body] * 3)
                self.assertEqual(
                    client.validate_license(self.LICENSE_KEY),
                    {"valid": False, "code": "unknown_error", "error": "unknown_error"},
                )
                self._assert_retried_as_before("/auth/validate")

                self._script("/auth/validate", [body] * 3)
                self.assertFalse(client.login(self.LICENSE_KEY))
                self._assert_retried_as_before("/auth/validate")
                exc = self._only_failure("login_failed")
                self.assertEqual((exc.code, str(exc)), ("unknown_error", "unknown_error"))
                self.assertTrue(exc.transient)

                self.assertTrue(client.login(self.LICENSE_KEY))
                self._script("/auth/heartbeat", [body] * 3)
                self.assertTrue(client._heartbeat_tick())
                self._assert_retried_as_before("/auth/heartbeat")
                exc = self._only_failure("heartbeat_failed")
                self.assertEqual(
                    (exc.code, str(exc)),
                    ("unexpected_response", "unexpected_response: status=None error=None"),
                )
                self.assertTrue(exc.transient)
                client.logout()

    def test_another_code_with_the_fields_is_reported_as_before(self) -> None:
        client = self._client()
        self._script("/auth/validate", [{"status": "failed", "error": "no_credits", **self.LICENSE}])
        self.assertFalse(client.login(self.LICENSE_KEY))
        self.assertEqual(self.server.paths(), ["/auth/validate"])
        self.sleep.assert_not_called()
        exc = self._only_failure("login_failed")
        self.assertEqual((exc.code, str(exc)), ("no_credits", "no_credits"))

    def test_nothing_waits_on_retry_after(self) -> None:
        # Still three attempts with waits of 2 s and 5 s, whatever the answer says.
        client = self._client()
        for retry_after in (1, 37, 60, 3600):
            with self.subTest(retry_after=retry_after):
                self._refuse("/auth/validate", {"limit": "device", "limitPerMinute": 6, "retryAfter": retry_after})
                self.assertFalse(client.login(self.LICENSE_KEY))
                self._assert_retried_as_before("/auth/validate")
        # A limit that clears before the third attempt: the login goes through
        # after the same two waits.
        self._refuse("/auth/validate", {"limit": "device", "limitPerMinute": 6, "retryAfter": 60}, times=2)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._assert_retried_as_before("/auth/validate")
        self.assertEqual(self.failures, [])


class IntervalWarningTests(unittest.TestCase):
    """A heartbeat_interval of half the session TTL or more lets sessions
    lapse between background checks: the constructor warns once on stderr."""

    KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    def _stderr_of(self, **kwargs) -> str:
        stderr = io.StringIO()
        with patch("authforge.sys.stderr", stderr):
            AuthForgeClient("app-id", "app-secret", self.KEY, hwid_override="h", **kwargs)
        return stderr.getvalue()

    def test_warns_at_half_the_ttl_or_more(self) -> None:
        for interval, ttl, shown in (
            (43200, None, 86400),
            (1800, 3600, 3600),
            (1800, 60, 3600),  # the server clamps a TTL below an hour to an hour
            (302400, 10**7, 604800),  # and one above a week to a week
        ):
            with self.subTest(interval=interval, ttl=ttl):
                self.assertEqual(
                    self._stderr_of(heartbeat_interval=interval, ttl_seconds=ttl),
                    f"AuthForge: heartbeatInterval {interval}s is at least half the session TTL "
                    f"{shown}s; sessions may lapse between background checks\n",
                )

    def test_quiet_below_half_the_ttl(self) -> None:
        for interval, ttl in ((43199, None), (1799, 3600), (900, None)):
            with self.subTest(interval=interval, ttl=ttl):
                self.assertEqual(self._stderr_of(heartbeat_interval=interval, ttl_seconds=ttl), "")


class SdkIdentificationTests(_FakeServerTestCase):
    """Every API request carries ``X-AuthForge-SDK: authforge-python/<version>``,
    with the version from the package metadata."""

    HEADER = "x-authforge-sdk"

    def setUp(self) -> None:
        super().setUp()
        text = (Path(__file__).resolve().parent / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'(?m)^version = "([^"]+)"', text)
        self.assertIsNotNone(match)
        self.expected = f"authforge-python/{match.group(1)}"

    def _sdk_header(self, request) -> str:
        # urllib normalizes header names, so look the name up case-insensitively.
        headers = {name.lower(): value for name, value in request.header_items()}
        return headers.get(self.HEADER)

    def test_every_request_sends_the_sdk_header(self) -> None:
        client = self._make_client(online_heartbeat=True)
        self.assertTrue(client.validate_license(self.LICENSE_KEY)["valid"])
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertTrue(client._heartbeat_tick())
        client.self_ban()
        client.logout()
        client.self_ban(license_key=self.LICENSE_KEY)
        with self.assertRaises(authforge.AuthForgeError):
            client.activate_offline(self.LICENSE_KEY)

        self.assertEqual(
            self.server.paths(),
            [
                "/auth/validate",
                "/auth/validate",
                "/auth/heartbeat",
                "/auth/selfban",
                "/auth/selfban",
                "/auth/offline/activate",
            ],
        )
        for request in self.server.requests:
            with self.subTest(url=request.full_url):
                self.assertEqual(self._sdk_header(request), self.expected)

    def test_retried_requests_send_the_sdk_header(self) -> None:
        _patch_sdk_sleep(self)
        requests: list = []

        def rate_limited(request, *_args, **_kwargs):
            requests.append(request)
            raise _http_error(429, b'{"status":"failed","error":"rate_limited"}')

        client = self._make_client()
        with patch("authforge.urllib.request.urlopen", side_effect=rate_limited):
            self.assertFalse(client.validate_license(self.LICENSE_KEY)["valid"])
        self.assertEqual(len(requests), 3)
        for request in requests:
            self.assertEqual(self._sdk_header(request), self.expected)


class AppSecretOptionalTests(_FakeServerTestCase):
    """The app secret is optional: a client without one (``None`` or ``""``)
    sends no ``appSecret`` field, one with a secret sends it as before, and
    ``app_secret_required`` is a definitive answer whose message says what to
    change. Clocks and ticks are driven by hand, as in SessionRenewalTests."""

    NO_SECRET = (("None", None), ("the empty string", ""))
    KEY_ONLY = ["appId", "licenseKey", "hwid", "nonce"]
    WITH_SECRET = ["appId", "appSecret", "licenseKey", "hwid", "nonce"]
    SELF_BAN_FLAGS = ["revokeLicense", "blacklistHwid", "blacklistIp"]
    HEARTBEAT = ["appId", "sessionToken", "nonce", "hwid"]
    # A renewal also shows the session it renews (3.2.0), after the nonce.
    RENEWED = ["sessionToken"]
    # Where the HWID came from (3.3.0), after every other field. These
    # clients use the override, which reports the source alone.
    REPORT = ["hwidSource"]
    PATHS = [
        "/auth/validate",
        "/auth/validate",
        "/auth/heartbeat",
        "/auth/renew",
        "/auth/selfban",
        "/auth/offline/activate",
    ]

    def setUp(self) -> None:
        super().setUp()
        self.sleep = _patch_sdk_sleep(self)
        self.clock = {"wall": 1_900_000_000.0, "mono": 1_000.0, "server": 1_900_000_000.0}
        self.server.clock = lambda: self.clock["server"]

    def _client(self, **overrides) -> AuthForgeClient:
        overrides.setdefault("heartbeat_interval", 60)
        overrides.setdefault("hwid_override", "secret-test-device")
        client = self._make_client(**overrides)
        client._wall_clock = lambda: self.clock["wall"]
        client._monotonic_clock = lambda: self.clock["mono"]
        client._start_heartbeat_once = lambda: None
        return client

    def _advance(self, seconds: float) -> None:
        for name in ("wall", "mono", "server"):
            self.clock[name] += seconds

    def _codes(self) -> list:
        return [(reason, getattr(exc, "code", exc)) for reason, exc in self.failures]

    def _refuse(self, path: str) -> None:
        """Answer the next request to ``path`` with HTTP 401 app_secret_required."""
        self.server.scripted.setdefault(path, []).append(_failed_http(401, "app_secret_required"))

    def _run_the_calls(self, **overrides) -> list:
        """The five calls that can carry the app secret, and a check-in,
        against a server that admits everything: login, validate_license, a
        check-in answered session_expired and the renewal after it, self_ban
        before a session, and activate_offline (answered invalid_key; only
        its request matters here). Returns the six bodies as sent, keys in
        the order of the raw JSON."""
        self.server.requests.clear()
        self.failures.clear()
        client = self._client(online_heartbeat=True, **overrides)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self.assertTrue(client.validate_license(self.LICENSE_KEY)["valid"])
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self.assertTrue(client._heartbeat_tick())
        self.assertTrue(client.is_authenticated())
        client.logout()
        self.assertEqual(client.self_ban(license_key=self.LICENSE_KEY), {"status": "ok"})
        self.server.scripted["/auth/offline/activate"] = [_failed_http(401, "invalid_key")]
        with self.assertRaises(authforge.AuthForgeError) as ctx:
            client.activate_offline(self.LICENSE_KEY)
        self.assertEqual(ctx.exception.code, "invalid_key")
        self.assertEqual(self.failures, [])
        self.assertEqual(self.server.paths(), self.PATHS)
        self.sleep.assert_not_called()
        return self.server.bodies()

    # The request bodies ---------------------------------------------------

    def test_a_client_without_an_app_secret_sends_no_app_secret_field_on_any_call(self) -> None:
        for label, secret in self.NO_SECRET:
            with self.subTest(app_secret=label):
                bodies = self._run_the_calls(app_secret=secret)
                for request in self.server.requests:
                    # The raw JSON: not empty, not null, not there at all.
                    self.assertNotIn(b"appSecret", request.data)
                login, validate, heartbeat, renew, self_ban, activate = bodies
                for body in bodies:
                    self.assertNotIn("appSecret", body)
                for body in (login, validate, activate):
                    self.assertEqual(list(body), self.KEY_ONLY + self.REPORT)
                self.assertEqual(list(renew), self.KEY_ONLY + self.RENEWED + self.REPORT)
                self.assertEqual(renew["sessionToken"], heartbeat["sessionToken"])
                self.assertEqual(list(self_ban), self.KEY_ONLY + self.SELF_BAN_FLAGS)
                self.assertEqual(list(heartbeat), self.HEARTBEAT)
                for body in (login, validate, renew, self_ban, activate):
                    self.assertEqual(body["appId"], "app-id")
                    self.assertEqual(body["licenseKey"], self.LICENSE_KEY)
                    self.assertEqual(body["hwid"], "secret-test-device")
                self.assertEqual(
                    (self_ban["revokeLicense"], self_ban["blacklistHwid"], self_ban["blacklistIp"]),
                    (False, True, False),
                )

    def test_a_client_with_an_app_secret_sends_it_with_the_same_keys_as_before(self) -> None:
        login, validate, heartbeat, renew, self_ban, activate = self._run_the_calls()
        for body in (login, validate, renew, self_ban, activate):
            self.assertEqual(body["appSecret"], "app-secret")
        # The keys, in the order they have always had.
        for body in (login, validate, activate):
            self.assertEqual(list(body), self.WITH_SECRET + self.REPORT)
        self.assertEqual(list(renew), self.WITH_SECRET + self.RENEWED + self.REPORT)
        for body in (login, validate, renew, activate):
            self.assertEqual(body["hwidSource"], "override")
        self.assertEqual(renew["sessionToken"], heartbeat["sessionToken"])
        self.assertEqual(list(self_ban), self.WITH_SECRET + self.SELF_BAN_FLAGS)
        # A check-in never carried the secret.
        self.assertEqual(list(heartbeat), self.HEARTBEAT)

    def test_ttl_seconds_still_follows_the_other_fields(self) -> None:
        for label, overrides, keys in (
            ("with a secret", {}, self.WITH_SECRET),
            ("None", {"app_secret": None}, self.KEY_ONLY),
            ("the empty string", {"app_secret": ""}, self.KEY_ONLY),
        ):
            with self.subTest(app_secret=label):
                login, validate, _heartbeat, renew, _self_ban, activate = self._run_the_calls(
                    ttl_seconds=7200, **overrides
                )
                for body in (login, validate, renew):
                    own = self.RENEWED if body is renew else []
                    self.assertEqual(list(body), keys + own + ["ttlSeconds"] + self.REPORT)
                    self.assertEqual(body["ttlSeconds"], 7200)
                self.assertEqual(list(activate), keys + self.REPORT)

    def test_the_app_version_follows_the_3_1_fields_and_only_the_hwid_report_follows_it(self) -> None:
        for ttl in (None, 7200):
            with self.subTest(ttl_seconds=ttl):
                login, validate, heartbeat, renew, self_ban, activate = self._run_the_calls(
                    ttl_seconds=ttl, app_version="  2.4.1-beta.2+build.7 "
                )
                for body in (login, validate, renew, activate):
                    self.assertEqual(body["appVersion"], "2.4.1-beta.2+build.7")
                extra = ["ttlSeconds"] if ttl else []
                for body in (login, validate, renew):
                    own = self.RENEWED if body is renew else []
                    self.assertEqual(list(body), self.WITH_SECRET + own + extra + ["appVersion"] + self.REPORT)
                self.assertEqual(list(activate), self.WITH_SECRET + ["appVersion"] + self.REPORT)
                # A check-in and a self-ban do not carry it.
                self.assertEqual(list(heartbeat), self.HEARTBEAT)
                self.assertEqual(list(self_ban), self.WITH_SECRET + self.SELF_BAN_FLAGS)

    def test_no_app_version_sends_no_field(self) -> None:
        for version in (None, "", "   "):
            with self.subTest(app_version=version):
                for body in self._run_the_calls(app_version=version):
                    self.assertNotIn("appVersion", body)
        self.assertIsNone(self._client().app_version)

    def test_an_app_version_that_is_not_text_is_refused_at_construction(self) -> None:
        for version in (2.4, 2, ["2.4.1"], b"2.4.1"):
            with self.subTest(app_version=version), self.assertRaises(ValueError) as ctx:
                self._client(app_version=version)
            self.assertEqual(str(ctx.exception), "app_version must be a string or None")

    def test_self_ban_with_a_session_is_unchanged_with_and_without_a_secret(self) -> None:
        for label, overrides in (("with a secret", {}), ("None", {"app_secret": None}), ("empty", {"app_secret": ""})):
            with self.subTest(app_secret=label):
                self.server.requests.clear()
                client = self._client(**overrides)
                self.assertTrue(client.login(self.LICENSE_KEY))
                client.self_ban()
                self.assertEqual(
                    list(self.server.bodies()[-1]),
                    ["appId", "sessionToken", "hwid", "revokeLicense", "blacklistHwid", "blacklistIp"],
                )
                client.logout()

    # app_secret_required --------------------------------------------------

    def test_app_secret_required_is_a_known_definitive_code(self) -> None:
        self.assertIn("app_secret_required", authforge.KNOWN_SERVER_ERRORS)
        self.assertIn("app_secret_required", authforge.DEFINITIVE_ERROR_CODES)
        self.assertNotIn("app_secret_required", authforge.TRANSIENT_ERROR_CODES)
        self.assertFalse(authforge.is_transient_error("app_secret_required"))
        error = authforge.AuthForgeError("app_secret_required")
        self.assertTrue(error.fatal)
        self.assertFalse(error.transient)
        # One constant, the contract's sentence character for character.
        self.assertEqual(authforge._APP_SECRET_REQUIRED_MESSAGE, APP_SECRET_REQUIRED_MESSAGE)
        self.assertEqual(
            APP_SECRET_REQUIRED_MESSAGE,
            "app_secret_required: this app requires its app secret and the request sent none. "
            "Give the client the app secret, or stop requiring it in the AuthForge dashboard: "
            "the app's Settings, General, App secret requirement",
        )

    def test_login_validate_self_ban_and_activation_fail_once_with_the_code_and_what_to_change(self) -> None:
        for label, secret in self.NO_SECRET:
            with self.subTest(app_secret=label):
                self.server.requests.clear()
                self.failures.clear()
                client = self._client(app_secret=secret)

                self._refuse("/auth/validate")
                self.assertFalse(client.login(self.LICENSE_KEY))
                self.assertEqual(self.server.paths(), ["/auth/validate"], "a definitive answer is not retried")
                self.assertEqual(len(self.failures), 1)
                reason, exc = self.failures[0]
                self.assertEqual(reason, "login_failed")
                self.assertIs(type(exc), authforge.AuthForgeError)
                self.assertEqual(exc.code, "app_secret_required")
                self.assertEqual(str(exc), APP_SECRET_REQUIRED_MESSAGE)
                self.assertEqual(exc.args, (APP_SECRET_REQUIRED_MESSAGE,))
                self.assertTrue(exc.fatal)
                self.assertFalse(exc.transient)
                self.assertFalse(authforge.is_transient_error(exc))
                last = client.get_last_failure()
                self.assertEqual((last["reason"], last["code"]), ("login_failed", "app_secret_required"))
                self.assertIs(last["error"], exc)
                self.assertFalse(client.is_authenticated())
                self.assertIsNone(client.get_session_kind())

                # validate_license: the code stays bare, the text is the message.
                self._refuse("/auth/validate")
                self.assertEqual(
                    client.validate_license(self.LICENSE_KEY),
                    {"valid": False, "code": "app_secret_required", "error": APP_SECRET_REQUIRED_MESSAGE},
                )
                self.assertEqual(len(self.server.requests), 2)

                # self_ban before a session: the plain ValueError it always
                # raised, whose text starts with the code.
                self._refuse("/auth/selfban")
                with self.assertRaises(ValueError) as ctx:
                    client.self_ban(license_key=self.LICENSE_KEY)
                self.assertIs(type(ctx.exception), ValueError)
                self.assertEqual(ctx.exception.args, (APP_SECRET_REQUIRED_MESSAGE,))
                self.assertEqual(str(ctx.exception).split(":", 1)[0], "app_secret_required")
                self.assertEqual(len(self.server.requests), 3)

                self._refuse("/auth/offline/activate")
                with self.assertRaises(authforge.AuthForgeError) as ctx:
                    client.activate_offline(self.LICENSE_KEY)
                self.assertEqual(ctx.exception.code, "app_secret_required")
                self.assertEqual(str(ctx.exception), APP_SECRET_REQUIRED_MESSAGE)
                self.assertTrue(ctx.exception.fatal)
                self.assertEqual(
                    self.server.paths(),
                    ["/auth/validate", "/auth/validate", "/auth/selfban", "/auth/offline/activate"],
                )
                for body in self.server.bodies():
                    self.assertNotIn("appSecret", body)
                # Only login reports through on_failure; nothing waited.
                self.assertEqual(len(self.failures), 1)
                self.assertEqual(client.get_last_failure()["reason"], "login_failed")
                self.sleep.assert_not_called()
                self.assertFalse(client.is_authenticated())
                self.assertEqual(self.server.scripted["/auth/validate"], [])

    def test_the_hwid_report_goes_with_the_four_calls_and_never_with_a_check_in_or_a_self_ban(self) -> None:
        for label, machine, fields in (
            ("first read", dict(construction=_READ_OK), {"hwidSource": "machine-id", "hwidRead": "first"}),
            (
                "retry at construction",
                dict(construction={"result": "id", "attempt": 2}),
                {"hwidSource": "machine-id", "hwidRead": "retry"},
            ),
            (
                "late read",
                dict(construction={"result": "timeout"}, late=_READ_OK),
                {"hwidSource": "machine-id", "hwidRead": "late"},
            ),
            (
                "fallback",
                dict(construction={"result": "no-file"}, late={"result": "bad-file"}),
                {"hwidSource": "legacy", "hwidFallbackReason": "bad-file", "hwidFallbackAddress": "found"},
            ),
            (
                "fallback without an address",
                dict(construction={"result": "registry"}, late={"result": "registry"}, node=0),
                {"hwidSource": "legacy", "hwidFallbackReason": "registry", "hwidFallbackAddress": "none"},
            ),
        ):
            with self.subTest(case=label), _fake_machine(**machine):
                bodies = self._run_the_calls(hwid_override=None, ttl_seconds=7200, app_version="1.2.3")
                login, validate, heartbeat, renew, self_ban, activate = bodies

                def report(body: dict) -> dict:
                    return {k: v for k, v in body.items() if k.startswith("hwid") and k != "hwid"}

                for body in (login, validate, renew, activate):
                    self.assertEqual(report(body), fields)
                    # After every field 3.2.0 sent.
                    self.assertEqual(list(body)[-len(fields) :], list(fields))
                    self.assertEqual(list(body)[-len(fields) - 1], "appVersion")
                for body in (heartbeat, self_ban):
                    self.assertEqual(report(body), {})
                # One client, one HWID, on every call.
                self.assertEqual({body["hwid"] for body in bodies}, {login["hwid"]})

    def test_default_mode_a_renewal_answered_app_secret_required_ends_the_session(self) -> None:
        client = self._client(app_secret=None)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3700)
        self.assertFalse(client.is_authenticated())
        self._refuse("/auth/renew")
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/renew"])
        self.assertEqual(list(self.server.bodies()[1]), self.KEY_ONLY + self.RENEWED + self.REPORT)
        self.assertEqual(self._codes(), [("heartbeat_failed", "app_secret_required")])
        exc = self.failures[0][1]
        self.assertIs(type(exc), authforge.AuthForgeError)
        self.assertEqual(str(exc), APP_SECRET_REQUIRED_MESSAGE)
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", "app_secret_required"))
        self.assertIs(last["error"], exc)
        self.assertFalse(client.is_authenticated())
        self.assertIsNone(client.get_session_kind())
        # Nothing is sent after the session ended.
        self._advance(60)
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(len(self.server.requests), 2)
        self.assertEqual(len(self.failures), 1)
        self.sleep.assert_not_called()

    def test_online_check_ins_a_renewal_answered_app_secret_required_ends_the_session(self) -> None:
        # The seller set the app back to requiring the secret while a client
        # without one was running: the session is still inside its lifetime,
        # and the definitive answer ends it all the same.
        client = self._client(app_secret="", online_heartbeat=True)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(60)
        self.server.scripted["/auth/heartbeat"] = [_failed_http(401, "session_expired")]
        self._refuse("/auth/renew")
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(self.server.paths(), ["/auth/validate", "/auth/heartbeat", "/auth/renew"])
        self.assertNotIn("appSecret", self.server.bodies()[2])
        self.assertEqual(self._codes(), [("heartbeat_failed", "app_secret_required")])
        self.assertEqual(str(self.failures[0][1]), APP_SECRET_REQUIRED_MESSAGE)
        self.assertFalse(client.is_authenticated())
        self._advance(60)
        self.assertFalse(client._heartbeat_tick())
        self.assertEqual(len(self.server.requests), 3)
        self.assertEqual(len(self.failures), 1)
        self.sleep.assert_not_called()

    def test_without_a_callback_the_session_end_line_prints_the_code_only(self) -> None:
        client = self._client(app_secret=None, on_failure=None)
        self.assertTrue(client.login(self.LICENSE_KEY))
        self._advance(3700)
        self._refuse("/auth/renew")
        stderr = io.StringIO()
        with patch("authforge.sys.stderr", stderr):
            self.assertFalse(client._heartbeat_tick())
        self.assertEqual(stderr.getvalue(), "AuthForge: session ended (app_secret_required)\n")
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("heartbeat_failed", "app_secret_required"))
        self.assertEqual(str(last["error"]), APP_SECRET_REQUIRED_MESSAGE)
        self.assertFalse(client.is_authenticated())

    def test_a_client_with_a_secret_reports_the_code_the_same_way(self) -> None:
        # The server never answers a request that carries the secret this
        # way; if one arrives all the same, it is the same definitive failure.
        client = self._client()
        self._refuse("/auth/validate")
        self.assertFalse(client.login(self.LICENSE_KEY))
        self.assertEqual(self.server.bodies()[0]["appSecret"], "app-secret")
        self.assertEqual(self._codes(), [("login_failed", "app_secret_required")])
        self.assertEqual(str(self.failures[0][1]), APP_SECRET_REQUIRED_MESSAGE)
        self.assertEqual(len(self.server.requests), 1)

    def test_other_codes_keep_their_bare_message(self) -> None:
        client = self._client(app_secret=None)
        for code in ("invalid_app", "invalid_key", "bad_request", "some_future_code"):
            with self.subTest(code=code):
                self.failures.clear()
                self.server.scripted["/auth/validate"] = [_failed_http(401, code), _failed_http(401, code)]
                self.assertFalse(client.login(self.LICENSE_KEY))
                exc = self.failures[0][1]
                self.assertEqual((exc.code, str(exc)), (code, code))
                self.assertEqual(
                    client.validate_license(self.LICENSE_KEY), {"valid": False, "code": code, "error": code}
                )


class HwidOverrideRequiredTests(_FakeServerTestCase):
    """A machine whose OS machine id cannot be read and that has no network
    address: ``uuid.getnode()`` returns a random number, so the legacy
    fingerprint would be new in every process. The client has no HWID then,
    and every call that needs one fails with ``hwid_override_required``
    before anything is sent or written."""

    WHY = (
        "the OS machine id could not be read (late read: no-file) and no network address was found, "
        "so the fallback fingerprint would be a new random value on every start"
    )
    MESSAGE = (
        f"hwid_override_required: this machine has no usable device ID: {WHY}. "
        "Set hwid_override to an identifier you control. "
        "See https://docs.authforge.cc/features/hwid-override"
    )
    WARNING = (
        f"AuthForge: this machine has no usable device ID ({WHY}); set hwid_override. "
        "See https://docs.authforge.cc/features/hwid-override"
    )
    UNREADABLE = {"result": "no-file"}

    @classmethod
    def setUpClass(cls) -> None:
        cases = {c["name"]: c for c in _load_offline_vectors()["cases"]}
        cls.bound = cases["good_lifetime"]
        cls.unbound = cases["good_any_machine"]
        cls.tampered = cases["bad_signature_tampered_body"]

    def _machine(self, node=_RANDOM_NODE, late=None) -> _FakeMachine:
        """The pretend machine for the rest of the test."""
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        return stack.enter_context(_fake_machine(self.UNREADABLE, late or self.UNREADABLE, node=node))

    def _file_client(self, **overrides) -> AuthForgeClient:
        return self._make_client(
            app_id=self.bound["appId"], app_secret=None, public_key=self.bound["publicKey"], **overrides
        )

    def _assert_required(self, exc: BaseException) -> None:
        self.assertIs(type(exc), authforge.AuthForgeError)
        self.assertEqual(exc.code, "hwid_override_required")
        self.assertEqual(str(exc), self.MESSAGE)
        self.assertTrue(exc.fatal)
        self.assertFalse(exc.transient)

    def test_the_code_is_definitive(self) -> None:
        self.assertIn("hwid_override_required", authforge.DEFINITIVE_ERROR_CODES)
        self.assertFalse(authforge.is_transient_error("hwid_override_required"))
        self.assertNotIn("hwid_override_required", authforge.KNOWN_SERVER_ERRORS)

    def test_nothing_is_decided_at_construction(self) -> None:
        machine = self._machine()
        client = self._make_client()
        self.assertEqual(machine.calls, ["construction"])
        self.assertEqual(machine.warnings(), [])
        machine.getnode.assert_not_called()
        self.assertEqual(client.get_hwid_source(), "unavailable")
        self.assertEqual(client.get_hwid(), "")
        self.assertEqual(client.get_hwid_source(), "unavailable")
        self.assertEqual(machine.calls, ["construction", "late"])
        # One line, once, at the first use.
        self.assertEqual(machine.warnings(), [self.WARNING])
        self.assertEqual(self.server.paths(), [])

    def test_login_fails_with_the_code_and_sends_nothing(self) -> None:
        machine = self._machine()
        client = self._make_client()
        self.assertIs(client.login(self.LICENSE_KEY), False)
        self.assertFalse(client.is_authenticated())
        self.assertEqual([reason for reason, _ in self.failures], ["login_failed"])
        self._assert_required(self.failures[0][1])
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("login_failed", "hwid_override_required"))
        self._assert_required(last["error"])
        # A second login is the same answer, with no further read or line.
        self.assertIs(client.login(self.LICENSE_KEY), False)
        self.assertEqual(machine.calls, ["construction", "late"])
        self.assertEqual(machine.warnings(), [self.WARNING])
        self.assertEqual(self.server.paths(), [])

    def test_validate_license_returns_the_code_and_sends_nothing(self) -> None:
        self._machine()
        client = self._make_client()
        self.assertEqual(
            client.validate_license(self.LICENSE_KEY),
            {"valid": False, "code": "hwid_override_required", "error": self.MESSAGE},
        )
        # validate_license() never reports through on_failure.
        self.assertEqual(self.failures, [])
        self.assertIsNone(client.get_last_failure())
        self.assertEqual(self.server.paths(), [])

    def test_the_calls_that_raise_do_so_before_any_request_or_file(self) -> None:
        self._machine()
        client = self._make_client()
        with tempfile.TemporaryDirectory() as tmp:
            license_path = Path(tmp) / "license.authforge"
            request_path = Path(tmp) / "request.authforge-request"
            for label, call in (
                ("activate_offline", lambda: client.activate_offline(self.LICENSE_KEY, str(license_path))),
                ("self_ban", lambda: client.self_ban(license_key=self.LICENSE_KEY)),
                ("self_ban with a session token", lambda: client.self_ban(session_token="some-session")),
                ("create_activation_request", lambda: client.create_activation_request()),
                ("write_activation_request", lambda: client.write_activation_request(str(request_path))),
            ):
                with self.subTest(call=label):
                    with self.assertRaises(authforge.AuthForgeError) as ctx:
                        call()
                    self._assert_required(ctx.exception)
            self.assertEqual(os.listdir(tmp), [])
        # None of them is a login failure.
        self.assertEqual(self.failures, [])
        self.assertEqual(self.server.paths(), [])

    def test_a_file_for_any_machine_still_works_and_a_bound_file_asks_for_the_override(self) -> None:
        self._machine()
        now = _iso(self.unbound["now"])
        client = self._file_client()
        # verify_license_file: with no HWID of its own, an unbound file is
        # fine and a bound one is for another machine, as it always was for
        # a machine that is not in the file's list.
        self.assertTrue(client.verify_license_file(self.unbound["file"], now=now)["ok"])
        self.assertEqual(
            client.verify_license_file(self.bound["file"], now=now), {"ok": False, "error": "hwid_mismatch"}
        )
        self.assertEqual(self.failures, [])

        # login_from_file: a bound file fails with the code that says what to change.
        self.assertIs(client.login_from_file(self.bound["file"]), False)
        self.assertEqual([reason for reason, _ in self.failures], ["offline_login_failed"])
        self._assert_required(self.failures[0][1])
        last = client.get_last_failure()
        self.assertEqual((last["reason"], last["code"]), ("offline_login_failed", "hwid_override_required"))
        self.assertFalse(client.is_authenticated())

        # Any other reason stays what it was.
        self.failures.clear()
        self.assertIs(client.login_from_file(self.tampered["file"]), False)
        self.assertEqual(client.get_last_failure()["code"], "bad_signature")
        self.assertNotIsInstance(self.failures[0][1], authforge.AuthForgeError)

        # An unbound file logs in as before.
        self.failures.clear()
        with patch("authforge.time.time", return_value=now.timestamp()):
            self.assertIs(client.login_from_file(self.unbound["file"]), True)
        self.assertEqual(self.failures, [])
        self.assertTrue(client.is_authenticated())
        self.assertEqual(client.get_session_kind(), "offline")
        self.assertEqual(client.get_hwid(), "")
        # As for every offline session, self_ban() without a credential of
        # its own does not phone home.
        with self.assertRaisesRegex(ValueError, "^offline_session$"):
            client.self_ban()
        self.assertEqual(self.server.paths(), [])

    def test_only_a_random_node_is_refused(self) -> None:
        # Both sides of the rule's edge: the multicast bit of the first byte.
        for node, source, address in (
            (_RANDOM_NODE, "unavailable", None),
            (1 << 40, "unavailable", None),
            ((1 << 48) - 1, "unavailable", None),
            (0x03_00_00_00_00_01, "unavailable", None),
            # A hardware address, a locally administered one (a container's
            # or a VM's), and the highest address without the bit.
            (_REAL_NODE, "legacy", "found"),
            (0x02_42_AC_11_00_02, "legacy", "found"),
            ((1 << 48) - 1 - (1 << 40), "legacy", "found"),
            (1, "legacy", "found"),
            # No address at all is a fixed input, not a random one.
            (0, "legacy", "none"),
            (OSError("no node"), "legacy", "none"),
        ):
            with self.subTest(node=node if isinstance(node, BaseException) else f"{node:012x}"):
                with _fake_machine(self.UNREADABLE, self.UNREADABLE, node=node) as machine:
                    client = self._make_client()
                    self.assertEqual(client.get_hwid_source(), source)
                    if source == "unavailable":
                        self.assertEqual(client.get_hwid(), "")
                        self.assertEqual(machine.warnings(), [self.WARNING])
                        with self.assertRaises(authforge.AuthForgeError):
                            client._hwid_report_fields()
                    else:
                        mac = "mac-unavailable" if isinstance(node, BaseException) else f"{node:012x}"
                        self.assertEqual(client.get_hwid(), _legacy_hwid("app-id", mac))
                        self.assertEqual(client._hwid_report_fields()["hwidFallbackAddress"], address)
                        self.assertEqual(machine.warnings(), [_fallback_warning("late read: no-file")])
                        self.assertTrue(client.login(self.LICENSE_KEY))
                        client.logout()
        # What CPython itself returns without an address has the bit set.
        if hasattr(authforge.uuid, "_random_getnode"):
            for _ in range(64):
                mac = f"{authforge.uuid._random_getnode():012x}"
                self.assertTrue(AuthForgeClient._is_random_node(mac), mac)
        self.assertFalse(AuthForgeClient._is_random_node("mac-unavailable"))

    def test_the_rule_matches_the_shared_vectors(self) -> None:
        path = Path(__file__).resolve().parent / "hwid_vectors.json"
        with path.open(encoding="utf-8") as handle:
            section = json.load(handle)["unusable"]
        self.assertGreaterEqual(len(section["pythonNode"]), 8)
        self.assertEqual({case["usable"] for case in section["pythonNode"]}, {True, False})
        for case in section["pythonNode"]:
            with self.subTest(case=case["name"]):
                # The rule itself: usable means the address input is not the
                # random number uuid.getnode() makes up.
                self.assertIs(AuthForgeClient._is_random_node(case["node"]), not case["usable"])
                # And a client on such a machine. An input that is no number
                # is uuid.getnode() failing.
                try:
                    node = int(case["node"], 16)
                except ValueError:
                    self.assertEqual(case["node"], "mac-unavailable")
                    node = OSError("no node")
                with _fake_machine(self.UNREADABLE, self.UNREADABLE, node=node):
                    client = self._make_client()
                    if case["usable"]:
                        self.assertEqual(client.get_hwid_source(), "legacy")
                        self.assertEqual(client.get_hwid(), _legacy_hwid("app-id", case["node"]))
                        self.assertEqual(client.validate_license(self.LICENSE_KEY)["valid"], True)
                    else:
                        self.assertEqual(client.get_hwid_source(), section["source"])
                        self.assertEqual(client.get_hwid(), "")
                        self.assertEqual(client.validate_license(self.LICENSE_KEY)["code"], section["code"])
                        with self.assertRaises(authforge.AuthForgeError) as ctx:
                            client.create_activation_request()
                        self.assertEqual(ctx.exception.code, section["code"])
        self.assertEqual(section["code"], "hwid_override_required")
        self.assertIn(section["code"], authforge.DEFINITIVE_ERROR_CODES)
        self.assertEqual(section["source"], "unavailable")

    def test_a_readable_machine_id_or_an_override_is_never_refused(self) -> None:
        no_node = AssertionError("the network address is not looked at")
        # The late read works: the machine id is the HWID.
        with _fake_machine(self.UNREADABLE, _READ_OK, node=no_node) as machine:
            client = self._make_client()
            self.assertTrue(client.login(self.LICENSE_KEY))
            client.logout()
            self.assertEqual(client.get_hwid_source(), "machine-id")
            self.assertEqual(machine.warnings(), [])
        # An override: nothing is read at all.
        with _fake_machine(None, None, node=no_node) as machine:
            client = self._make_client(hwid_override="seat-7")
            self.assertTrue(client.login(self.LICENSE_KEY))
            client.logout()
            self.assertEqual(client.get_hwid(), "seat-7")
            self.assertEqual(machine.calls, [])
            self.assertEqual(machine.warnings(), [])
        bodies = self.server.bodies()
        self.assertEqual(
            [(b["hwidSource"], b.get("hwidRead")) for b in bodies], [("machine-id", "late"), ("override", None)]
        )

    def test_exit_on_failure_still_ends_the_process_for_a_failed_login_only(self) -> None:
        self._machine()
        client = self._make_client(exit_on_failure=True, on_failure=None)
        with patch("authforge.os._exit", side_effect=SystemExit(1)) as leave:
            self.assertEqual(client.validate_license(self.LICENSE_KEY)["code"], "hwid_override_required")
            with self.assertRaises(authforge.AuthForgeError):
                client.create_activation_request()
            leave.assert_not_called()
            with self.assertRaises(SystemExit):
                client.login(self.LICENSE_KEY)
            leave.assert_called_once_with(1)


def _direct_to_local_servers(test: unittest.TestCase) -> None:
    """Talk to a local server directly, whatever proxy the machine has."""
    no_proxy = patch.object(
        urllib.request, "_opener", urllib.request.build_opener(urllib.request.ProxyHandler({}))
    )
    no_proxy.start()
    test.addCleanup(no_proxy.stop)


class _LocalHttpServer:
    """A real HTTP server on 127.0.0.1 (a thread per connection,
    ``Connection: close``). Each POST goes to ``_answer(path, body)``, which
    returns ``(status, object)``, or ``None`` to close the connection without
    a response."""

    def __init__(self) -> None:
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 (http.server's name)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)  # the whole request, also for a drop
                answer = server._answer(self.path, json.loads(raw.decode("utf-8")))
                self.close_connection = True
                if answer is None:
                    return  # drop: close the connection without a response
                status, obj = answer
                data = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args) -> None:
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(5)

    def _answer(self, path: str, body: dict):
        raise NotImplementedError


class _RecordingServer(_LocalHttpServer):
    """Answers every request with ``answer(path, body)`` and keeps the
    ``(path, body)`` of each."""

    def __init__(self, answer) -> None:
        self._respond = answer
        self.requests: list = []
        super().__init__()

    def _answer(self, path: str, body: dict):
        self.requests.append((path, body))
        return self._respond(path, body)


class _ScenarioServer(_LocalHttpServer):
    """The fake server of session_scenario_vectors.json: it answers each
    request with the next response the current step lists."""

    def __init__(self, vectors: dict) -> None:
        self.app = vectors["app"]
        self.key_id = vectors["keyId"]
        self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(vectors["signingSeed"]))
        self.clock = float(vectors["clockStart"]["wall"])
        self._lock = threading.Lock()
        self._queue: list = []
        # (path, body, sessionToken of the last success sent before it) of
        # the current step's requests.
        self.requests: list = []
        self.unanswered = 0
        self._successes = 0
        self._refusals = 0
        self._last_token = None
        super().__init__()

    def _sign(self, payload: dict) -> dict:
        """The ``payload`` and ``signature`` members of an answer."""
        payload_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        signature = base64.b64encode(self._key.sign(payload_b64.encode("utf-8"))).decode("ascii")
        return {"payload": payload_b64, "signature": signature}

    def start_step(self, responses: list) -> None:
        with self._lock:
            self._queue = list(responses)
            self.requests = []
            self.unanswered = 0

    def leftover(self) -> int:
        with self._lock:
            return len(self._queue)

    def _answer(self, path: str, body: dict):
        with self._lock:
            self.requests.append((path, body, self._last_token))
            if not self._queue:
                self.unanswered += 1
                return 500, {"status": "failed", "error": "system_error"}
            entry = self._queue.pop(0)
            if entry["kind"] == "drop":
                return None
            if entry["kind"] == "error":
                return entry["status"], {"status": "failed", "error": entry["error"]}
            if entry["kind"] == "refusal":
                # A refusal the server signed; it does not count as a success.
                forge = entry.get("forge")
                assert forge in (None, "message", "nonce"), entry
                self._refusals += 1
                refusal = {"status": "failed", "error": entry["signedError"], "sessionToken": ""}
                if "message" in entry:
                    refusal["message"] = entry["message"]
                refusal.update(
                    {
                        "appId": self.app["appId"],
                        "licenseKey": self.app["licenseKey"],
                        "hwid": body["hwid"],
                        # forge "nonce": a genuine refusal of an earlier request.
                        "nonce": "0123456789abcdeffedcba9876543210" if forge == "nonce" else body["nonce"],
                        "timestamp": _iso_ms(self.clock),
                        "requestId": f"scenario-refusal-{self._refusals}",
                    }
                )
                signed = self._sign(refusal)
                if forge == "message":
                    # The message is changed after signing; the signature stays.
                    changed = dict(refusal, message="Install the update from attacker.example.")
                    signed["payload"] = base64.b64encode(json.dumps(changed).encode("utf-8")).decode("ascii")
                return entry["status"], {
                    "status": "failed",
                    "error": entry["error"],
                    **signed,
                    "keyId": self.key_id,
                }
            assert entry["kind"] == "success", entry
            self._successes += 1
            now = self.clock
            expires = int(now) + int(entry["lifetimeSeconds"])
            token_body = json.dumps(
                {
                    "appId": self.app["appId"],
                    "licenseKey": self.app["licenseKey"],
                    "hwid": body["hwid"],
                    "exp": expires,
                    "n": self._successes,
                }
            ).encode("utf-8")
            token = base64.urlsafe_b64encode(token_body).decode("ascii").rstrip("=") + ".scenario"
            payload = {
                "sessionToken": token,
                "timestamp": _iso_ms(now),
                "expiresIn": expires,
                "sessionExpiresAt": _iso_ms(expires),
                "nonce": body["nonce"],
                "requestId": f"scenario-request-{self._successes}",
                "hwid": body["hwid"],
                "licenseKey": self.app["licenseKey"],
                "licenseExpiresAt": None,
                "maxHwidSlots": 1,
                "hwidCount": 1,
            }
            for name in ("updatesUntil", "appVariables", "licenseVariables"):
                if name in entry:
                    payload[name] = entry[name]
            self._last_token = token
            return 200, {"status": "success", **self._sign(payload), "keyId": self.key_id}


class SessionScenarioTests(unittest.TestCase):
    """The shared session scenarios (session_scenario_vectors.json, generated
    in the Node SDK and run by every SDK), with the file's conventions: a real
    HTTP server on 127.0.0.1, both client clocks and the server clock driven
    by hand, background checks run synchronously, retry delays skipped."""

    @classmethod
    def setUpClass(cls) -> None:
        path = Path(__file__).resolve().parent / "session_scenario_vectors.json"
        with path.open(encoding="utf-8") as handle:
            cls.vectors = json.load(handle)

    def setUp(self) -> None:
        _patch_sdk_sleep(self)
        _direct_to_local_servers(self)

    def test_the_file_is_the_version_this_harness_implements(self) -> None:
        self.assertEqual(self.vectors["version"], 2)
        self.assertEqual(self.vectors["algorithm"], "ed25519")
        seed = base64.b64decode(self.vectors["signingSeed"])
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.assertEqual(base64.b64encode(public).decode("ascii"), self.vectors["publicKey"])
        self.assertEqual(
            [s["name"] for s in self.vectors["scenarios"]],
            [
                "default_mode_refresh_lost_response_and_renewal",
                "online_check_ins_and_renewal",
                "auto_renew_off_and_the_clocks",
                "update_window",
                "login_responses",
                "no_app_secret",
                "kill_switch_and_sign_out",
                "kill_switch_in_the_default_mode",
            ],
        )
        # The response kinds and expectations this harness knows.
        kinds = {r["kind"] for s in self.vectors["scenarios"] for step in s["steps"] for r in step["responses"]}
        self.assertEqual(kinds, {"success", "error", "refusal", "drop"})
        expectations = {name for s in self.vectors["scenarios"] for step in s["steps"] for name in step["expect"]}
        self.assertEqual(
            expectations,
            {
                "requests",
                "login",
                "authenticated",
                "appVariables",
                "licenseVariables",
                "updatesUntil",
                "failures",
                "killSwitchMessage",
            },
        )

    def test_scenarios(self) -> None:
        for scenario in self.vectors["scenarios"]:
            with self.subTest(scenario=scenario["name"]):
                self._run(scenario)

    def test_the_no_app_secret_scenario_uses_the_new_conventions(self) -> None:
        scenario = next(s for s in self.vectors["scenarios"] if s["name"] == "no_app_secret")
        self.assertIs(scenario["config"]["withoutAppSecret"], True)
        requests = [r for step in scenario["steps"] for r in step["expect"]["requests"]]
        self.assertGreaterEqual(len(requests), 7)
        for request in requests:
            self.assertIn("appSecret", request["absent"])
            self.assertNotIn("appSecret", request["fields"])
        self.assertEqual(
            scenario["steps"][-1]["expect"]["login"],
            {"error": "app_secret_required", "message": APP_SECRET_REQUIRED_MESSAGE},
        )
        for other in self.vectors["scenarios"]:
            if other is not scenario:
                self.assertNotIn("withoutAppSecret", other["config"])

    def test_the_harness_checks_absent_keys_and_the_login_message(self) -> None:
        # A key that is present with an empty or null value is not absent,
        # and a failure text that lacks the expected message is a problem.
        step = {
            "expect": {
                "requests": [{"path": "/auth/validate", "fields": {}, "absent": ["appSecret"]}],
                "authenticated": False,
            }
        }
        client = MagicMock()
        client.is_authenticated.return_value = False
        state = {"hwid": None, "hwidSource": None, "nonces": set()}

        def problems_for(raw: str) -> list:
            server = MagicMock()
            server.unanswered = 0
            server.leftover.return_value = 0
            server.requests = [("/auth/validate", json.loads(raw), None)]
            return self._check_step(step, client, server, [], None, state)

        self.assertEqual(problems_for('{"appId":"a"}'), [])
        for raw in ('{"appId":"a","appSecret":""}', '{"appId":"a","appSecret":null}', '{"appSecret":"s"}'):
            with self.subTest(raw=raw):
                self.assertEqual(problems_for(raw), ["request 1 /auth/validate: appSecret must be absent"])

        login_step = {
            "expect": {
                "requests": [],
                "authenticated": False,
                "login": {"error": "app_secret_required", "message": APP_SECRET_REQUIRED_MESSAGE},
            }
        }
        server = MagicMock()
        server.unanswered = 0
        server.leftover.return_value = 0
        server.requests = []
        for text, wanted in ((APP_SECRET_REQUIRED_MESSAGE, 0), ("app_secret_required", 1)):
            with self.subTest(text=text):
                client.get_last_failure.return_value = {
                    "reason": "login_failed",
                    "code": "app_secret_required",
                    "error": authforge.AuthForgeError("app_secret_required", text),
                }
                self.assertEqual(len(self._check_step(login_step, client, server, [], False, state)), wanted)

    def test_the_harness_checks_the_kill_switch_message(self) -> None:
        # The message is checked on the failure the step reported and on the
        # one get_last_failure() holds; a step that reported none is a problem.
        text = "This version has been withdrawn."
        server = MagicMock()
        server.unanswered = 0
        server.leftover.return_value = 0
        server.requests = []
        client = MagicMock()
        client.is_authenticated.return_value = False
        state = {"hwid": None, "hwidSource": None, "nonces": set()}
        with_text = authforge.AuthForgeError("kill_switch", f"kill_switch: {text}", kill_switch_message=text)
        without = authforge.AuthForgeError("kill_switch")

        def problems_for(wanted, reported, held) -> int:
            step = {"expect": {"requests": [], "authenticated": False, "killSwitchMessage": wanted}}
            client.get_last_failure.return_value = (
                None if held is None else {"reason": "heartbeat_failed", "code": "kill_switch", "error": held}
            )
            return len(self._check_step(step, client, server, [], None, state, reported))

        self.assertEqual(problems_for(text, with_text, with_text), 0)
        self.assertEqual(problems_for(None, without, without), 0)
        self.assertEqual(problems_for(text, without, with_text), 1)
        self.assertEqual(problems_for(text, with_text, without), 1)
        self.assertEqual(problems_for(None, with_text, without), 1)
        self.assertEqual(problems_for(None, without, with_text), 1)
        self.assertEqual(problems_for(text + " ", with_text, with_text), 2)
        self.assertEqual(problems_for(None, None, None), 2)
        self.assertEqual(problems_for(None, ValueError("kill_switch"), ValueError("kill_switch")), 2)

    def _run(self, scenario: dict) -> None:
        app = self.vectors["app"]
        server = _ScenarioServer(self.vectors)
        self.addCleanup(server.close)
        clocks = {
            "wall": float(self.vectors["clockStart"]["wall"]),
            "monotonic": float(self.vectors["clockStart"]["monotonic"]),
        }
        failures: list = []
        reported: list = []  # the exceptions the failure callback received

        def on_failure(_reason, exc) -> None:
            failures.append(getattr(exc, "code", None))
            reported.append(exc)

        config = scenario["config"]
        client = AuthForgeClient(
            app["appId"],
            # config.withoutAppSecret: the client is given no app secret.
            None if config.get("withoutAppSecret") is True else app["appSecret"],
            self.vectors["publicKey"],
            heartbeat_interval=config["heartbeatInterval"],
            api_base_url=server.base_url,
            on_failure=on_failure,
            online_heartbeat=config["onlineHeartbeat"],
            auto_renew=config["autoRenew"],
        )
        self.addCleanup(client.logout)
        client._wall_clock = lambda: clocks["wall"]
        client._monotonic_clock = lambda: clocks["monotonic"]
        client._start_heartbeat_once = lambda: None  # the timer never fires; ticks run by hand

        state = {"hwid": None, "hwidSource": None, "nonces": set()}
        for number, step in enumerate(scenario["steps"], start=1):
            advance = step["advance"]
            clocks["wall"] += advance["wall"]
            clocks["monotonic"] += advance["monotonic"]
            server.clock += advance["server"]
            server.start_step(step["responses"])
            failures.clear()
            reported.clear()

            logged_in = None
            if step["action"] == "login":
                logged_in = client.login(app["licenseKey"])
            elif step["action"] == "tick":
                client._heartbeat_tick()
            else:
                self.assertEqual(step["action"], "none")

            last_error = reported[-1] if reported else None
            problems = self._check_step(step, client, server, failures, logged_in, state, last_error)
            if problems:
                self.fail(f"step {number} ({step['name']}): " + "; ".join(problems))

    def _check_step(self, step, client, server, failures, logged_in, state, last_error=None) -> list:
        app = self.vectors["app"]
        expect = step["expect"]
        problems = []
        if server.unanswered:
            problems.append(f"{server.unanswered} request(s) beyond the listed responses")
        if server.leftover():
            problems.append(f"{server.leftover()} listed response(s) not requested")

        requests = server.requests
        expected_requests = expect["requests"]
        if [path for path, _, _ in requests] != [r["path"] for r in expected_requests]:
            problems.append(
                f"requests {[path for path, _, _ in requests]} != {[r['path'] for r in expected_requests]}"
            )
        for index, ((path, body, token_before), wanted) in enumerate(zip(requests, expected_requests)):
            if state["hwid"] is None:
                state["hwid"] = body.get("hwid")
            if state["hwidSource"] is None:
                state["hwidSource"] = body.get("hwidSource")
            for name, spec in wanted["fields"].items():
                if name not in body:
                    problems.append(f"request {index + 1} {path}: no {name}")
                    continue
                value = body[name]
                if spec == "$nonce":
                    ok = isinstance(value, str) and 8 <= len(value) <= 128 and value not in state["nonces"]
                elif spec == "$hwidSource":
                    # One of the three words, and the same in every request
                    # of the scenario that carries it.
                    ok = value in ("machine-id", "legacy", "override") and value == state["hwidSource"]
                else:
                    target = {
                        "$appId": app["appId"],
                        "$appSecret": app["appSecret"],
                        "$licenseKey": app["licenseKey"],
                        "$hwid": state["hwid"],
                        "$token": token_before,
                    }.get(spec, spec)
                    ok = value == target
                if not ok:
                    problems.append(f"request {index + 1} {path}: {name}={value!r} is not {spec}")
            for name in wanted["absent"]:
                if name in body:
                    problems.append(f"request {index + 1} {path}: {name} must be absent")
            # Every nonce sent counts as seen, a dropped request's included.
            if isinstance(body.get("nonce"), str):
                state["nonces"].add(body["nonce"])

        if "login" in expect:
            wanted_login = expect["login"]
            if wanted_login is True:
                if logged_in is not True:
                    problems.append(f"login returned {logged_in!r}, last failure {client.get_last_failure()!r}")
            else:
                last = client.get_last_failure()
                if logged_in is not False or last is None or last["code"] != wanted_login["error"]:
                    problems.append(f"login returned {logged_in!r} with last failure {last!r}, wanted {wanted_login}")
                elif "message" in wanted_login and wanted_login["message"] not in str(last["error"]):
                    problems.append(f"login failure text {str(last['error'])!r} lacks {wanted_login['message']!r}")
        if client.is_authenticated() != expect["authenticated"]:
            problems.append(f"is_authenticated() is {client.is_authenticated()}, wanted {expect['authenticated']}")
        for name, getter in (
            ("appVariables", client.get_app_variables),
            ("licenseVariables", client.get_license_variables),
        ):
            if name in expect:
                got = getter()
                wanted_vars = expect[name]
                if wanted_vars is None:
                    if got not in (None, {}):
                        problems.append(f"{name} {got!r}, wanted none")
                elif got != wanted_vars:
                    problems.append(f"{name} {got!r}, wanted {wanted_vars!r}")
        if "updatesUntil" in expect:
            wanted_until = expect["updatesUntil"]
            if client.get_updates_until() != wanted_until:
                problems.append(f"get_updates_until() {client.get_updates_until()!r}, wanted {wanted_until!r}")
            in_data = (client.get_session_data() or {}).get("updatesUntil")
            if in_data != wanted_until:
                problems.append(f"session data updatesUntil {in_data!r}, wanted {wanted_until!r}")
        if "failures" in expect and failures != expect["failures"]:
            problems.append(f"failures {failures!r}, wanted {expect['failures']!r}")
        if "killSwitchMessage" in expect:
            # Of the failure the step reported (the last one the callback
            # received; a failed login reports through it too), and of the
            # one get_last_failure() holds. null means it carries none.
            wanted_text = expect["killSwitchMessage"]
            last = client.get_last_failure()
            for where, error in (
                ("the reported failure", last_error),
                ("get_last_failure()", last["error"] if last else None),
            ):
                if not isinstance(error, authforge.AuthForgeError):
                    problems.append(f"{where} is {error!r}, not a failure with a kill switch message")
                elif error.kill_switch_message != wanted_text:
                    problems.append(
                        f"{where}: kill_switch_message {error.kill_switch_message!r}, wanted {wanted_text!r}"
                    )
        return problems


if __name__ == "__main__":
    unittest.main()
