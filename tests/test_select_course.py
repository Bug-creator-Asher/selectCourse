"""Offline unit tests for select_course covering security, crypto, guardrails, and HTTP state machine."""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pydantic import SecretStr
from tongji_agent.errors import PortalError

from select_course.client import ElectionClient, ResolvedContext
from select_course.config import ElectionConfig, load_config
from select_course.crypto import ElectSigner, compact_json
from select_course.guard import CourseTarget, SelectedCourseGuard
from select_course.session import AuthBundle


def _write_env(path: Path, content: str, mode: int = 0o600) -> Path:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _decrypt_aes_cbc(b64_text: str, key: bytes, iv: bytes) -> str:
    raw = base64.b64decode(b64_text)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(raw) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    return plain.decode("utf-8")


def test_load_config_enforces_chmod_600_and_secret_wrapping(tmp_path: Path) -> None:
    env_file = _write_env(
        tmp_path / "selectcourse.env",
        (
            "TJ_STUDENT_ID='2051912'\n"
            "TJ_TERM='2026-2027学年第2学期'\n"
            "TJ_COURSE_CODES='320004, 002011'\n"
            "TJ_ELECT_AES_KEY='1234567890abcdef'\n"
            "TJ_ELECT_AES_IV='abcdef1234567890'\n"
        ),
        mode=0o644,
    )
    with pytest.raises(PortalError) as exc:
        load_config(env_file)
    assert exc.value.code == "unsafe_credentials"

    os.chmod(env_file, 0o600)
    cfg = load_config(env_file)
    assert cfg.student_id == "2051912"
    assert cfg.term == "2026-2027学年第2学期"
    assert cfg.course_codes == ("320004", "002011")
    assert cfg.has_crypto()
    assert "1234567890abcdef" not in repr(cfg)


def test_load_config_rejects_bad_aes_lengths_and_unknown_keys(tmp_path: Path) -> None:
    bad_key = _write_env(
        tmp_path / "bad_key.env",
        "TJ_STUDENT_ID='2051912'\nTJ_ELECT_AES_KEY='short'\nTJ_ELECT_AES_IV='abcdef1234567890'\n",
    )
    with pytest.raises(PortalError) as exc:
        load_config(bad_key)
    assert exc.value.code == "config_invalid"

    unknown_key = _write_env(
        tmp_path / "unknown.env",
        "TJ_STUDENT_ID='2051912'\nTJ_PASSWORD='never_allowed'\n",
    )
    with pytest.raises(PortalError) as exc2:
        load_config(unknown_key)
    assert exc2.value.code == "config_invalid"


def test_signer_offline_aes_roundtrip_and_no_double_encoding() -> None:
    key = "1234567890abcdef"
    iv = "abcdef1234567890"
    signer = ElectSigner(
        aes_key=SecretStr(key),
        aes_iv=SecretStr(iv),
        encoding_mode="single_form",
    )
    payload = {
        "roundId": 5343,
        "elecClassList": [{"teachClassId": "1001", "courseName": "体育(4)"}],
        "withdrawClassList": [],
    }
    assert compact_json(payload) == (
        '{"roundId":5343,"elecClassList":[{"teachClassId":"1001","courseName":"体育(4)"}],"withdrawClassList":[]}'
    )

    signed = signer.prepare(
        student_id="2051912",
        course_code="320004",
        teach_class_id="1001",
        calendar_id="116",
        payload=payload,
        timestamp_ms="1700000000000",
    )
    assert signed.form_data is not None
    # single_form keeps raw base64 without pre-percent-encoding
    assert "%" not in signed.form_data["ciphertext"]
    decrypted_quoted = _decrypt_aes_cbc(signed.form_data["ciphertext"], key.encode(), iv.encode())
    decrypted = urllib.parse.unquote(decrypted_quoted)
    assert "体育(4)" in decrypted
    assert decrypted.startswith("2051912&320004&1001&116&1700000000000&")


def test_signer_missing_key_raises_controlled_error() -> None:
    signer = ElectSigner(aes_key=None, aes_iv=None, encoding_mode="single_form")
    with pytest.raises(PortalError) as exc:
        signer.prepare(
            student_id="2051912",
            course_code="320004",
            teach_class_id="1001",
            calendar_id="116",
            payload={"roundId": 1, "elecClassList": [], "withdrawClassList": []},
        )
    assert exc.value.code == "crypto_key_missing"


def test_guard_blocks_all_modifications_to_selected_courses() -> None:
    guard = SelectedCourseGuard.from_selected_items(
        [{"teachClassId": "9001", "teachClassCode": "00100101", "courseName": "高等数学"}]
    )
    protected_target = CourseTarget("9001", "00100101", "001001", "高等数学")
    unselected_target = CourseTarget("9002", "32000428", "320004", "体育(4)")

    with pytest.raises(PortalError) as exc_elect:
        guard.assert_can_elect(protected_target)
    assert exc_elect.value.code == "protected_course"

    with pytest.raises(PortalError) as exc_withdraw:
        guard.assert_can_withdraw(protected_target)
    assert exc_withdraw.value.code == "protected_course"

    # Untracked unselected course also cannot be withdrawn unless elected in this session
    with pytest.raises(PortalError) as exc_untracked:
        guard.assert_can_withdraw(unselected_target)
    assert exc_untracked.value.code == "untracked_withdraw_blocked"

    # Elect -> record -> withdraw succeeds
    guard.assert_can_elect(unselected_target)
    guard.record_test_elected(unselected_target)
    guard.assert_can_withdraw(unselected_target)


def _make_config(encoding_mode: str = "single_form") -> ElectionConfig:
    return ElectionConfig(
        student_id="2051912",
        term="2026-2027学年第2学期",
        course_codes=("320004",),
        aes_key=SecretStr("1234567890abcdef"),
        aes_iv=SecretStr("abcdef1234567890"),
        encoding_mode=encoding_mode,  # type: ignore[arg-type]
    )


def _make_auth(sid: str = "valid-session") -> AuthBundle:
    return AuthBundle(cookies={"sessionid": sid}, user_agent="Mozilla/5.0 Test")


def test_client_resolves_semester2_and_runs_guarded_write_roundtrip() -> None:
    selected_db: list[dict[str, Any]] = [
        {"teachClassId": "9001", "teachClassCode": "00100101", "courseName": "高等数学"}
    ]
    elect_calls: list[dict[str, Any]] = []
    poll_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        path = request.url.path
        if path == "/api/baseresservice/schoolCalendar/list":
            return httpx.Response(
                200,
                json={"code": 200, "data": [{"id": 120, "fullName": "2026-2027学年第2学期"}]},
            )
        if path == "/api/electionservice/student/getRounds":
            return httpx.Response(
                200,
                json={"code": 200, "data": [{"id": 6001, "calendarId": 120, "name": "第二轮选课"}]},
            )
        if path == "/api/electionservice/reportManagement/findStudentTimetab":
            return httpx.Response(200, json={"code": 200, "data": list(selected_db)})
        if path == "/api/electionservice/student/getTeachClass4Limit":
            return httpx.Response(
                200,
                json={
                    "code": 200,
                    "data": [
                        {
                            "teachClassId": "9001",
                            "teachClassCode": "00100101",
                            "courseCode": "320004",
                            "courseName": "高等数学",
                            "teacherName": "张老师",
                            "times": [],
                        },
                        {
                            "teachClassId": "9002",
                            "teachClassCode": "32000428",
                            "courseCode": "320004",
                            "courseName": "体育(4)",
                            "teacherName": "李老师",
                            "times": [{"value": "周二 3-4节"}],
                        },
                    ],
                },
            )
        if path == "/api/electionservice/student/elect":
            elect_calls.append({"body": request.content.decode("utf-8")})
            if len(elect_calls) == 1:
                selected_db.append(
                    {"teachClassId": "9002", "teachClassCode": "32000428", "courseName": "体育(4)"}
                )
            else:
                selected_db[:] = [x for x in selected_db if x["teachClassId"] != "9002"]
            poll_count = 0
            return httpx.Response(200, json={"code": 200, "data": {"accepted": True}})
        if path == "/api/electionservice/student/6001/electRes":
            poll_count += 1
            if poll_count == 1:
                return httpx.Response(200, json={"code": 200, "data": {"status": "Processing"}})
            return httpx.Response(
                200,
                json={"code": 200, "data": {"status": "Ready", "failedReasons": {}, "success": []}},
            )
        return httpx.Response(404, json={"code": 404, "msg": "not found"})

    http = httpx.Client(base_url="https://1.tongji.edu.cn", transport=httpx.MockTransport(handler))
    with ElectionClient(_make_config(), _make_auth(), http_client=http, sleep_fn=lambda _: None) as client:
        ctx = client.resolve_context()
        assert ctx == ResolvedContext(round_id="6001", calendar_id="120", round_name="第二轮选课")

        # Cannot touch protected course 00100101
        with pytest.raises(PortalError) as exc_prot:
            client.test_write_roundtrip(course_code="320004", teach_class_code="00100101", ctx=ctx)
        assert exc_prot.value.code == "protected_course"

        # Dry run sends zero elect requests
        dry = client.test_write_roundtrip(
            course_code="320004", teach_class_code="32000428", ctx=ctx, dry_run=True
        )
        assert dry["elect"]["status"] == "DryRun"
        assert dry["cleanup_withdraw"]["status"] == "DryRun"
        assert len(elect_calls) == 0

        # Real roundtrip elects unselected course and withdraws it cleanly, leaving 9001 untouched
        live = client.test_write_roundtrip(
            course_code="320004", teach_class_code="32000428", ctx=ctx, cleanup=True, dry_run=False
        )
        assert live["elect"]["ok"] is True
        assert live["cleanup_withdraw"]["ok"] is True
        assert len(elect_calls) == 2
        assert [c["teachClassId"] for c in selected_db] == ["9001"]


def test_client_bounded_polling_and_401_reauth() -> None:
    reauth_called = 0

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/electionservice/student/getRounds":
            if "sessionid=expired" in request.headers.get("cookie", ""):
                return httpx.Response(401, json={"code": 401, "msg": "登录超时"})
            return httpx.Response(200, json={"code": 200, "data": [{"id": 6001, "calendarId": 120}]})
        if request.url.path == "/api/electionservice/student/6001/electRes":
            return httpx.Response(200, json={"code": 200, "data": {"status": "Processing"}})
        return httpx.Response(200, json={"code": 200, "data": {}})

    def reauth() -> AuthBundle:
        nonlocal reauth_called
        reauth_called += 1
        return _make_auth("fresh-session")

    http = httpx.Client(base_url="https://1.tongji.edu.cn", transport=httpx.MockTransport(handler))
    with ElectionClient(
        _make_config(),
        _make_auth("expired"),
        reauth_callback=reauth,
        http_client=http,
        max_polls=3,
        sleep_fn=lambda _: None,
    ) as client:
        rounds = client.list_rounds()
        assert len(rounds) == 1
        assert reauth_called == 1

        with pytest.raises(PortalError) as exc:
            client._poll_elect_result(round_id="6001", expected_class_id="9002")
        assert exc.value.code == "poll_timeout"


def test_elect_failure_does_not_poll_elect_res() -> None:
    polled = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal polled
        if request.url.path == "/api/electionservice/student/elect":
            return httpx.Response(200, json={"code": 500, "msg": "加密校验失败"})
        if request.url.path.endswith("/electRes"):
            polled = True
            return httpx.Response(200, json={"code": 200, "data": {"status": "Ready", "failedReasons": {}}})
        return httpx.Response(200, json={"code": 200, "data": []})

    http = httpx.Client(base_url="https://1.tongji.edu.cn", transport=httpx.MockTransport(handler))
    guard = SelectedCourseGuard(protected_ids=frozenset(), protected_codes=frozenset())
    target = CourseTarget("9002", "32000428", "320004", "体育(4)")
    ctx = ResolvedContext(round_id="6001", calendar_id="120")

    with ElectionClient(_make_config(), _make_auth(), http_client=http, sleep_fn=lambda _: None) as client:
        with pytest.raises(PortalError) as exc:
            client._submit_guarded_write(action="elect", target=target, ctx=ctx, guard=guard)
        assert exc.value.code == "upstream_rejected"
        assert polled is False


def test_json_compact_has_no_spaces() -> None:
    raw = json.loads(compact_json({"a": 1, "b": "中文"}))
    assert raw == {"a": 1, "b": "中文"}
