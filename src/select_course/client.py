"""Guarded Tongji 1-system election query and write-test client reusing tongji_agent."""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from tongji_agent import site
from tongji_agent.errors import PortalError, changed, fail, login_required, restricted
from tongji_agent.results import check_message, unpack

from .config import ElectionConfig
from .crypto import ElectSigner
from .guard import CourseTarget, SelectedCourseGuard
from .session import AuthBundle

LOG = logging.getLogger(__name__)

TEACH_CLASS_LIMIT = "/api/electionservice/student/getTeachClass4Limit"
ELECT_SUBMIT = "/api/electionservice/student/elect"
ELECT_RESULT_TEMPLATE = "/api/electionservice/student/{round_id}/electRes"


def _extract_schedule_text(item: dict[str, Any]) -> str:
    times = item.get("times")
    if isinstance(times, list) and times:
        first = times[0]
        if isinstance(first, dict) and first.get("value"):
            return str(first["value"])
    for key in ("arrangementInfo", "timeTable", "classTime"):
        val = item.get(key)
        if val:
            return str(val)
    return "未知时间"


def normalize_teach_class(item: dict[str, Any]) -> CourseTarget:
    tid = str(item.get("teachClassId") or item.get("id") or "").strip()
    tcode = str(item.get("teachClassCode") or item.get("class_code") or "").strip()
    ccode = str(item.get("courseCode") or item.get("course_code") or "").strip()
    cname = str(item.get("courseName") or item.get("name") or "").strip()
    teacher = str(item.get("teacherName") or item.get("teacher") or "").strip()
    if not tid or not tcode:
        changed("教学班条目缺少 teachClassId 或 teachClassCode")
    return CourseTarget(
        teach_class_id=tid,
        teach_class_code=tcode,
        course_code=ccode,
        course_name=cname,
        teacher_name=teacher,
        schedule_text=_extract_schedule_text(item),
    )


@dataclass(frozen=True)
class ElectionResult:
    ok: bool
    status: str
    failed_reasons: dict[str, Any]
    success_ids: tuple[str, ...]
    raw_data: dict[str, Any]


@dataclass(frozen=True)
class ResolvedContext:
    round_id: str
    calendar_id: str
    round_name: str = ""


class ElectionClient:
    """HTTP client with connection pooling, bounded polling, backoff, and protected-course guard."""

    def __init__(
        self,
        config: ElectionConfig,
        auth: AuthBundle,
        *,
        reauth_callback: Callable[[], AuthBundle] | None = None,
        http_client: httpx.Client | None = None,
        max_consecutive_failures: int = 5,
        max_polls: int = 15,
        poll_interval_seconds: float = 1.5,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.config = config
        self.auth = auth
        self.reauth_callback = reauth_callback
        self.max_consecutive_failures = max_consecutive_failures
        self.max_polls = max_polls
        self.poll_interval_seconds = poll_interval_seconds
        self._sleep = sleep_fn
        self._consecutive_failures = 0
        self.signer = ElectSigner(
            aes_key=config.aes_key,
            aes_iv=config.aes_iv,
            encoding_mode=config.encoding_mode,
        )
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(
            base_url=site.ORIGIN,
            timeout=httpx.Timeout(15.0, connect=5.0),
            follow_redirects=False,
            trust_env=False,
        )
        self._apply_auth(auth)

    def _apply_auth(self, auth: AuthBundle) -> None:
        if not auth.session_id:
            fail("session_missing", "拒绝应用空的 sessionid，保留原会话状态。", 401)
        self.auth = auth
        self._http.cookies.clear()
        for k, v in auth.cookies.items():
            self._http.cookies.set(k, v, domain="1.tongji.edu.cn")
        self._http.headers.update(
            {
                "User-Agent": auth.user_agent,
                "Origin": site.ORIGIN,
                "Referer": f"{site.ORIGIN}{site.ELECTION}",
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "zh-CN,zh;q=0.9",
                "X-Requested-With": "XMLHttpRequest",
            }
        )

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> ElectionClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self.max_consecutive_failures:
            fail(
                "circuit_open",
                f"连续 {self._consecutive_failures} 次请求异常，已触发熔断停止以保护账号安全。",
                503,
            )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_reauth: bool = True,
    ) -> Any:
        attempt = 0
        while True:
            attempt += 1
            try:
                response = self._http.request(
                    method,
                    path,
                    params=params,
                    data=data,
                    json=json_body,
                )
            except httpx.HTTPError as exc:
                self._record_failure()
                if attempt <= 2:
                    delay = (1.5**attempt) + random.uniform(0.2, 0.8)
                    LOG.warning("网络请求异常 (%s)，%.1fs 后重试...", type(exc).__name__, delay)
                    self._sleep(delay)
                    continue
                fail("network_error", f"请求 1 系统网络失败：{type(exc).__name__}", 502)

            if response.status_code == 401 or 300 <= response.status_code < 400:
                if allow_reauth and self.reauth_callback is not None:
                    LOG.warning("检测到会话失效 (HTTP %s)，尝试重新扫码刷新会话...", response.status_code)
                    new_auth = self.reauth_callback()
                    self._apply_auth(new_auth)
                    return self._request_json(
                        method,
                        path,
                        params=params,
                        data=data,
                        json_body=json_body,
                        allow_reauth=False,
                    )
                login_required()

            if response.status_code == 403:
                restricted()

            if response.status_code == 429 or response.status_code >= 500:
                self._record_failure()
                if attempt <= 3:
                    delay = (2.0**attempt) + random.uniform(0.3, 1.0)
                    LOG.warning("上游返回 HTTP %s，指数退避 %.1fs...", response.status_code, delay)
                    self._sleep(delay)
                    continue
                if response.status_code == 429:
                    fail("rate_limited", "学校系统限流 (HTTP 429)，已停止请求。", 429)
                fail("upstream_http", f"学校系统持续返回 HTTP {response.status_code}。", 502)

            if not (200 <= response.status_code < 300):
                self._record_failure()
                fail("upstream_http", f"请求返回非预期状态码 HTTP {response.status_code}。", 502)

            try:
                payload = response.json()
            except ValueError:
                self._record_failure()
                if "html" in (response.headers.get("content-type") or "").lower():
                    login_required()
                changed("学校接口返回非 JSON 响应")

            try:
                unpacked = unpack(payload)
            except PortalError as exc:
                if exc.code == "login_required" and allow_reauth and self.reauth_callback is not None:
                    new_auth = self.reauth_callback()
                    self._apply_auth(new_auth)
                    return self._request_json(
                        method,
                        path,
                        params=params,
                        data=data,
                        json_body=json_body,
                        allow_reauth=False,
                    )
                raise

            self._consecutive_failures = 0
            return unpacked

    def list_rounds(self) -> list[dict[str, Any]]:
        data = self._request_json("POST", site.ROUNDS)
        if not isinstance(data, list):
            changed("getRounds 返回结构不是列表")
        return [item for item in data if isinstance(item, dict)]

    def list_calendars(self) -> list[dict[str, Any]]:
        data = self._request_json("GET", site.CALENDAR_LIST)
        if not isinstance(data, list):
            changed("schoolCalendar/list 返回结构不是列表")
        return [item for item in data if isinstance(item, dict)]

    def resolve_context(self) -> ResolvedContext:
        round_id = self.config.round_id
        calendar_id = self.config.calendar_id
        round_name = ""

        if not calendar_id:
            for item in self.list_calendars():
                full_name = str(item.get("fullName") or item.get("name") or "")
                if self.config.term in full_name.replace(" ", ""):
                    cid = item.get("id") or item.get("calendarId")
                    if cid is not None:
                        calendar_id = str(cid)
                        break

        if not round_id:
            rounds = self.list_rounds()
            matched = None
            for r in rounds:
                r_cal = str(r.get("calendarId") or "")
                if calendar_id and r_cal == calendar_id:
                    matched = r
                    break
            if matched is None and rounds:
                matched = rounds[0]
            if matched is not None:
                rid = matched.get("id") or matched.get("roundId")
                if rid is not None:
                    round_id = str(rid)
                if not calendar_id and matched.get("calendarId") is not None:
                    calendar_id = str(matched["calendarId"])
                round_name = str(matched.get("name") or matched.get("roundName") or "")

        if not round_id or not calendar_id:
            fail(
                "context_unresolved",
                "未能自动探测到第二学期的 roundId 或 calendarId，请在私有 .env 中显式填写 TJ_ROUND_ID 与 TJ_CALENDAR_ID。",
                400,
            )
            raise AssertionError  # unreachable
        return ResolvedContext(round_id=round_id, calendar_id=calendar_id, round_name=round_name)

    def query_selected_courses(self, calendar_id: str) -> list[dict[str, Any]]:
        """Query student's currently selected courses for the given calendarId."""
        data = self._request_json(
            "POST",
            site.COURSE_LIST,
            params={"calendarId": calendar_id},
            json_body={"calendarId": int(calendar_id) if calendar_id.isdigit() else calendar_id},
        )
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict):
            for key in ("list", "courses", "data"):
                nested = data.get(key)
                if isinstance(nested, list):
                    return [x for x in nested if isinstance(x, dict)]
        changed("个人已选课表返回结构无法识别")
        raise AssertionError  # unreachable

    def query_teach_classes(
        self,
        *,
        course_code: str,
        round_id: str,
        calendar_id: str,
    ) -> list[CourseTarget]:
        data = self._request_json(
            "POST",
            TEACH_CLASS_LIMIT,
            params={
                "roundId": round_id,
                "courseCode": course_code,
                "studentId": self.config.student_id,
                "calendarId": calendar_id,
            },
        )
        if not isinstance(data, list):
            changed("getTeachClass4Limit 返回结构不是教学班列表")
        return [normalize_teach_class(item) for item in data if isinstance(item, dict)]

    def query_selected_and_unselected(
        self,
        *,
        ctx: ResolvedContext,
        course_codes: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        selected_raw = self.query_selected_courses(ctx.calendar_id)
        guard = SelectedCourseGuard.from_selected_items(selected_raw)

        codes = course_codes if course_codes is not None else self.config.course_codes
        unselected_by_course: dict[str, list[CourseTarget]] = {}
        selected_in_candidates: dict[str, list[CourseTarget]] = {}
        for code in codes:
            all_classes = self.query_teach_classes(
                course_code=code,
                round_id=ctx.round_id,
                calendar_id=ctx.calendar_id,
            )
            unselected_by_course[code] = [
                c for c in all_classes if not guard.is_protected(c.teach_class_id, c.teach_class_code)
            ]
            selected_in_candidates[code] = [
                c for c in all_classes if guard.is_protected(c.teach_class_id, c.teach_class_code)
            ]

        return {
            "term": self.config.term,
            "round_id": ctx.round_id,
            "calendar_id": ctx.calendar_id,
            "round_name": ctx.round_name,
            "selected_courses": selected_raw,
            "selected_count": len(selected_raw),
            "protected_ids_count": len(guard.protected_ids),
            "protected_codes_count": len(guard.protected_codes),
            "unselected_by_course": unselected_by_course,
            "selected_in_candidates": selected_in_candidates,
            "guard": guard,
        }

    def _poll_elect_result(self, *, round_id: str, expected_class_id: str) -> ElectionResult:
        res_path = ELECT_RESULT_TEMPLATE.format(round_id=round_id)
        for poll_idx in range(1, self.max_polls + 1):
            jitter = random.uniform(0.15, 0.45)
            self._sleep(self.poll_interval_seconds + jitter)
            data = self._request_json("POST", res_path)
            if not isinstance(data, dict):
                changed("electRes 返回 data 不是 JSON 对象")

            status = str(data.get("status") or "")
            if status == "Processing":
                LOG.info("选/退课任务处理中 (%d/%d)...", poll_idx, self.max_polls)
                continue

            if status == "Ready":
                failed_reasons = data.get("failedReasons")
                if not isinstance(failed_reasons, dict):
                    failed_reasons = {}
                for reason_text in failed_reasons.values():
                    if isinstance(reason_text, str):
                        check_message(reason_text)

                raw_success = data.get("success") or data.get("successList") or []
                success_ids: list[str] = []
                if isinstance(raw_success, list):
                    for item in raw_success:
                        if isinstance(item, dict):
                            sid = item.get("teachClassId") or item.get("id")
                            if sid is not None:
                                success_ids.append(str(sid))
                        elif item is not None:
                            success_ids.append(str(item))

                # Guard against false positives: empty failedReasons alone is NOT enough
                # unless success_ids explicitly confirms the target (or caller verifies timetable).
                confirmed = (not failed_reasons) and (
                    (expected_class_id in success_ids) if success_ids else False
                )
                return ElectionResult(
                    ok=confirmed,
                    status=status,
                    failed_reasons=failed_reasons,
                    success_ids=tuple(success_ids),
                    raw_data=data,
                )

            fail("unexpected_status", f"electRes 返回未知状态：{status!r}", 502)

        fail("poll_timeout", f"等待 electRes 超过最大轮询次数 ({self.max_polls})，已中止等待。", 504)
        raise AssertionError  # unreachable

    def _submit_guarded_write(
        self,
        *,
        action: str,
        target: CourseTarget,
        ctx: ResolvedContext,
        guard: SelectedCourseGuard,
        dry_run: bool = False,
    ) -> ElectionResult:
        round_val: int | str = int(ctx.round_id) if ctx.round_id.isdigit() else ctx.round_id
        if action == "elect":
            guard.assert_can_elect(target)
            payload: dict[str, Any] = {
                "roundId": round_val,
                "elecClassList": [target.to_payload_item()],
                "withdrawClassList": [],
            }
        elif action == "withdraw":
            guard.assert_can_withdraw(target)
            payload = {
                "roundId": round_val,
                "elecClassList": [],
                "withdrawClassList": [target.to_payload_item()],
            }
        else:
            fail("invalid_action", f"不支持的写操作：{action}", 400)

        guard.validate_elect_payload(payload, action=action)
        signed = self.signer.prepare(
            student_id=self.config.student_id,
            course_code=target.course_code,
            teach_class_id=target.teach_class_id,
            calendar_id=ctx.calendar_id,
            payload=payload,
        )

        if dry_run:
            LOG.info(
                "[DRY-RUN] 护栏校验通过，未发送真实写请求: action=%s class=%s(%s) mode=%s",
                action,
                target.teach_class_code,
                target.course_name,
                signed.mode,
            )
            return ElectionResult(
                ok=True,
                status="DryRun",
                failed_reasons={},
                success_ids=(target.teach_class_id,),
                raw_data={"dry_run": True, "action": action, "encoding_mode": signed.mode},
            )

        # Must succeed at HTTP + business-code level BEFORE polling electRes (fixes R3).
        self._request_json(
            "POST",
            ELECT_SUBMIT,
            data=signed.form_data,
            json_body=signed.json_data,
        )
        result = self._poll_elect_result(round_id=ctx.round_id, expected_class_id=target.teach_class_id)

        # Secondary timetable confirmation when electRes omits success list but has no failedReasons.
        if not result.ok and result.status == "Ready" and not result.failed_reasons:
            selected_after = self.query_selected_courses(ctx.calendar_id)
            after_guard = SelectedCourseGuard.from_selected_items(selected_after)
            is_listed = after_guard.is_protected(target.teach_class_id, target.teach_class_code)
            confirmed = is_listed if action == "elect" else (not is_listed)
            result = ElectionResult(
                ok=confirmed,
                status=result.status,
                failed_reasons=result.failed_reasons,
                success_ids=(target.teach_class_id,) if confirmed else result.success_ids,
                raw_data={**result.raw_data, "verified_by_timetable": confirmed},
            )

        if action == "elect" and result.ok:
            guard.record_test_elected(target)
        return result

    def test_write_roundtrip(
        self,
        *,
        course_code: str,
        teach_class_code: str,
        ctx: ResolvedContext,
        cleanup: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Run a guarded elect -> verify -> optional withdraw-cleanup roundtrip on an UNSELECTED course."""
        snapshot = self.query_selected_and_unselected(ctx=ctx, course_codes=(course_code,))
        guard: SelectedCourseGuard = snapshot["guard"]
        unselected: list[CourseTarget] = snapshot["unselected_by_course"].get(course_code, [])

        target = next((c for c in unselected if c.teach_class_code == teach_class_code), None)
        if target is None:
            if guard.is_protected("", teach_class_code):
                fail(
                    "protected_course",
                    f"安全护栏拦截：教学班 {teach_class_code} 已在你的已选课表中，严禁用于写测试！",
                    403,
                )
            fail(
                "target_not_found",
                f"在课程 {course_code} 的未选教学班中未找到 {teach_class_code}。",
                404,
            )
            raise AssertionError  # unreachable

        elect_res = self._submit_guarded_write(
            action="elect",
            target=target,
            ctx=ctx,
            guard=guard,
            dry_run=dry_run,
        )

        withdraw_res: ElectionResult | None = None
        if cleanup and elect_res.ok:
            if dry_run:
                guard.record_test_elected(target)
            withdraw_res = self._submit_guarded_write(
                action="withdraw",
                target=target,
                ctx=ctx,
                guard=guard,
                dry_run=dry_run,
            )

        return {
            "target": {
                "teach_class_id": target.teach_class_id,
                "teach_class_code": target.teach_class_code,
                "course_code": target.course_code,
                "course_name": target.course_name,
                "teacher_name": target.teacher_name,
            },
            "dry_run": dry_run,
            "elect": {
                "ok": elect_res.ok,
                "status": elect_res.status,
                "failed_reasons": elect_res.failed_reasons,
            },
            "cleanup_withdraw": (
                {
                    "ok": withdraw_res.ok,
                    "status": withdraw_res.status,
                    "failed_reasons": withdraw_res.failed_reasons,
                }
                if withdraw_res is not None
                else None
            ),
        }
