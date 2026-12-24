"""Ironclad safety guard ensuring pre-existing selected courses can NEVER be modified or withdrawn."""

from __future__ import annotations

from dataclasses import dataclass, field

from tongji_agent.errors import fail


@dataclass(frozen=True)
class CourseTarget:
    teach_class_id: str
    teach_class_code: str
    course_code: str
    course_name: str
    teacher_name: str = ""
    schedule_text: str = ""

    def to_payload_item(self) -> dict[str, str]:
        return {
            "teachClassId": self.teach_class_id,
            "teachClassCode": self.teach_class_code,
            "courseCode": self.course_code,
            "courseName": self.course_name,
            "teacherName": self.teacher_name,
        }


@dataclass
class SelectedCourseGuard:
    """Snapshots all pre-existing selected courses and hard-blocks touching them."""

    protected_ids: frozenset[str]
    protected_codes: frozenset[str]
    test_elected_ids: set[str] = field(default_factory=set)
    test_elected_codes: set[str] = field(default_factory=set)

    @classmethod
    def from_selected_items(cls, selected: list[dict[str, object]]) -> SelectedCourseGuard:
        ids: set[str] = set()
        codes: set[str] = set()
        for item in selected:
            for id_key in ("teachClassId", "id", "classId"):
                val = item.get(id_key)
                if val is not None and str(val).strip():
                    ids.add(str(val).strip())
            for code_key in ("teachClassCode", "class_code", "old_class_code", "teachingClassCode"):
                val = item.get(code_key)
                if val is not None and str(val).strip():
                    codes.add(str(val).strip())
        return cls(protected_ids=frozenset(ids), protected_codes=frozenset(codes))

    def is_protected(self, teach_class_id: str, teach_class_code: str) -> bool:
        return teach_class_id in self.protected_ids or teach_class_code in self.protected_codes

    def assert_can_elect(self, target: CourseTarget) -> None:
        if self.is_protected(target.teach_class_id, target.teach_class_code):
            fail(
                "protected_course",
                f"安全护栏拦截：目标教学班 {target.teach_class_code} ({target.course_name}) "
                "属于已选受保护课程，禁止重选或覆盖。",
                403,
            )

    def record_test_elected(self, target: CourseTarget) -> None:
        if self.is_protected(target.teach_class_id, target.teach_class_code):
            fail("protected_course", "安全护栏拦截：禁止将已选受保护课程标记为测试课。", 403)
        self.test_elected_ids.add(target.teach_class_id)
        self.test_elected_codes.add(target.teach_class_code)

    def assert_can_withdraw(self, target: CourseTarget) -> None:
        if self.is_protected(target.teach_class_id, target.teach_class_code):
            fail(
                "protected_course",
                f"安全护栏拦截：目标教学班 {target.teach_class_code} ({target.course_name}) "
                "属于已选受保护课程，严禁退课！",
                403,
            )
        if (
            target.teach_class_id not in self.test_elected_ids
            and target.teach_class_code not in self.test_elected_codes
        ):
            fail(
                "untracked_withdraw_blocked",
                f"安全护栏拦截：仅允许退选本次测试会话中新选入的课程，"
                f"教学班 {target.teach_class_code} 不在测试选入记录中。",
                403,
            )

    def validate_elect_payload(self, payload: dict[str, object], *, action: str) -> None:
        elect_list = payload.get("elecClassList")
        withdraw_list = payload.get("withdrawClassList")
        if not isinstance(elect_list, list) or not isinstance(withdraw_list, list):
            fail("invalid_payload", "写请求体缺少合法的 elecClassList 或 withdrawClassList。", 400)
            raise AssertionError  # unreachable

        if action == "elect":
            if withdraw_list:
                fail("protected_course", "安全护栏拦截：选课写请求中 withdrawClassList 必须为空。", 403)
            for item in elect_list:
                if not isinstance(item, dict):
                    fail("invalid_payload", "elecClassList 元素格式无效。", 400)
                    raise AssertionError  # unreachable
                if self.is_protected(str(item.get("teachClassId", "")), str(item.get("teachClassCode", ""))):
                    fail("protected_course", "安全护栏拦截：elecClassList 包含已选受保护课程。", 403)
        elif action == "withdraw":
            if elect_list:
                fail("protected_course", "安全护栏拦截：退课清理请求中 elecClassList 必须为空。", 403)
            if not withdraw_list:
                fail("invalid_payload", "退课清理请求中 withdrawClassList 不能为空。", 400)
            for item in withdraw_list:
                if not isinstance(item, dict):
                    fail("invalid_payload", "withdrawClassList 元素格式无效。", 400)
                    raise AssertionError  # unreachable
                tid = str(item.get("teachClassId", ""))
                tcode = str(item.get("teachClassCode", ""))
                if self.is_protected(tid, tcode) or (
                    tid not in self.test_elected_ids and tcode not in self.test_elected_codes
                ):
                    fail("protected_course", "安全护栏拦截：withdrawClassList 包含受保护或未登记测试课。", 403)
        else:
            fail("invalid_payload", f"未知写操作类型：{action}", 400)
