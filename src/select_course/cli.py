"""CLI entrypoint for Semester 2 selected/unselected queries and guarded write-path tests."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from tongji_agent.errors import PortalError, fail

from .client import ElectionClient
from .config import default_env_path, load_config, load_config_from_env
from .session import AuthBundle, QrBrowserAuth

DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    # Prevent httpx from logging sensitive query params or headers at INFO/DEBUG.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def _dump(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="select-course",
        description="同济 1 系统第二学期已选/未选课查询与受保护写链路验证工具（复用 tongji_agent）",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help=f"私有配置文件路径（默认：{default_env_path()}）",
    )
    parser.add_argument(
        "--from-env",
        action="store_true",
        help="从当前进程环境变量读取配置与 TJ_SESSION_ID（适用于远程环境免桌面实测）",
    )
    parser.add_argument("--verbose", action="store_true", help="输出调试日志（不含敏感凭据）")

    sub = parser.add_subparsers(dest="command", required=True)

    q_cmd = sub.add_parser("query", help="查询第二学期已选/未选课程")
    q_cmd.add_argument(
        "--course-codes",
        default="",
        help="逗号分隔的课程编码（覆盖 .env 中的 TJ_COURSE_CODES）",
    )

    w_cmd = sub.add_parser("test-write", help="在已选课硬锁保护下对指定未选教学班执行选课/退课闭环实测")
    w_cmd.add_argument("--course-code", required=True, help="目标课程编码（如 320004）")
    w_cmd.add_argument("--class-code", required=True, help="目标未选教学班课程序号（如 32000428）")
    w_cmd.add_argument("--dry-run", action="store_true", help="仅做护栏校验与签名预演，不发送真实写请求")
    w_cmd.add_argument(
        "--no-cleanup",
        action="store_true",
        help="选课成功后不自动退选（默认自动退选清理并核验已选课表不变）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    try:
        config = load_config_from_env() if args.from_env else load_config(args.env_file)
        env_session_id = os.environ.get("TJ_SESSION_ID", "").strip()
        if args.from_env or env_session_id:
            if not env_session_id:
                fail("session_missing", "使用 --from-env 模式时必须提供 TJ_SESSION_ID 环境变量。", 401)
            auth = AuthBundle(cookies={"sessionid": env_session_id}, user_agent=DEFAULT_BROWSER_UA)
            reauth_cb = None
        else:
            auth_provider = QrBrowserAuth(browser=config.browser)
            auth = auth_provider.authenticate(force=True)
            reauth_cb = lambda: auth_provider.authenticate(force=False)  # noqa: E731

        with ElectionClient(
            config,
            auth,
            reauth_callback=reauth_cb,
        ) as client:
            ctx = client.resolve_context()
            if args.command == "query":
                override_codes = tuple(c.strip() for c in args.course_codes.split(",") if c.strip())
                codes = override_codes or config.course_codes
                result = client.query_selected_and_unselected(ctx=ctx, course_codes=codes)
                _dump(
                    {
                        "ok": True,
                        "term": result["term"],
                        "round_id": result["round_id"],
                        "calendar_id": result["calendar_id"],
                        "round_name": result["round_name"],
                        "selected_count": result["selected_count"],
                        "selected_courses": result["selected_courses"],
                        "unselected_by_course": {
                            code: [
                                {
                                    "teach_class_id": item.teach_class_id,
                                    "teach_class_code": item.teach_class_code,
                                    "course_name": item.course_name,
                                    "teacher_name": item.teacher_name,
                                    "schedule": item.schedule_text,
                                }
                                for item in items
                            ]
                            for code, items in result["unselected_by_course"].items()
                        },
                    }
                )
                return 0

            if args.command == "test-write":
                report = client.test_write_roundtrip(
                    course_code=args.course_code.strip(),
                    teach_class_code=args.class_code.strip(),
                    ctx=ctx,
                    cleanup=not args.no_cleanup,
                    dry_run=args.dry_run,
                )
                _dump({"ok": True, **report})
                return 0

        return 2
    except PortalError as exc:
        _dump({"ok": False, "error": exc.public()})
        return 1


if __name__ == "__main__":
    sys.exit(main())
