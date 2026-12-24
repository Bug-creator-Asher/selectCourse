"""Private .env configuration loader aligned with tongji_agent.credentials."""

from __future__ import annotations

import io
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dotenv.parser import parse_stream
from pydantic import SecretStr
from tongji_agent.credentials import _check_stat
from tongji_agent.errors import fail
from tongji_agent.runtime import state_dir
from tongji_agent.schema import normalize_term

EncodingMode = Literal["single_form", "legacy_double_quote", "plain_json"]
BrowserKind = Literal["auto", "chrome", "chromium", "msedge"]

SUPPORTED_KEYS = frozenset(
    {
        "TJ_STUDENT_ID",
        "TJ_TERM",
        "TJ_ROUND_ID",
        "TJ_CALENDAR_ID",
        "TJ_COURSE_CODES",
        "TJ_ELECT_AES_KEY",
        "TJ_ELECT_AES_IV",
        "TJ_ELECT_ENCODING_MODE",
        "TJ_BROWSER",
    }
)

VALID_AES_KEY_LENGTHS = frozenset({16, 24, 32})
VALID_AES_IV_LENGTH = 16


def default_env_path() -> Path:
    return state_dir() / "selectcourse.env"


@dataclass(frozen=True)
class ElectionConfig:
    """Single source of truth for election queries and guarded write tests."""

    student_id: str
    term: str
    round_id: str | None = None
    calendar_id: str | None = None
    course_codes: tuple[str, ...] = ()
    aes_key: SecretStr | None = None
    aes_iv: SecretStr | None = None
    encoding_mode: EncodingMode = "single_form"
    browser: BrowserKind = "auto"

    def has_crypto(self) -> bool:
        return self.aes_key is not None and self.aes_iv is not None


def _validate_secret_material(raw_key: str, raw_iv: str) -> tuple[SecretStr | None, SecretStr | None]:
    if not raw_key and not raw_iv:
        return None, None
    if not raw_key or not raw_iv:
        fail("config_invalid", "TJ_ELECT_AES_KEY 与 TJ_ELECT_AES_IV 必须同时填写或同时留空。", 400)
    key_bytes = raw_key.encode("utf-8")
    iv_bytes = raw_iv.encode("utf-8")
    if len(key_bytes) not in VALID_AES_KEY_LENGTHS:
        fail("config_invalid", "TJ_ELECT_AES_KEY UTF-8 长度必须为 16、24 或 32 字节。", 400)
    if len(iv_bytes) != VALID_AES_IV_LENGTH:
        fail("config_invalid", "TJ_ELECT_AES_IV UTF-8 长度必须为 16 字节。", 400)
    return SecretStr(raw_key), SecretStr(raw_iv)


def _read_private_env(path: Path) -> dict[str, str]:
    """Read a user-owned private .env using tongji_agent's exact file security checks."""
    try:
        _check_stat(path.lstat())
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as handle:
            _check_stat(os.fstat(handle.fileno()))
            raw = handle.read(8193)
        if len(raw) > 8192:
            fail("unsafe_credentials", "本机 selectcourse.env 过大（上限 8KB）。", 400)
        text = raw.decode("utf-8-sig")
    except FileNotFoundError:
        fail(
            "config_missing",
            f"找不到私有配置文件：{path}。请按 .env.example 创建并执行 chmod 600。",
            400,
        )
    except (OSError, UnicodeError):
        fail("config_invalid", "无法安全读取私有 .env，请检查文件权限（chmod 600）与 UTF-8 编码。", 400)

    values: dict[str, str] = {}
    for binding in parse_stream(io.StringIO(text)):
        if binding.error or (binding.key and (binding.key not in SUPPORTED_KEYS or binding.key in values)):
            fail("config_invalid", "私有 .env 存在语法错误、未知键或重复键，请对照 .env.example 检查。", 400)
        if binding.key:
            values[binding.key] = (binding.value or "").strip()
    return values


def load_config(path: Path | None = None) -> ElectionConfig:
    env_path = path or default_env_path()
    values = _read_private_env(env_path)

    return _build_config(values)


def load_config_from_env() -> ElectionConfig:
    """Load config from environment variables (for remote VM credential-card execution)."""
    values = {k: os.environ.get(k, "").strip() for k in SUPPORTED_KEYS if os.environ.get(k) is not None}
    return _build_config(values)


def _build_config(values: dict[str, str]) -> ElectionConfig:
    student_id = values.get("TJ_STUDENT_ID", "")
    if not student_id or not student_id.isdigit() or len(student_id) > 24:
        fail("config_invalid", "TJ_STUDENT_ID 必须为有效数字学号。", 400)

    raw_term = values.get("TJ_TERM") or "2026-2027学年第2学期"
    try:
        term = normalize_term(raw_term)
    except ValueError as exc:
        fail("config_invalid", str(exc), 400)

    round_id = values.get("TJ_ROUND_ID") or None
    calendar_id = values.get("TJ_CALENDAR_ID") or None
    for label, val in (("TJ_ROUND_ID", round_id), ("TJ_CALENDAR_ID", calendar_id)):
        if val is not None and not val.isdigit():
            fail("config_invalid", f"{label} 必须为数字或留空。", 400)

    raw_codes = values.get("TJ_COURSE_CODES", "")
    course_codes = tuple(c.strip() for c in raw_codes.split(",") if c.strip())

    aes_key, aes_iv = _validate_secret_material(
        values.get("TJ_ELECT_AES_KEY", ""),
        values.get("TJ_ELECT_AES_IV", ""),
    )

    mode = values.get("TJ_ELECT_ENCODING_MODE") or "single_form"
    if mode not in ("single_form", "legacy_double_quote", "plain_json"):
        fail(
            "config_invalid",
            "TJ_ELECT_ENCODING_MODE 仅支持 single_form、legacy_double_quote 或 plain_json。",
            400,
        )

    browser = values.get("TJ_BROWSER") or "auto"
    if browser not in ("auto", "chrome", "chromium", "msedge"):
        fail("config_invalid", "TJ_BROWSER 仅支持 auto、chrome、chromium 或 msedge。", 400)

    return ElectionConfig(
        student_id=student_id,
        term=term,
        round_id=round_id,
        calendar_id=calendar_id,
        course_codes=course_codes,
        aes_key=aes_key,
        aes_iv=aes_iv,
        encoding_mode=mode,  # type: ignore[arg-type]
        browser=browser,  # type: ignore[arg-type]
    )
