"""Interactive QR-code browser login reusing tongji_agent.browser.BrowserSession."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from tongji_agent import site
from tongji_agent.browser import BrowserSession
from tongji_agent.errors import fail

from .config import BrowserKind

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthBundle:
    """Cookies extracted from an interactive Playwright session (never logged)."""

    cookies: dict[str, str]
    user_agent: str

    @property
    def session_id(self) -> str:
        return self.cookies.get("sessionid", "")


class QrBrowserAuth:
    """Launches a visible tj BrowserSession for interactive QR-code sign-in."""

    def __init__(
        self,
        *,
        browser: BrowserKind = "auto",
        login_timeout_seconds: float = 180.0,
        reauth_cooldown_seconds: float = 90.0,
    ):
        self.browser = browser
        self.login_timeout_seconds = login_timeout_seconds
        self.reauth_cooldown_seconds = reauth_cooldown_seconds
        self._last_attempt: float | None = None

    async def authenticate_async(self, *, force: bool = False) -> AuthBundle:
        now = time.monotonic()
        if (
            not force
            and self._last_attempt is not None
            and now - self._last_attempt < self.reauth_cooldown_seconds
        ):
            fail(
                "reauth_cooldown",
                f"距离上次登录尝试不足 {int(self.reauth_cooldown_seconds)} 秒，已暂停重复拉起浏览器。",
                429,
            )
        self._last_attempt = now

        session = BrowserSession(demo=False, headless=False, browser=self.browser)
        try:
            await session.start()
            await session.launch_login()
            LOG.info("已拉起专用浏览器，请在浏览器窗口中扫码登录同济统一身份认证并等待进入 1 系统工作台...")

            deadline = time.monotonic() + self.login_timeout_seconds
            while time.monotonic() < deadline:
                state = (await session.status())["state"]
                if state == "ready":
                    break
                if state == "browser_closed":
                    fail("browser_closed", "专用浏览器在登录完成前已关闭。", 503)
                await asyncio.sleep(0.5)
            else:
                fail("login_timeout", "等待扫码登录超时，未获取到有效 1 系统会话。", 408)

            assert session.context is not None
            raw_cookies = await session.context.cookies(site.ORIGIN)
            cookie_map = {
                str(c["name"]): str(c["value"])
                for c in raw_cookies
                if c.get("name") and c.get("value") is not None
            }
            if not cookie_map.get("sessionid"):
                fail("session_missing", "已进入工作台但未提取到 sessionid Cookie，请核对登录态。", 401)

            ua = str(await session.page.evaluate("() => navigator.userAgent"))
            LOG.info("扫码登录成功，已安全提取 1 系统会话 Cookie（已脱敏）。")
            return AuthBundle(cookies=cookie_map, user_agent=ua)
        finally:
            await session.close()

    def authenticate(self, *, force: bool = False) -> AuthBundle:
        return asyncio.run(self.authenticate_async(force=force))
