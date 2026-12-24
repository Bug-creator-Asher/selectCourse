"""Offline election payload signer with zero third-party network dependencies."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pydantic import SecretStr
from tongji_agent.errors import fail

from .config import VALID_AES_IV_LENGTH, VALID_AES_KEY_LENGTHS, EncodingMode


def compact_json(payload: dict[str, Any]) -> str:
    """Match browser JSON.stringify: compact separators and raw UTF-8 characters."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def encrypt_aes_cbc(plaintext: str, key: bytes, iv: bytes) -> bytes:
    if len(key) not in VALID_AES_KEY_LENGTHS:
        fail("crypto_invalid", "AES Key 长度无效，必须为 16/24/32 字节。", 400)
    if len(iv) != VALID_AES_IV_LENGTH:
        fail("crypto_invalid", "AES IV 长度无效，必须为 16 字节。", 400)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    return encryptor.update(padded) + encryptor.finalize()


@dataclass(frozen=True)
class SignedRequest:
    """Prepared HTTP body for POST /api/electionservice/student/elect."""

    mode: EncodingMode
    form_data: dict[str, str] | None = None
    json_data: dict[str, Any] | None = None


class ElectSigner:
    """Builds elect request bodies using user-supplied local .env keys only."""

    def __init__(
        self,
        *,
        aes_key: SecretStr | None,
        aes_iv: SecretStr | None,
        encoding_mode: EncodingMode = "single_form",
    ):
        self._aes_key = aes_key
        self._aes_iv = aes_iv
        self.encoding_mode = encoding_mode

    def prepare(
        self,
        *,
        student_id: str,
        course_code: str,
        teach_class_id: str | int,
        calendar_id: str | int,
        payload: dict[str, Any],
        timestamp_ms: str | None = None,
    ) -> SignedRequest:
        if self.encoding_mode == "plain_json":
            return SignedRequest(mode="plain_json", json_data=payload)

        if self._aes_key is None or self._aes_iv is None:
            fail(
                "crypto_key_missing",
                "当前编码模式需要加密密钥，请在私有 .env 中手动填写 TJ_ELECT_AES_KEY 与 TJ_ELECT_AES_IV，"
                "或在非加密轮次将 TJ_ELECT_ENCODING_MODE 设为 plain_json。",
                400,
            )
            raise AssertionError  # unreachable

        ts = timestamp_ms or str(int(time.time() * 1000))
        payload_json = compact_json(payload)
        elements_plus = f"{student_id}+{course_code}+{teach_class_id}+{calendar_id}+{ts}+{payload_json}"
        elements_and = f"{student_id}&{course_code}&{teach_class_id}&{calendar_id}&{ts}&{payload_json}"

        check_code = hashlib.md5(elements_plus.encode("utf-8")).hexdigest()
        encrypted = encrypt_aes_cbc(
            urllib.parse.quote(elements_and, safe=""),
            self._aes_key.get_secret_value().encode("utf-8"),
            self._aes_iv.get_secret_value().encode("utf-8"),
        )
        encoded_b64 = base64.b64encode(encrypted).decode("ascii")

        # single_form avoids the legacy double-URL-encoding bug where manual quote()
        # was encoded a second time by form submission.
        ciphertext = (
            urllib.parse.quote(encoded_b64, safe="")
            if self.encoding_mode == "legacy_double_quote"
            else encoded_b64
        )
        return SignedRequest(
            mode=self.encoding_mode,
            form_data={"checkCode": check_code, "ciphertext": ciphertext},
        )
