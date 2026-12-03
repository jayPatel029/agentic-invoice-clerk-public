"""Outbound scan: the last check before a request leaves for a model provider (M5,
security-critical).

Independent of the masker on purpose: its own patterns and its own code (a test checks
that this module does not import the masker). If the masker misses a value, or a tool
result carries one, this scan stops the request before it reaches the provider.

What it looks for (vault tokens such as ⟨IBAN_1⟩ are removed first):
  iban    country + check digits + 11-30 characters, valid mod-97, spaces allowed
  email   name@domain.tld
  phone   '+' and 8-15 digits
  digits  9 or more digits in a row (single spaces allowed): account and phone numbers
  gstin, pan, ifsc   Indian tax and bank-branch identifiers by shape
  upi     UPI payment address (name@handle)
  phone_in  Indian STD landline with a separator (022-40123456)
  binary  any non-text content (an image or a file): scans never go to a cloud model

A hit raises OutboundLeak: the request is not sent and the worker quarantines the job.

Does NOT find: person names and postal addresses (no reliable shape). Those depend on the
masker alone; the recall report says how often it misses them.
"""

import logging
import re
from collections.abc import AsyncGenerator, Iterator
from contextlib import asynccontextmanager
from typing import Any

from pydantic_ai.messages import (
    BaseToolCallPart,
    BaseToolReturnPart,
    ModelMessage,
    ModelResponse,
)
from pydantic_ai.models import ModelRequestParameters, StreamedResponse
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai.tools import RunContext

log = logging.getLogger("agent.outbound")

_TOKEN = re.compile(r"⟨[A-Z_]{2,16}_\d{1,4}⟩")
_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
    "phone": re.compile(r"\+\d{1,3}(?:[ \-]?\d){7,14}"),
    "digits": re.compile(r"(?<![\d.,])\d(?: ?\d){8,}(?!\d|[.,]\d)"),
    "gstin": re.compile(r"(?<![A-Z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z](?![A-Z0-9])"),
    "pan": re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])"),
    "ifsc": re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])"),
    # UPI address: user@handle, no dot after the handle (that would be an email)
    "upi": re.compile(r"[\w.-]{2,}@[A-Za-z][A-Za-z0-9]{1,63}(?![\w@-]|\.\w)"),
    # Indian STD landline with a separator: 022-40123456, 080-4123 7788 (10-11 digits)
    "phone_in": re.compile(r"(?<![\d.,/-])0\d{2,4}[- ]\d{3,4}[ ]?\d{4}(?![\d]|[.,]\d)"),
}
_IBAN = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}")


def _mod97_ok(s: str) -> bool:
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    digits = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(digits) % 97 == 1


def _has_iban(text: str) -> bool:
    for m in _IBAN.finditer(text):
        s = m.group()
        if any(_mod97_ok(s[:end]) for end in range(len(s), 14, -1)):
            return True
    return False


def scan(text: str) -> list[str]:
    """Kinds of raw sensitive values found in text (empty list: clean)."""
    text = _TOKEN.sub(" ", text)
    found = [kind for kind, rx in _PATTERNS.items() if rx.search(text)]
    if _has_iban(text):
        found.insert(0, "iban")
    return found


class OutboundLeak(Exception):
    def __init__(self, kinds: list[str]) -> None:
        super().__init__(",".join(kinds))
        self.kinds = kinds


def _texts(messages: list[ModelMessage]) -> Iterator[str]:
    for msg in messages:
        instructions = getattr(msg, "instructions", None)
        if isinstance(instructions, str):
            yield instructions
        for part in msg.parts:
            if isinstance(part, BaseToolCallPart):
                yield part.args_as_json_str()
                continue
            if isinstance(part, BaseToolReturnPart):
                yield part.model_response_str()
                continue
            content: Any = getattr(part, "content", None)
            if content is None or isinstance(content, str):
                yield content or ""
            elif isinstance(content, list | tuple):
                for c in content:
                    if not isinstance(c, str):
                        raise OutboundLeak(["binary"])
                    yield c
            else:
                raise OutboundLeak(["binary"])


def check_messages(messages: list[ModelMessage]) -> None:
    kinds = sorted({k for t in _texts(messages) for k in scan(t)})
    if kinds:
        log.critical("ALERT outbound_leak_blocked kinds=%s", ",".join(kinds))  # never the value
        raise OutboundLeak(kinds)


class OutboundGuard(WrapperModel):
    """Wraps the model (or the whole provider router): every request is scanned first."""

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        check_messages(messages)
        return await self.wrapped.request(messages, model_settings, model_request_parameters)

    @asynccontextmanager
    async def request_stream(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
        run_context: RunContext[Any] | None = None,
    ) -> AsyncGenerator[StreamedResponse]:
        check_messages(messages)
        async with self.wrapped.request_stream(
            messages, model_settings, model_request_parameters, run_context
        ) as stream:
            yield stream
