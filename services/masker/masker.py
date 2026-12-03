"""Replace sensitive values with reversible tokens such as ⟨IBAN_1⟩ (M5, security-critical).

Tokens are scoped to one document: the same value gets the same token everywhere in that
document; numbering restarts for every document. The real values are returned separately
(`MaskResult.values`) so the caller can store them encrypted in the vault; they never go
into the masked text.

Token characters (U+27E8, U+27E9) that already appear in the document are replaced with
'<' and '>' first. Otherwise an invoice could print "⟨IBAN_1⟩" next to a different account
and confuse whoever reads the masked text.
"""

import re
from dataclasses import dataclass, field

from services.masker.detectors import detect

TOKEN_RE = re.compile(r"⟨([A-Z_]+)_(\d{1,4})⟩")
_OPEN, _CLOSE = "⟨", "⟩"


@dataclass(frozen=True)
class MaskResult:
    text: str
    values: dict[str, str] = field(default_factory=dict)  # token -> value as printed
    kinds: dict[str, str] = field(default_factory=dict)  # token -> kind


def _norm(kind: str, value: str) -> str:
    if kind in ("PERSON", "ADDRESS"):
        return " ".join(value.split()).casefold()
    if kind == "EMAIL":
        return value.casefold()
    return re.sub(r"[\s\-()/]", "", value).upper()


def neutralise(text: str) -> str:
    return text.replace(_OPEN, "<").replace(_CLOSE, ">")


def mask(text: str) -> MaskResult:
    text = neutralise(text)
    by_value: dict[tuple[str, str], str] = {}
    counts: dict[str, int] = {}
    values: dict[str, str] = {}
    kinds: dict[str, str] = {}
    out: list[str] = []
    pos = 0
    for s in detect(text):
        value = text[s.start : s.end]
        key = (s.kind, _norm(s.kind, value))
        token = by_value.get(key)
        if token is None:
            counts[s.kind] = counts.get(s.kind, 0) + 1
            token = f"{_OPEN}{s.kind}_{counts[s.kind]}{_CLOSE}"
            by_value[key] = token
            values[token] = value
            kinds[token] = s.kind
        out.append(text[pos : s.start])
        out.append(token)
        pos = s.end
    out.append(text[pos:])
    return MaskResult("".join(out), values, kinds)
