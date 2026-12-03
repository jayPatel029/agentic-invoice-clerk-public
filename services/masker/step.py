"""The masking step used by intake: mask, store the values in the vault, return masked text."""

import logging

from services.masker.masker import mask
from services.masker.vault import VaultWriter

log = logging.getLogger("masker")


class MaskingStep:
    def __init__(self, vault: VaultWriter) -> None:
        self.vault = vault

    def __call__(self, job_id: str, raw: str) -> str:
        r = mask(raw)
        self.vault.put(job_id, r)  # before the masked text is queued: no token without a value
        kinds: dict[str, int] = {}
        for k in r.kinds.values():
            kinds[k] = kinds.get(k, 0) + 1
        log.info("masked job=%s tokens=%s", job_id, kinds or "{}")  # counts only, never values
        return r.text
