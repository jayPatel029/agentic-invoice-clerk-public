"""Pipeline steps 8 and 10 hooks. Step 8 (token resolution) is implemented by
services/gateway/vault_resolver.py. Step 10 stays identity: tool results carry only the
fields the policy allows, and bank results are a verdict, never a value."""

from typing import Any, Protocol

from services.gateway.tools import Args


class TokenResolver(Protocol):
    def resolve(
        self, tool: str, args: Args, allowed_fields: tuple[str, ...], job_id: str | None
    ) -> Args:
        """Return args with tokens replaced in allowed fields. Raise BackendError to refuse."""
        ...


class ResponseMasker(Protocol):
    def mask(self, tool: str, data: dict[str, Any]) -> dict[str, Any]: ...


class NoTokenResolver:
    def resolve(
        self, tool: str, args: Args, allowed_fields: tuple[str, ...], job_id: str | None
    ) -> Args:
        return args


class NoMasker:
    def mask(self, tool: str, data: dict[str, Any]) -> dict[str, Any]:
        return data
