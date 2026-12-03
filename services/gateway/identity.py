"""Agent identity. The server maps a token to an agent and its policy; the agent never chooses."""

import hashlib
from dataclasses import dataclass

from services.gateway.policy import LoadedPolicy, PolicyError


@dataclass(frozen=True)
class AgentIdentity:
    name: str
    policy: LoadedPolicy


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AgentRegistry:
    def __init__(self, by_hash: dict[str, AgentIdentity]) -> None:
        self._by_hash = by_hash

    @classmethod
    def from_tokens(
        cls, tokens: dict[str, str], policies: dict[str, LoadedPolicy]
    ) -> "AgentRegistry":
        """tokens: agent name -> plaintext token. policies: agent name -> loaded policy."""
        by_hash: dict[str, AgentIdentity] = {}
        for name, token in tokens.items():
            if len(token) < 16:
                raise PolicyError(f"agent {name}: token too short")
            loaded = policies.get(name)
            if loaded is None:
                raise PolicyError(f"agent {name}: no policy")
            if loaded.policy.agent != name:
                raise PolicyError(f"agent {name}: policy is for {loaded.policy.agent}")
            h = _hash(token)
            if h in by_hash:
                raise PolicyError("two agents share a token")
            by_hash[h] = AgentIdentity(name, loaded)
        return cls(by_hash)

    @classmethod
    def policies_only(cls, policies: dict[str, LoadedPolicy]) -> "AgentRegistry":
        """Policies without tokens (gateway-approver, D-064): nobody can authenticate.

        The keys contain ':' so they can never equal a SHA-256 hex digest.
        """
        for name, loaded in policies.items():
            if loaded.policy.agent != name:
                raise PolicyError(f"agent {name}: policy is for {loaded.policy.agent}")
        return cls({f"policy-only:{n}": AgentIdentity(n, p) for n, p in policies.items()})

    def by_name(self, name: str) -> AgentIdentity | None:
        return next((a for a in self._by_hash.values() if a.name == name), None)

    def names(self) -> list[str]:
        return sorted(a.name for a in self._by_hash.values())

    def authenticate(self, token: str | None) -> AgentIdentity | None:
        if not token:
            return None
        return self._by_hash.get(_hash(token))
