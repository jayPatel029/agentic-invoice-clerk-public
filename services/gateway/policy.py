"""Policy file: strict schema, loaded once at startup.

Any problem (missing file, bad YAML, duplicate key, unknown key, unknown tool
allowed, constraint on a field that does not exist) raises PolicyError, and the
gateway refuses to start.
"""

import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveInt,
    StrictBool,
    ValidationError,
    model_validator,
)

from services.gateway.tools import TOOLS

Name = Annotated[str, Field(pattern=r"^[a-z0-9_]{1,64}$")]
AgentName = Annotated[str, Field(pattern=r"^[a-z0-9-]{1,64}$")]


class PolicyError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class Constraint(_Strict):
    lte: Decimal | None = None
    gte: Decimal | None = None
    in_: tuple[str, ...] | None = Field(default=None, alias="in", min_length=1)

    @model_validator(mode="after")
    def _not_empty(self) -> "Constraint":
        if self.lte is None and self.gte is None and self.in_ is None:
            raise ValueError("constraint has no operator")
        return self


class Limits(_Strict):
    tool_calls_per_job: PositiveInt
    tool_calls_per_minute: PositiveInt
    llm_tokens_per_day: PositiveInt


class ToolPolicy(_Strict):
    effect: Literal["allow", "require_approval", "forbid"]
    max_results: Annotated[int, Field(ge=1, le=50)] | None = None
    response_fields: tuple[str, ...] | None = None
    constraints: dict[Name, Constraint] = Field(default_factory=dict)
    on_constraint_fail: Literal["require_approval", "deny"] = "deny"
    approval_ttl_minutes: Annotated[int, Field(ge=1, le=10080)] = 1440
    idempotent: StrictBool = False
    allowed_reasons: tuple[Name, ...] | None = None
    note_max_length: Annotated[int, Field(ge=1, le=500)] = 200
    resolve_fields: tuple[Name, ...] = ()


class Policy(_Strict):
    version: Literal[1]
    agent: AgentName
    default: Literal["deny"]
    limits: Limits
    tools: dict[Name, ToolPolicy]


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    sha256: str
    path: str


# --- YAML loading that refuses duplicate keys --------------------------------


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise PolicyError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


# --- cross-checks against the tools the code implements ----------------------


def _check_against_tools(p: Policy) -> None:
    for name, tp in p.tools.items():
        where = f"tools.{name}"
        if tp.effect == "forbid":
            extras = tp.model_fields_set - {"effect"}
            if extras:
                raise PolicyError(
                    f"{where}: a forbidden tool takes no other settings ({sorted(extras)})"
                )
            continue
        spec = TOOLS.get(name)
        if spec is None:
            raise PolicyError(f"{where}: effect {tp.effect} but the gateway has no such tool")
        if tp.max_results is not None and not spec.supports_max_results:
            raise PolicyError(f"{where}.max_results: not supported by this tool")
        if tp.response_fields is not None:
            if spec.response_fields is None:
                raise PolicyError(f"{where}.response_fields: not supported by this tool")
            unknown = set(tp.response_fields) - spec.response_fields
            if unknown:
                raise PolicyError(f"{where}.response_fields: not available: {sorted(unknown)}")
        for field, c in tp.constraints.items():
            kind = spec.constraint_fields.get(field)
            if kind is None:
                raise PolicyError(f"{where}.constraints.{field}: field cannot be constrained")
            if kind == "number" and c.in_ is not None:
                raise PolicyError(f"{where}.constraints.{field}: 'in' needs a text field")
            if kind == "text" and (c.lte is not None or c.gte is not None):
                raise PolicyError(f"{where}.constraints.{field}: lte/gte need a number field")
        if tp.idempotent and not spec.supports_idempotency:
            raise PolicyError(f"{where}.idempotent: not supported by this tool")
        if spec.supports_reasons and not tp.allowed_reasons:
            raise PolicyError(f"{where}.allowed_reasons: required for this tool")
        if tp.allowed_reasons is not None and not spec.supports_reasons:
            raise PolicyError(f"{where}.allowed_reasons: not supported by this tool")
        unknown_resolve = set(tp.resolve_fields) - set(spec.args_model.model_fields)
        if unknown_resolve:
            raise PolicyError(f"{where}.resolve_fields: unknown fields {sorted(unknown_resolve)}")


def policy_hash(p: Policy) -> str:
    """SHA-256 of the canonical JSON form. Comments and layout do not change it."""
    canonical = json.dumps(
        p.model_dump(mode="json", by_alias=True), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def load_policy(path: str | Path) -> LoadedPolicy:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"cannot read policy file {path}: {e.strerror}") from e
    try:
        data = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506  # SafeLoader subclass
    except yaml.YAMLError as e:
        raise PolicyError(f"policy file is not valid YAML: {e}") from e
    if not isinstance(data, dict):
        raise PolicyError("policy file must be a mapping")
    try:
        policy = Policy.model_validate(data)
    except ValidationError as e:
        raise PolicyError(f"policy file is invalid: {e}") from e
    _check_against_tools(policy)
    return LoadedPolicy(policy=policy, sha256=policy_hash(policy), path=str(path))
