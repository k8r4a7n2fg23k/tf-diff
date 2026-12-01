import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypeAlias

from tfdiff.model.enums import StrEnum
from tfdiff.model.graph import Graph
from tfdiff.model.values import Attributes, Path


class Action(StrEnum):
    NOOP = "no-op"
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    REPLACE = "replace"
    FORGET = "forget"


# an instance key: `[0]`, `["a"]`, a quoted key may hold `]`
INDEX = r'\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]'
_INDEXES = re.compile(INDEX)

# nothing assesses these; most of a large plan is no-op
QUIET = frozenset({Action.NOOP, Action.READ})

# What the configuration sets: each key maps to what is set under it, None to an expression, which
# sets everything below it. Instances of a block are merged: a key set in one of them counts.
Configured: TypeAlias = Mapping[str, "Configured | None"]


def configures(tree: Configured, path: Path) -> bool:
    """Whether `tree` sets the attribute at `path`; list indexes pass through."""
    node: Configured | None = tree
    for part in path:
        if node is None:
            return True
        if isinstance(part, int):
            continue
        if part not in node:
            return False
        node = node[part]
    return True


@dataclass(frozen=True, slots=True)
class Resource:
    address: str
    mode: str
    type: str
    provider: str


@dataclass(frozen=True, slots=True)
class Change:
    resource: Resource
    action: Action
    # raw order kept: ("create", "delete") is create_before_destroy, the derived Action loses it
    actions: tuple[str, ...]
    # a no-op or read change keeps only its tags: nothing else of it is assessed
    before: Attributes
    after: Attributes
    replace_paths: tuple[Path, ...]
    reason: str | None
    deposed: str | None
    # None when the plan has no configuration
    configured: Configured | None

    @property
    def address(self) -> str:
        return self.resource.address

    @property
    def action_label(self) -> str:
        """`REPLACE (create, delete)`: the raw order is the create_before_destroy signal."""
        label = self.action.upper()
        return f"{label} ({', '.join(self.actions)})" if len(self.actions) > 1 else label

    @property
    def label(self) -> str:
        """Address for people: a deposed object is not the live one at the same address."""
        return f"{self.address} (deposed {self.deposed})" if self.deposed else self.address


@dataclass(frozen=True, slots=True)
class Plan:
    format_version: str
    terraform_version: str | None
    # "Terraform", "OpenTofu", or None when the plan does not say
    tool: str | None
    # sorted by address, then deposed key: analysis relies on the order
    changes: tuple[Change, ...]
    graph: Graph
    warnings: tuple[str, ...]


def config_address(address: str) -> str:
    """`module.a["x"].aws_y.z[0]` -> `module.a.aws_y.z`."""
    return _INDEXES.sub("", address)
