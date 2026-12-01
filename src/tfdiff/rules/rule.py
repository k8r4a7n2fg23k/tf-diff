from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from tfdiff.model.diff import AttributeChange
from tfdiff.model.findings import Confidence, Evidence, Finding, Severity
from tfdiff.model.graph import BlastRadius
from tfdiff.model.plan import Change, configures
from tfdiff.model.settings import Settings
from tfdiff.model.values import Path, Value, show, show_path, value_at
from tfdiff.rules.catalog import CHARTED, Entry, Impact, Role

# production, then everywhere else (an unset environment included). CRITICAL is "irreversible right
# now", HIGH fails `check` by default; outside production protections and availability stay
# visible without failing it
RATING: dict[Impact, tuple[Severity, Severity]] = {
    Impact.DATA_LOSS: (Severity.CRITICAL, Severity.HIGH),
    Impact.RECORDS_LOSS: (Severity.HIGH, Severity.LOW),
    # an open database port is a way in whatever the stage holds
    Impact.EXPOSURE_ADMIN: (Severity.CRITICAL, Severity.CRITICAL),
    Impact.PROTECTION: (Severity.HIGH, Severity.MEDIUM),
    Impact.UNENCRYPTED: (Severity.HIGH, Severity.MEDIUM),
    Impact.PROVIDER_KEY: (Severity.LOW, Severity.INFO),
    Impact.VISIBILITY: (Severity.MEDIUM, Severity.LOW),
    Impact.OUTAGE: (Severity.HIGH, Severity.LOW),
    Impact.REBUILD: (Severity.MEDIUM, Severity.LOW),
    Impact.ROLLOVER: (Severity.LOW, Severity.INFO),
    Impact.NOTICE: (Severity.INFO, Severity.INFO),
}
# addresses an evidence line lists before it says how many more
SHOWN = 10
# what a guard leaves of the loss: one step down
_LEVELS = list(Severity)


def is_production(environment: str | None, settings: Settings) -> bool:
    return environment is not None and environment.casefold() in settings.production_names


def rate(impact: Impact, *, is_production: bool, is_guarded: bool) -> Severity:
    severity = RATING[impact][0 if is_production else 1]
    return _LEVELS[max(severity.rank - 1, 0)] if is_guarded else severity


@dataclass(frozen=True, slots=True)
class Situation:
    """Where a change stands in the plan; the engine works it out once for every rule."""

    # a wave root: the other changes it drags along (dependents deleted or rebuilt with it)
    wave: tuple[str, ...] = ()
    # a wave member or a further instance of a shrinking address: its availability is reported
    # on the root, so availability rules skip it
    is_carried: bool = False
    # a wave root: some member goes before its replacement exists
    is_disruptive: bool = False
    # a delete paired with a create at the same config address: the key changed
    rekeyed_as: str | None = None
    # the create side of such a pair: the object it stands in for
    rekeyed_from: Change | None = None
    # a delete whose content reappears under another address: probably a rename without `moved`
    renamed_as: str | None = None
    # deleted together with the resource it configures
    is_owner_gone: bool = False
    # some instances of a config address go and none replace them: (removed, before)
    shrink: tuple[int, int] | None = None


@dataclass(frozen=True, slots=True)
class Context:
    """Everything a rule may look at. Rules never see plan JSON."""

    change: Change
    attributes: tuple[AttributeChange, ...]
    environment: str | None
    blast: BlastRadius
    settings: Settings
    # None: a type the catalog does not know
    entry: Entry | None
    situation: Situation

    @property
    def role(self) -> Role | None:
        """The catalog role; a data store whose old state says it is a copy counts as one."""
        if self.entry is None:
            return None
        if self.entry.copy_when is not None:
            path, check = self.entry.copy_when
            # a replica copies its source, memcached keeps nothing on disk; unknown holds data
            if check.holds(value_at(self.change.before, path)) is True:
                return Role.COPY
        return self.entry.role

    @property
    def is_production(self) -> bool:
        return is_production(self.environment, self.settings)

    def is_configured(self, path: Path) -> bool:
        """Whether the author sets the attribute; True when the plan has no configuration.

        A computed attribute turns unknown on every replace, so only a configured unknown is
        worth a low-confidence finding. A `dynamic` block leaves no trace in the configuration and
        counts as computed.
        """
        configured = self.change.configured
        return configured is None or configures(configured, path)

    def rate(self, impact: Impact, *, is_guarded: bool = False) -> Severity:
        return rate(impact, is_production=self.is_production, is_guarded=is_guarded)

    def threshold(self, rule: str, default: int) -> int:
        return self.settings.thresholds.get(rule, default)


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    # the highest severity it gives, in production: the SARIF default level and `tf-diff rules`
    severity: Severity
    evaluate: Callable[[Context], Iterator[Finding]]
    threshold: int | None = None
    # availability rules: a wave member's finding belongs to the wave root
    is_availability: bool = False


def finding(  # noqa: PLR0913, PLR0917  - one argument per part of a Finding
    context: Context,
    rule: str,
    severity: Severity,
    title: str,
    reason: str,
    evidence: Iterable[Evidence] = (),
    confidence: Confidence = Confidence.HIGH,
) -> Finding:
    """Build a finding that leads with action, environment and dependents."""
    change = context.change
    common = (
        Evidence("action", change.action_label),
        Evidence("environment", context.environment or "not set"),
        Evidence(
            "dependents",
            f"{len(context.blast.direct)} direct, {len(context.blast.indirect)} indirect",
        ),
    )
    return Finding(
        rule=rule,
        severity=severity,
        address=change.address,
        title=title,
        reason=reason,
        evidence=(*common, *evidence),
        confidence=confidence,
    )


def transition(path: Path, before: Value, after: Value) -> Evidence:
    return Evidence(show_path(path), f"{show(before)} -> {show(after)}")


def unknown_type(context: Context) -> list[Evidence]:
    """Evidence that a verdict rests on attribute names, not on a known type."""
    if context.entry is not None:
        return []
    return [Evidence("type", f"{context.change.resource.type} is not in the catalog")]


def moved(address: str, to: str) -> Evidence:
    """Hint at a `moved` block for a delete that may be the same object under a new address."""
    return Evidence(
        "moved", f"if {address} became {to}, add moved {{ from = {address}, to = {to} }}"
    )


def uncharted(context: Context) -> list[Evidence]:
    """Evidence that a type is treated as holding no data only because nobody catalogued it."""
    kind = context.change.resource.type
    if context.entry is not None or kind.startswith(CHARTED):
        return []
    return [Evidence("type", f"{kind} is not in the catalog: whether it holds data is unknown")]


# maps whose keys the author names: `tags.encrypted = "false"` is just a tag
FREE_FORM = frozenset({"tags", "tags_all", "labels", "variables"})


def leaf(path: Path) -> str:
    """Last named segment: `ingress[0].cidr_blocks[1]` -> `cidr_blocks`; "" in a free-form map."""
    if any(part in FREE_FORM for part in path[:-1]):
        return ""  # pragma: no mutate  - callers only compare it with attribute names
    return next(part for part in reversed(path) if isinstance(part, str))
