from collections.abc import Iterator

from tfdiff.model.findings import Confidence, Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.values import (
    Path,
    Sensitive,
    Unknown,
    flag,
    indexes,
    number,
    show,
    show_path,
    value_at,
)
from tfdiff.rules.catalog import Capacity, Impact
from tfdiff.rules.rule import Context, Rule, finding, leaf, transition, unknown_type

REDUCE = "reduce-capacity"
REDUNDANCY = "remove-redundancy"
DEFAULT_PERCENT = 30
MIN_SPREAD = 2

# a type outside the catalog: capacity and spread guessed from attribute names, low confidence
CAPACITY_NAMES = frozenset(
    {
        "desired_capacity",
        "desired_count",
        "desired_size",
        "instance_count",
        "node_count",
        "num_cache_nodes",
        "number_of_nodes",
        "replica_count",
        "replicas",
    }
)
SPREAD_NAMES = frozenset(
    {"availability_zones", "subnet_ids", "subnets", "vpc_zone_identifier", "zones"}
)
REDUNDANCY_NAMES = frozenset({"multi_az"})


def reduce(context: Context) -> Iterator[Finding]:
    change, entry = context.change, context.entry
    if change.action not in {Action.UPDATE, Action.REPLACE}:
        return
    if entry is not None:
        for capacity in entry.capacity:
            yield from _counted(context, capacity, Confidence.HIGH)
        return
    for attribute in context.attributes:
        if leaf(attribute.path) in CAPACITY_NAMES:
            yield from _counted(context, Capacity(attribute.path), Confidence.LOW)


def _counted(context: Context, capacity: Capacity, confidence: Confidence) -> Iterator[Finding]:
    change = context.change
    old, new = value_at(change.before, capacity.path), value_at(change.after, capacity.path)
    before = number(old)
    if before is None or before <= 0:
        return
    name = show_path(capacity.path)
    evidence = [transition(capacity.path, old, new), *unknown_type(context)]
    after = number(new)
    if capacity.ceiling is not None:
        # a lower ceiling caps the count, whatever the count says, and stands in for a null one
        ceiling = number(value_at(change.after, capacity.ceiling))
        if ceiling is not None and ceiling < (before if after is None else after):
            after = ceiling
            evidence.append(
                transition(
                    capacity.ceiling,
                    value_at(change.before, capacity.ceiling),
                    value_at(change.after, capacity.ceiling),
                )
            )
    if after is None:
        if isinstance(new, Unknown) and context.is_configured(capacity.path):
            yield finding(
                context,
                REDUCE,
                context.rate(Impact.OUTAGE),
                "Capacity may drop",
                f"{name} is unknown until apply",
                evidence,
                Confidence.LOW,
            )
        return
    limit = context.threshold(REDUCE, DEFAULT_PERCENT)
    # compare without dividing: 100 -> 43 is 56.99999 percent in floats
    if (before - after) * 100 >= limit * before:
        drop = (before - after) / before * 100
        yield finding(
            context,
            REDUCE,
            context.rate(Impact.OUTAGE),
            "Capacity reduced",
            f"{name} drops from {before:g} to {after:g}, by {drop:.0f}% (threshold {limit}%)",
            evidence,
            confidence,
        )


def redundancy(context: Context) -> Iterator[Finding]:
    change, entry = context.change, context.entry
    if change.action not in {Action.UPDATE, Action.REPLACE}:
        return
    if entry is not None:
        for prefix in entry.spread:
            yield from _spread(context, prefix, Confidence.HIGH)
        for path in entry.redundancy:
            yield from _switched_off(context, path, Confidence.HIGH)
        return
    lists = {
        key[:-1]
        for key, _ in change.before
        if len(key) >= 2 and isinstance(key[-1], int) and key[-2] in SPREAD_NAMES  # noqa: PLR2004
    }
    # plain tuple order is safe: one parent never holds both an index and a name
    for prefix in sorted(lists):
        yield from _spread(context, prefix, Confidence.LOW)
    for attribute in context.attributes:
        if leaf(attribute.path) in REDUNDANCY_NAMES:
            yield from _switched_off(context, attribute.path, Confidence.LOW)


def _spread(context: Context, prefix: Path, confidence: Confidence) -> Iterator[Finding]:
    change = context.change
    count = len(indexes(change.before, prefix))
    if count < MIN_SPREAD:
        return
    name = show_path(prefix)
    marker = value_at(change.after, prefix)
    if isinstance(marker, Sensitive) and not marker.is_changed:
        return
    # a list redacted as a whole hides its length as well as its entries
    if isinstance(marker, Unknown | Sensitive):
        if context.is_configured(prefix):
            yield finding(
                context,
                REDUNDANCY,
                context.rate(Impact.OUTAGE),
                "Redundancy may drop",
                f"{name} spans {count} entries now and is unknown until apply"
                if isinstance(marker, Unknown)
                else f"{name} spans {count} entries now and changes to a redacted value",
                [Evidence(name, f"{count} -> {show(marker)}"), *unknown_type(context)],
                Confidence.LOW,
            )
        return
    remaining = len(indexes(change.after, prefix))
    if remaining <= 1:
        yield finding(
            context,
            REDUNDANCY,
            context.rate(Impact.OUTAGE),
            "Redundancy removed",
            f"{name} drops from {count} entries to {remaining}",
            [Evidence(name, f"{count} -> {remaining}"), *unknown_type(context)],
            confidence,
        )


def _switched_off(context: Context, path: Path, confidence: Confidence) -> Iterator[Finding]:
    change = context.change
    before, after = value_at(change.before, path), value_at(change.after, path)
    if flag(before) is not True:
        return
    evidence = [transition(path, before, after), *unknown_type(context)]
    name = show_path(path)
    if flag(after) is False:
        yield finding(
            context,
            REDUNDANCY,
            context.rate(Impact.OUTAGE),
            "Redundancy disabled",
            f"{name} turns off",
            evidence,
            confidence,
        )
    elif isinstance(after, Unknown) and context.is_configured(path):
        yield finding(
            context,
            REDUNDANCY,
            context.rate(Impact.OUTAGE),
            "Redundancy may be disabled",
            f"{name} is unknown until apply",
            evidence,
            Confidence.LOW,
        )


REDUCE_RULE = Rule(
    REDUCE,
    "Capacity drops by the threshold percent or more",
    Severity.HIGH,
    reduce,
    DEFAULT_PERCENT,
)
REDUNDANCY_RULE = Rule(
    REDUNDANCY,
    "Zone or subnet spread falls to one, or a failover setting is turned off",
    Severity.HIGH,
    redundancy,
)
