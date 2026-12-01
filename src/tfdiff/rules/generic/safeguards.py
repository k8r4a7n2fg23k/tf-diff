"""Protections that limit later damage: backups, encryption, logging.

The catalog says which attribute is the switch, what "off" means for it, and which resource is a
protection by itself. One logic, three rule ids, so each can be turned off on its own.
"""

from collections.abc import Iterator
from functools import partial
from operator import attrgetter

from tfdiff.model.diff import Kind
from tfdiff.model.findings import Confidence, Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.values import Path, Unknown, flag, show_path, value_at
from tfdiff.rules.catalog import BACKUP, ENCRYPTION, LOGGING, Entry, Impact, Role, Switch
from tfdiff.rules.rule import Context, Rule, finding, leaf, transition, unknown_type

# off, may be off, removed
TITLES = {
    BACKUP: ("Backups disabled", "Backups may be disabled", "Backup protection removed"),
    ENCRYPTION: ("Encryption disabled", "Encryption may be disabled", "Encryption removed"),
    LOGGING: ("Logging disabled", "Logging may be disabled", "Logging or alerting removed"),
}

# a type outside the catalog: encryption guessed from the attribute name, with low confidence
ENCRYPTION_NAMES = frozenset(
    {
        "at_rest_encryption_enabled",
        "enable_encryption",
        "encrypted",
        "encryption_enabled",
        "kms_encrypted",
        "storage_encrypted",
        "transit_encryption_enabled",
    }
)
# blocks whose `enabled` flag is the encryption switch
ENCRYPTION_BLOCKS = frozenset(
    {"encrypt_at_rest", "node_to_node_encryption", "server_side_encryption"}
)


def _evaluate(context: Context, rule: str) -> Iterator[Finding]:
    entry = context.entry
    if entry is None:
        if rule == ENCRYPTION:
            yield from _guessed(context)
        return
    yield from _removed(context, entry, rule)
    yield from _switched(context, entry, rule)


def _removed(context: Context, entry: Entry, rule: str) -> Iterator[Finding]:
    change = context.change
    if entry.role is not Role.SAFEGUARD or entry.removal is None:
        return
    removal_rule, impact = entry.removal
    if change.action is Action.DELETE and removal_rule == rule:
        yield finding(
            context,
            rule,
            context.rate(impact),
            TITLES[rule][2],
            f"deleting {change.resource.type} takes the protection off",
        )


def _switched(context: Context, entry: Entry, rule: str) -> Iterator[Finding]:
    change = context.change
    if change.action not in {Action.UPDATE, Action.REPLACE}:
        return
    # one finding per change and rule: retention 0 and skip_final_snapshot are one lost way back
    off: list[tuple[Switch, Evidence]] = []
    doubtful: list[tuple[Switch, Evidence]] = []
    for switch in entry.switches:
        if switch.rule != rule:
            continue
        before, after = value_at(change.before, switch.path), value_at(change.after, switch.path)
        if switch.on.holds(before) is not True:
            continue
        shown = transition(switch.path, before, after)
        if switch.off.holds(after) is True:
            off.append((switch, shown))
        elif isinstance(after, Unknown) and context.is_configured(switch.path):
            doubtful.append((switch, shown))
    if off:
        yield finding(
            context,
            rule,
            _worst(context, off),
            TITLES[rule][0],
            "; ".join(f"{show_path(switch.path)}: {switch.effect}" for switch, _ in off),
            [shown for _, shown in off],
        )
    if doubtful:
        yield finding(
            context,
            rule,
            _worst(context, doubtful),
            TITLES[rule][1],
            ", ".join(show_path(switch.path) for switch, _ in doubtful) + " unknown until apply",
            [shown for _, shown in doubtful],
            Confidence.LOW,
        )


def _guessed(context: Context) -> Iterator[Finding]:
    for attribute in context.attributes:
        if not _is_switch(attribute.path) or flag(attribute.before) is not True:
            continue
        name = show_path(attribute.path)
        if flag(attribute.after) is False:
            title, reason = TITLES[ENCRYPTION][0], f"{name} turns off"
        elif attribute.kind is Kind.UNKNOWN and context.is_configured(attribute.path):
            title, reason = TITLES[ENCRYPTION][1], f"{name} is unknown until apply"
        else:
            continue
        yield finding(
            context,
            ENCRYPTION,
            context.rate(Impact.UNENCRYPTED),
            title,
            reason,
            [transition(attribute.path, attribute.before, attribute.after), *unknown_type(context)],
            # the name is a guess about what the attribute does
            Confidence.LOW,
        )


def _worst(context: Context, fired: list[tuple[Switch, Evidence]]) -> Severity:
    ratings = [context.rate(switch.impact) for switch, _ in fired]
    # no catalog type mixes impacts within one rule yet, so no test can tell the key apart
    return max(ratings, key=attrgetter("rank"))  # pragma: no mutate


def _is_switch(path: Path) -> bool:
    match path:
        case (*_, str(block), int(), "enabled"):
            return block in ENCRYPTION_BLOCKS
    return leaf(path) in ENCRYPTION_NAMES


BACKUP_RULE = Rule(
    BACKUP,
    "Backup retention, final snapshot, point-in-time recovery, versioning or a backup plan is "
    "turned off or removed",
    Severity.HIGH,
    partial(_evaluate, rule=BACKUP),
)
ENCRYPTION_RULE = Rule(
    ENCRYPTION,
    "Encryption is turned off, or a key is disabled; moving to the provider's key is low",
    Severity.HIGH,
    partial(_evaluate, rule=ENCRYPTION),
)
LOGGING_RULE = Rule(
    LOGGING,
    "Flow logs, access logs or an alarm is removed",
    Severity.MEDIUM,
    partial(_evaluate, rule=LOGGING),
)
