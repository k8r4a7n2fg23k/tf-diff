from collections.abc import Iterator

from tfdiff.model.findings import Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.text import shortlist
from tfdiff.model.values import show, show_path, value_at
from tfdiff.rules.catalog import Guard, Impact, Role
from tfdiff.rules.rule import SHOWN, Context, Rule, finding, moved, transition

ID = "stateful-data-loss"
VERB = {Action.DELETE: "deleted", Action.REPLACE: "replaced"}
HELD = {Role.DATA: "data", Role.RECORDS: "records"}


def evaluate(context: Context) -> Iterator[Finding]:
    change, entry, role = context.change, context.entry, context.role
    if entry is None or role not in HELD or change.action not in VERB:
        return
    kept = [
        keeper
        for keeper in entry.keepers
        if keeper.keeps.holds(value_at(change.before, keeper.path)) is True
    ]
    if any(keeper.guard is Guard.RETAIN for keeper in kept):
        yield finding(
            context,
            ID,
            context.rate(Impact.NOTICE),
            "Removed from state, left in place",
            f"{change.resource.type} is only dropped from state; the object and its "
            f"{HELD[role]} stay",
            [
                Evidence(show_path(keeper.path), show(value_at(change.before, keeper.path)))
                for keeper in kept
            ],
        )
        return
    impact = Impact.DATA_LOSS if role is Role.DATA else Impact.RECORDS_LOSS
    verb = VERB[change.action]
    cause, evidence = _cause(context)
    if kept:
        states = [
            (show_path(keeper.path), show(value_at(change.before, keeper.path)), keeper.effect)
            for keeper in kept
        ]
        outcome = "but " + "; ".join(
            f"{path} = {state}: {effect}" for path, state, effect in states
        )
        evidence += [Evidence(path, state) for path, state, _ in states]
    else:
        outcome = f"existing {HELD[role]} cannot be recovered"
    yield finding(
        context,
        ID,
        context.rate(impact, is_guarded=bool(kept)),
        f"Data store {verb}" if role is Role.DATA else f"Records {verb}",
        f"{change.resource.type} holds {HELD[role]}; {cause}, {outcome}",
        evidence,
    )


def _cause(context: Context) -> tuple[str, list[Evidence]]:
    change, situation = context.change, context.situation
    if change.action is Action.REPLACE:
        paths = ", ".join(show_path(path) for path in change.replace_paths)
        evidence = [
            transition(attribute.path, attribute.before, attribute.after)
            for attribute in context.attributes
            if attribute.is_forcing
        ]
        return (f"{paths} forces a new one" if paths else "Terraform plans a new one"), evidence
    evidence = [Evidence("terraform reason", change.reason)] if change.reason else []
    moved_to = situation.rekeyed_as or situation.renamed_as
    if situation.wave:
        # members of the wave get no finding of their own: name them here
        evidence.append(Evidence("deleted with it", shortlist(situation.wave, SHOWN)))
    if moved_to is not None:
        # the same object under a new address: a `moved` block keeps it
        evidence.append(moved(change.address, moved_to))
        return f"it is recreated as {moved_to}", evidence
    return "it is removed", evidence


RULE = Rule(
    ID,
    "Data store or records deleted or replaced: critical in production for data, "
    "one step lower when a guard keeps it",
    Severity.CRITICAL,
    evaluate,
)
