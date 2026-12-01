from collections.abc import Iterator

from tfdiff.model.findings import Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.values import show_path
from tfdiff.rules.catalog import Impact, Role
from tfdiff.rules.rule import Context, Rule, finding, moved, transition, uncharted

ID = "replace-resource"
# a setting rebuilt is a setting reapplied; a data store's loss absorbs this
SKIPPED = frozenset({Role.CONFIG, Role.SAFEGUARD})
# what Terraform says when the user asked for it
REQUESTED = frozenset({"replace_by_request", "replace_by_triggers"})


def evaluate(context: Context) -> Iterator[Finding]:
    change, situation = context.change, context.situation
    if context.role in SKIPPED:
        return
    if change.action is Action.REPLACE:
        paths = [show_path(path) for path in change.replace_paths]
        if change.reason in REQUESTED:
            reason = f"replacement requested ({change.reason})"
        elif paths:
            reason = f"{', '.join(paths)} cannot be updated in place"
        else:
            reason = f"Terraform plans replacement ({change.reason or 'no reason given'})"
        detail = [
            transition(attribute.path, attribute.before, attribute.after)
            for attribute in context.attributes
            if attribute.is_forcing
        ]
    elif change.action is Action.DELETE and situation.rekeyed_as is not None:
        reason = f"recreated as {situation.rekeyed_as}: the instance key changed"
        detail = [moved(change.address, situation.rekeyed_as)]
    else:
        return
    order = (
        "destroy before create: unavailable until the new one is up"
        if situation.is_disruptive
        else "create before destroy"
    )
    yield finding(
        context,
        ID,
        context.rate(Impact.REBUILD if situation.is_disruptive else Impact.ROLLOVER),
        "Resource replaced",
        reason,
        [Evidence("order", order), *detail, *uncharted(context)],
    )


RULE = Rule(
    ID,
    "Resource is destroyed and recreated: medium in production with downtime, low without",
    Severity.MEDIUM,
    evaluate,
    is_availability=True,
)
