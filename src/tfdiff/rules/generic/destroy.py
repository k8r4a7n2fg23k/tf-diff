from collections.abc import Iterator

from tfdiff.model.findings import Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.text import shortlist
from tfdiff.rules.catalog import Impact, Role
from tfdiff.rules.rule import SHOWN, Context, Rule, finding, moved, uncharted

ID = "destroy-production-resource"
# settings and protections are judged by what they configure; a data store's loss absorbs this
SKIPPED = frozenset({Role.CONFIG, Role.SAFEGUARD})


def evaluate(context: Context) -> Iterator[Finding]:
    change, situation = context.change, context.situation
    if change.action is not Action.DELETE or change.resource.mode != "managed":
        return
    if not context.is_production or situation.rekeyed_as is not None:
        return
    if context.role in SKIPPED:
        return
    evidence = [Evidence("terraform reason", change.reason)] if change.reason else []
    reason = f"{change.resource.type} is deleted in a production environment"
    if situation.shrink is not None:
        removed, before = situation.shrink
        reason = f"{removed} of {before} instances of {change.resource.type} are deleted"
    if situation.wave:
        evidence.append(Evidence("deleted with it", shortlist(situation.wave, SHOWN)))
    if situation.renamed_as is not None:
        evidence.append(moved(change.address, situation.renamed_as))
    yield finding(
        context,
        ID,
        context.rate(Impact.OUTAGE),
        "Production resource destroyed",
        reason,
        [*evidence, *uncharted(context)],
    )


RULE = Rule(
    ID,
    "Resource deleted in production (data stores and settings have their own rules)",
    Severity.HIGH,
    evaluate,
    is_availability=True,
)
