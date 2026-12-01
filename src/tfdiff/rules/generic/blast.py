from collections.abc import Iterator

from tfdiff.model.findings import Evidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.text import shortlist
from tfdiff.rules.catalog import Impact
from tfdiff.rules.rule import SHOWN, Context, Rule, finding

ID = "wide-blast-radius"
DEFAULT_DEPENDENTS = 5


def evaluate(context: Context) -> Iterator[Finding]:
    situation = context.situation
    # counts what the plan rebuilds with it; dependents only updated in place stay up
    if context.change.action is not Action.REPLACE:
        return
    limit = context.threshold(ID, DEFAULT_DEPENDENTS)
    if len(situation.wave) < limit:
        return
    order = (
        "some are destroyed before their replacement exists"
        if situation.is_disruptive
        else "every replacement exists before the old object goes"
    )
    yield finding(
        context,
        ID,
        context.rate(Impact.OUTAGE if situation.is_disruptive else Impact.REBUILD),
        "Wide blast radius",
        f"replacing it rebuilds {len(situation.wave)} other resources (threshold {limit}); {order}",
        [Evidence("rebuilt with it", shortlist(situation.wave, SHOWN))],
    )


RULE = Rule(
    ID,
    "A replacement rebuilds many other resources with it",
    Severity.HIGH,
    evaluate,
    DEFAULT_DEPENDENTS,
    is_availability=True,
)
