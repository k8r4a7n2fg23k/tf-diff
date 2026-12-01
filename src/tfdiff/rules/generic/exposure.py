from collections.abc import Iterator

from tfdiff.model.findings import Confidence, Finding, Severity
from tfdiff.model.plan import Action
from tfdiff.model.values import Unknown, flag, show_path, value_at
from tfdiff.rules.catalog import Impact
from tfdiff.rules.rule import Context, Rule, finding, transition

ID = "public-database"
CHANGED = frozenset({Action.CREATE, Action.UPDATE, Action.REPLACE})


def evaluate(context: Context) -> Iterator[Finding]:
    change, entry = context.change, context.entry
    # exposure counts on create too: the endpoint is reachable from the first apply
    if entry is None or entry.public is None or change.action not in CHANGED:
        return
    before, after = value_at(change.before, entry.public), value_at(change.after, entry.public)
    if flag(before) is True:
        return
    evidence = [transition(entry.public, before, after)]
    severity = context.rate(Impact.EXPOSURE_ADMIN)
    if flag(after) is True:
        yield finding(
            context,
            ID,
            severity,
            "Database becomes publicly accessible",
            f"{show_path(entry.public)} turns on: the endpoint resolves to a public IP",
            evidence,
        )
    elif isinstance(after, Unknown) and context.is_configured(entry.public):
        yield finding(
            context,
            ID,
            severity,
            "Database may become public",
            f"{show_path(entry.public)} is unknown until apply",
            evidence,
            Confidence.LOW,
        )


RULE = Rule(ID, "Database becomes publicly accessible", Severity.CRITICAL, evaluate)
