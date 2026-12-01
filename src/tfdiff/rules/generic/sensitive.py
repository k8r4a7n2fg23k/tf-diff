from collections.abc import Iterator

from tfdiff.model.diff import AttributeChange, Kind
from tfdiff.model.findings import Confidence, Evidence, Finding, Severity
from tfdiff.model.values import Sensitive, show_path
from tfdiff.rules.catalog import Impact
from tfdiff.rules.rule import Context, Rule, finding

ID = "sensitive-value-changed"


def evaluate(context: Context) -> Iterator[Finding]:
    # a secret the provider generates reads as changed on every replace; only a configured one
    # tells dependents to expect a new value
    configured = [
        attribute for attribute in context.attributes if context.is_configured(attribute.path)
    ]
    changed = [attribute for attribute in configured if attribute.kind is Kind.SENSITIVE]
    # a configured secret fed by a resource being replaced is unknown until apply
    pending = [
        attribute
        for attribute in configured
        if attribute.kind is Kind.UNKNOWN and isinstance(attribute.before, Sensitive)
    ]
    if changed:
        yield finding(
            context,
            ID,
            context.rate(Impact.NOTICE),
            "Sensitive value changes",
            "a secret or credential changes; dependents must pick up the new value",
            [Evidence("paths", ", ".join(show_path(attribute.path) for attribute in changed))],
            _confidence(changed),
        )
    elif pending:
        yield finding(
            context,
            ID,
            context.rate(Impact.NOTICE),
            "Sensitive value may change",
            "a secret or credential is unknown until apply",
            [Evidence("paths", ", ".join(show_path(attribute.path) for attribute in pending))],
            Confidence.LOW,
        )


def _confidence(changed: list[AttributeChange]) -> Confidence:
    # redacted by name only: a guess that it is a secret at all
    masked = any(
        isinstance(side, Sensitive) and side.is_masked
        for attribute in changed
        for side in (attribute.before, attribute.after)
    )
    return Confidence.HIGH if masked else Confidence.LOW


RULE = Rule(ID, "Sensitive attribute changes (the value is never shown)", Severity.INFO, evaluate)
