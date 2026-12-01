import pytest

from factories import context, resource_change
from tfdiff.model.findings import Severity
from tfdiff.rules.generic import safeguards

RULE = safeguards.LOGGING_RULE.evaluate


@pytest.mark.parametrize(
    "address",
    ["aws_flow_log.vpc", "aws_s3_bucket_logging.audit", "aws_cloudwatch_metric_alarm.errors"],
)
def test_removing_logging_or_alerting_is_medium_in_production(address: str) -> None:
    raw = resource_change(address, actions=("delete",), before={})
    found = [
        [finding.severity for finding in RULE(context(raw, environment=env))]
        for env in ("production", "dev")
    ]
    assert found == [[Severity.MEDIUM], [Severity.LOW]]


@pytest.mark.parametrize(
    ("address", "actions"),
    [
        # a log group is records, judged by stateful-data-loss
        ("aws_cloudwatch_log_group.app", ("delete",)),
        ("aws_flow_log.vpc", ("create",)),
        ("aws_instance.web", ("delete",)),
    ],
    ids=["records", "create", "other-type"],
)
def test_silent_for_anything_else(address: str, actions: tuple[str, ...]) -> None:
    after: dict[str, object] | None = None if actions == ("delete",) else {}
    before: dict[str, object] | None = {} if actions == ("delete",) else None
    raw = resource_change(address, actions=actions, before=before, after=after)
    assert list(RULE(context(raw, environment="production"))) == []
