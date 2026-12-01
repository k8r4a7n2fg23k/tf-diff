import pytest

from factories import Raw, context, evidence, resource_change
from tfdiff.model.findings import Severity
from tfdiff.rules.generic import replace
from tfdiff.rules.rule import Situation


def _replace(
    actions: tuple[str, ...], address: str = "aws_instance.web", reason: str | None = None
) -> Raw:
    return resource_change(
        address,
        actions=actions,
        before={"ami": "ami-1", "tags": {"Name": "web"}},
        after={"ami": "ami-2", "tags": {"Name": "web"}},
        replace_paths=[["ami"]],
        reason=reason,
    )


@pytest.mark.parametrize(
    ("environment", "is_disruptive", "severity"),
    [
        ("production", True, Severity.MEDIUM),
        ("production", False, Severity.LOW),
        ("dev", True, Severity.LOW),
        ("dev", False, Severity.INFO),
    ],
    ids=["prod-downtime", "prod-rollover", "dev-downtime", "dev-rollover"],
)
def test_severity_follows_downtime_and_environment(
    environment: str, is_disruptive: bool, severity: Severity
) -> None:
    actions = ("delete", "create") if is_disruptive else ("create", "delete")
    situation = Situation(is_disruptive=is_disruptive)
    (found,) = replace.evaluate(
        context(_replace(actions), environment=environment, situation=situation)
    )
    assert found.severity is severity


def test_the_forcing_attribute_and_the_order_are_evidence() -> None:
    situation = Situation(is_disruptive=True)
    (found,) = replace.evaluate(context(_replace(("delete", "create")), situation=situation))
    assert found.reason == "ami cannot be updated in place"
    texts = evidence(found)
    assert texts["ami"] == '"ami-1" -> "ami-2"'
    assert texts["order"].startswith("destroy before create")


@pytest.mark.parametrize("reason", ["replace_by_request", "replace_by_triggers"])
def test_a_requested_replacement_says_so(reason: str) -> None:
    # -replace= on the command line, replace_triggered_by in the config
    (found,) = replace.evaluate(context(_replace(("delete", "create"), reason=reason)))
    assert found.reason == f"replacement requested ({reason})"


def test_a_new_instance_key_is_a_replacement() -> None:
    raw = resource_change('aws_instance.web["a"]', actions=("delete",), before={"ami": "x"})
    situation = Situation(rekeyed_as='aws_instance.web["b"]', is_disruptive=True)
    (found,) = replace.evaluate(context(raw, environment="production", situation=situation))
    assert (found.severity, found.reason) == (
        Severity.MEDIUM,
        'recreated as aws_instance.web["b"]: the instance key changed',
    )
    assert evidence(found)["moved"] == (
        'if aws_instance.web["a"] became aws_instance.web["b"], add moved '
        '{ from = aws_instance.web["a"], to = aws_instance.web["b"] }'
    )


def test_every_forcing_attribute_is_named() -> None:
    raw = resource_change(
        "aws_instance.web",
        actions=("delete", "create"),
        before={"ami": "ami-1", "subnet_id": "subnet-1"},
        after={"ami": "ami-2", "subnet_id": "subnet-2"},
        replace_paths=[["ami"], ["subnet_id"]],
    )
    (found,) = replace.evaluate(context(raw))
    assert found.reason == "ami, subnet_id cannot be updated in place"


@pytest.mark.parametrize(
    "raw",
    [
        resource_change("aws_instance.web", before={"ami": "a"}, after={"ami": "b"}),
        # settings are reapplied
        _replace(("delete", "create"), "aws_lambda_permission.invoke"),
    ],
    ids=["update", "setting"],
)
def test_silent_for_updates_and_settings(raw: Raw) -> None:
    assert list(replace.evaluate(context(raw, environment="production"))) == []
