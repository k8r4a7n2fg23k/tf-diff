import pytest

from factories import context, evidence, resource_change
from tfdiff.model.findings import Severity
from tfdiff.rules.generic import destroy
from tfdiff.rules.rule import Situation

WEB = {"ami": "ami-1", "instance_type": "t3.micro"}


def test_a_prod_delete_is_high_and_names_terraform_reason() -> None:
    raw = resource_change(
        "aws_instance.web",
        actions=("delete",),
        before=WEB,
        reason="delete_because_no_resource_config",
    )
    (found,) = destroy.evaluate(context(raw, environment="Production"))
    assert found.severity is Severity.HIGH
    assert found.reason == "aws_instance is deleted in a production environment"
    assert evidence(found)["terraform reason"] == "delete_because_no_resource_config"


@pytest.mark.parametrize(
    ("address", "actions", "environment", "situation"),
    [
        ("aws_instance.web", ("delete",), "staging", Situation()),
        ("aws_instance.web", ("delete",), None, Situation()),
        ("aws_instance.web", ("delete", "create"), "production", Situation()),
        # the key changed: replace-resource reports it
        (
            'aws_instance.web["a"]',
            ("delete",),
            "production",
            Situation(rekeyed_as='aws_instance.web["b"]'),
        ),
        # a setting of the security group: its removal is not a resource destroyed
        ("aws_vpc_security_group_ingress_rule.office", ("delete",), "production", Situation()),
        # protections have their own rules
        ("aws_s3_bucket_versioning.logs", ("delete",), "production", Situation()),
    ],
    ids=["staging", "no-environment", "replace", "rekey", "setting", "protection"],
)
def test_silent_unless_a_plain_resource_goes_in_production(
    address: str, actions: tuple[str, ...], environment: str | None, situation: Situation
) -> None:
    after = None if actions == ("delete",) else WEB
    raw = resource_change(address, actions=actions, before=WEB, after=after)
    found = destroy.evaluate(context(raw, environment=environment, situation=situation))
    assert list(found) == []


def test_a_dropped_replica_is_a_destroyed_resource() -> None:
    # stateful-data-loss skips copies, so this is the only finding a dropped replica gets
    raw = resource_change(
        "aws_db_instance.replica", actions=("delete",), before={"replicate_source_db": "main"}
    )
    (found,) = destroy.evaluate(context(raw, environment="production"))
    assert found.severity is Severity.HIGH


def test_a_data_source_is_not_a_resource_to_lose() -> None:
    raw = resource_change("data.aws_s3_bucket.logs", actions=("delete",), before={}, mode="data")
    assert list(destroy.evaluate(context(raw, environment="production"))) == []


def test_a_type_outside_the_catalog_says_so() -> None:
    raw = resource_change("azurerm_linux_virtual_machine.web", actions=("delete",), before={})
    (found,) = destroy.evaluate(context(raw, environment="production"))
    assert found.severity is Severity.HIGH
    assert evidence(found)["type"] == (
        "azurerm_linux_virtual_machine is not in the catalog: whether it holds data is unknown"
    )


def test_a_wave_and_a_rename_show_up_as_evidence() -> None:
    raw = resource_change("aws_vpc.main", actions=("delete",), before={"cidr_block": "10.0.0.0/16"})
    situation = Situation(wave=("aws_subnet.a", "aws_subnet.b"), renamed_as="aws_vpc.core")
    (found,) = destroy.evaluate(context(raw, environment="production", situation=situation))
    texts = evidence(found)
    assert texts["deleted with it"] == "aws_subnet.a, aws_subnet.b"
    assert texts["moved"] == (
        "if aws_vpc.main became aws_vpc.core, add moved { from = aws_vpc.main, to = aws_vpc.core }"
    )


def test_fewer_instances_is_one_finding_with_the_count() -> None:
    raw = resource_change("aws_instance.worker[1]", actions=("delete",), before=WEB)
    situation = Situation(shrink=(2, 3))
    (found,) = destroy.evaluate(context(raw, environment="production", situation=situation))
    assert found.reason == "2 of 3 instances of aws_instance are deleted"
