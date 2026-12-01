import pytest

from factories import configuration, context, evidence, resource_change
from tfdiff.model.findings import Confidence, Severity
from tfdiff.rules.generic import safeguards

RULE = safeguards.ENCRYPTION_RULE.evaluate


@pytest.mark.parametrize(
    ("address", "before", "after", "severities"),
    [
        # still encrypted afterwards, with a key the owner does not control
        (
            "aws_dynamodb_table.orders",
            {"server_side_encryption": [{"enabled": True}]},
            {"server_side_encryption": [{"enabled": False}]},
            (Severity.LOW, Severity.INFO),
        ),
        (
            "aws_opensearch_domain.search",
            {"node_to_node_encryption": [{"enabled": True}]},
            {"node_to_node_encryption": [{"enabled": False}]},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        (
            "aws_kinesis_stream.events",
            {"encryption_type": "KMS"},
            {"encryption_type": "NONE"},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        (
            "aws_sqs_queue.jobs",
            {"sqs_managed_sse_enabled": True},
            {"sqs_managed_sse_enabled": False},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        # storage encryption forces a new volume or database: the replacement is unencrypted
        (
            "aws_db_instance.main",
            {"storage_encrypted": True},
            {"storage_encrypted": False},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        (
            "aws_ebs_volume.data",
            {"encrypted": True},
            {"encrypted": False},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        # a disabled key makes everything it encrypts unreadable at once
        (
            "aws_kms_key.data",
            {"is_enabled": True},
            {"is_enabled": False},
            (Severity.HIGH, Severity.LOW),
        ),
    ],
    ids=["dynamodb-aws-key", "opensearch", "kinesis", "sqs", "rds", "ebs", "kms-disabled"],
)
def test_the_catalog_says_what_off_means(
    address: str, before: object, after: object, severities: tuple[Severity, Severity]
) -> None:
    raw = resource_change(address, before=before, after=after)
    found = [
        [(finding.severity, finding.confidence) for finding in RULE(context(raw, environment=env))]
        for env in ("production", "dev")
    ]
    assert found == [[(severities[0], Confidence.HIGH)], [(severities[1], Confidence.HIGH)]]


@pytest.mark.parametrize(
    ("before", "after", "fires"),
    [
        (True, False, True),
        ("true", "false", True),
        (False, True, False),
        (True, True, False),
        # dropped from the config: null says nothing about what the provider will do
        (True, None, False),
    ],
    ids=["off", "string-off", "on", "unchanged", "dropped"],
)
def test_an_unknown_type_is_judged_by_name_with_low_confidence(
    before: object, after: object, fires: bool
) -> None:
    raw = resource_change(
        "azurerm_managed_disk.data", before={"encrypted": before}, after={"encrypted": after}
    )
    expected = [(Severity.MEDIUM, Confidence.LOW)] if fires else []
    assert [(finding.severity, finding.confidence) for finding in RULE(context(raw))] == expected


def test_a_nested_flag_unknown_after_apply_is_named() -> None:
    raw = resource_change(
        "google_redis_instance.cache",
        before={"settings": [{"at_rest_encryption_enabled": True}]},
        after={"settings": [{}]},
        after_unknown={"settings": [{"at_rest_encryption_enabled": True}]},
    )
    (found,) = RULE(context(raw, configuration=configuration(raw, "settings")))
    assert (found.title, found.confidence, found.reason) == (
        "Encryption may be disabled",
        Confidence.LOW,
        "settings[0].at_rest_encryption_enabled is unknown until apply",
    )


def test_other_enabled_flags_are_not_encryption() -> None:
    raw = resource_change(
        "google_spanner_database.orders",
        before={"ttl": [{"enabled": True}]},
        after={"ttl": [{"enabled": False}]},
    )
    assert list(RULE(context(raw))) == []


def _disk(tag: str) -> dict[str, object]:
    return {"encrypted": True, "tags": {"encrypted": tag}}


@pytest.mark.parametrize(
    ("address", "before", "after"),
    [
        ("azurerm_managed_disk.data", _disk("true"), _disk("false")),
        (
            "azurerm_linux_virtual_machine.web",
            {"os_disk": [_disk("true")]},
            {"os_disk": [_disk("false")]},
        ),
        # the catalog's switch and the name guess for a type outside it
        ("aws_ebs_volume.data", _disk("true"), _disk("false")),
        (
            "aws_instance.web",
            {"root_block_device": [_disk("true")]},
            {"root_block_device": [_disk("false")]},
        ),
    ],
    ids=["top-level", "nested", "aws-catalog", "aws-nested"],
)
def test_a_tag_named_like_the_switch_is_not_the_switch(
    address: str, before: dict[str, object], after: dict[str, object]
) -> None:
    raw = resource_change(address, before=before, after=after)
    assert list(RULE(context(raw))) == []


def test_removing_bucket_encryption_leaves_the_aws_key() -> None:
    raw = resource_change(
        "aws_s3_bucket_server_side_encryption_configuration.logs", actions=("delete",), before={}
    )
    (found,) = RULE(context(raw, environment="production"))
    assert (found.severity, found.title) == (Severity.LOW, "Encryption removed")


def test_a_guess_reads_every_flag_and_names_the_one_off() -> None:
    # a_size is no flag, at_rest_encryption_enabled left the config: neither stops the walk
    raw = resource_change(
        "azurerm_managed_disk.data",
        before={"a_size": 10, "at_rest_encryption_enabled": True, "encrypted": True},
        after={"a_size": 20, "at_rest_encryption_enabled": None, "encrypted": False},
    )
    (found,) = RULE(context(raw))
    assert (found.rule, found.title, found.reason) == (
        "encryption-disabled",
        "Encryption disabled",
        "encrypted turns off",
    )
    assert evidence(found)["encrypted"] == "true -> false"


def test_enabled_inside_an_encryption_block_is_the_switch() -> None:
    raw = resource_change(
        "google_storage_thing.data",
        before={"server_side_encryption": [{"enabled": True}]},
        after={"server_side_encryption": [{"enabled": False}]},
    )
    (found,) = RULE(context(raw))
    assert found.reason == "server_side_encryption[0].enabled turns off"
