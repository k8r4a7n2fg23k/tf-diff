import pytest

from factories import context, resource_change
from tfdiff.model.findings import Confidence, Severity
from tfdiff.rules.generic import safeguards


@pytest.mark.parametrize(
    ("address", "before", "after", "fires"),
    [
        (
            "aws_db_instance.main",
            {"backup_retention_period": 7},
            {"backup_retention_period": 0},
            True,
        ),
        (
            "aws_db_instance.main",
            {"backup_retention_period": 7},
            {"backup_retention_period": 1},
            False,
        ),
        (
            "aws_db_instance.main",
            {"backup_retention_period": 1},
            {"backup_retention_period": 0},
            True,
        ),
        (
            "aws_rds_cluster.main",
            {"skip_final_snapshot": False},
            {"skip_final_snapshot": True},
            True,
        ),
        (
            "aws_docdb_cluster.main",
            {"skip_final_snapshot": False},
            {"skip_final_snapshot": True},
            True,
        ),
        (
            "aws_dynamodb_table.orders",
            {"point_in_time_recovery": [{"enabled": True}]},
            {"point_in_time_recovery": [{"enabled": False}]},
            True,
        ),
        ("aws_instance.web", {"backup_retention_period": 7}, {"backup_retention_period": 0}, False),
        (
            "aws_rds_cluster.main",
            {"skip_final_snapshot": True, "x": 1},
            {"skip_final_snapshot": True, "x": 2},
            False,
        ),
        (
            "aws_db_instance.main",
            {"backup_retention_period": 0, "x": 1},
            {"backup_retention_period": 0, "x": 2},
            False,
        ),
    ],
    ids=[
        "retention-seven-to-zero",
        "retention-seven-to-one",
        "retention-one-to-zero",
        "final-snapshot",
        "docdb-final-snapshot",
        "dynamodb-pitr",
        "other-type",
        "snapshot-already-skipped",
        "retention-already-zero",
    ],
)
def test_backups_turned_off(address: str, before: object, after: object, fires: bool) -> None:
    raw = resource_change(address, before=before, after=after)
    assert [finding.rule for finding in safeguards.BACKUP_RULE.evaluate(context(raw))] == (
        ["backup-disabled"] if fires else []
    )


def test_suspended_versioning_loses_the_way_back() -> None:
    raw = resource_change(
        "aws_s3_bucket_versioning.logs",
        before={"versioning_configuration": [{"status": "Enabled"}]},
        after={"versioning_configuration": [{"status": "Suspended"}]},
    )
    (found,) = safeguards.BACKUP_RULE.evaluate(context(raw, environment="production"))
    assert (found.severity, found.reason) == (
        Severity.HIGH,
        "versioning_configuration[0].status: overwritten and deleted objects can no longer be "
        "restored",
    )


@pytest.mark.parametrize(
    "address",
    [
        "aws_s3_bucket_versioning.logs",
        "aws_backup_plan.daily",
        "aws_backup_selection.databases",
        "aws_efs_backup_policy.files",
    ],
)
def test_removing_a_protection_is_reported(address: str) -> None:
    raw = resource_change(address, actions=("delete",), before={})
    found = [
        next(safeguards.BACKUP_RULE.evaluate(context(raw, environment=env)))
        for env in ("production", "dev")
    ]
    assert [finding.severity for finding in found] == [Severity.HIGH, Severity.MEDIUM]
    kind = address.split(".", maxsplit=1)[0]
    assert found[0].reason == f"deleting {kind} takes the protection off"


def test_every_way_back_lost_on_one_change_is_one_finding() -> None:
    raw = resource_change(
        "aws_db_instance.main",
        before={"backup_retention_period": 7, "skip_final_snapshot": False},
        after={"backup_retention_period": 0, "skip_final_snapshot": True},
    )
    (found,) = safeguards.BACKUP_RULE.evaluate(context(raw, environment="production"))
    assert [line.label for line in found.evidence[-2:]] == [
        "backup_retention_period",
        "skip_final_snapshot",
    ]
    assert found.reason.startswith("backup_retention_period: ")
    assert "; skip_final_snapshot: " in found.reason


def test_every_doubtful_way_back_is_named_in_one_finding() -> None:
    raw = resource_change(
        "aws_db_instance.main",
        before={"backup_retention_period": 7, "skip_final_snapshot": False},
        after={},
        after_unknown={"backup_retention_period": True, "skip_final_snapshot": True},
    )
    (found,) = safeguards.BACKUP_RULE.evaluate(context(raw))
    assert (found.title, found.reason, found.confidence) == (
        "Backups may be disabled",
        "backup_retention_period, skip_final_snapshot unknown until apply",
        Confidence.LOW,
    )
