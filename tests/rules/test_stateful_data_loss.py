import pytest

from factories import Raw, context, evidence, resource_change
from tfdiff.model.findings import Severity
from tfdiff.rules.generic import data
from tfdiff.rules.rule import Situation


def _replace(address: str, **state: object) -> Raw:
    return resource_change(
        address,
        actions=("delete", "create"),
        before={"storage_type": "gp2", **state},
        after={"storage_type": "io2", **state},
        replace_paths=[["storage_type"]],
    )


def _delete(address: str, **state: object) -> Raw:
    return resource_change(address, actions=("delete",), before=state)


@pytest.mark.parametrize(
    ("environment", "severity"), [("production", Severity.CRITICAL), (None, Severity.HIGH)]
)
def test_database_replacement(environment: str | None, severity: Severity) -> None:
    raw = _replace("module.db.aws_db_instance.primary", skip_final_snapshot=True)
    (found,) = data.evaluate(context(raw, environment=environment))
    assert (found.severity, found.title) == (severity, "Data store replaced")
    assert found.reason == (
        "aws_db_instance holds data; storage_type forces a new one, existing data cannot be "
        "recovered"
    )
    assert evidence(found)["storage_type"] == '"gp2" -> "io2"'


@pytest.mark.parametrize(
    ("environment", "severity"), [("staging", Severity.HIGH), (None, Severity.HIGH)]
)
def test_deletion_outside_production_loses_data_too(
    environment: str | None, severity: Severity
) -> None:
    raw = _delete("aws_dynamodb_table.orders", deletion_protection_enabled=False)
    (found,) = data.evaluate(context(raw, environment=environment))
    assert (found.severity, found.title) == (severity, "Data store deleted")
    assert found.reason == (
        "aws_dynamodb_table holds data; it is removed, existing data cannot be recovered"
    )


def test_deletion_in_production_is_critical() -> None:
    raw = _delete("aws_ebs_volume.data")
    (found,) = data.evaluate(context(raw, environment="production"))
    assert found.severity is Severity.CRITICAL


SNAPSHOT_FIRST = "a final snapshot is taken first"
# without final_snapshot_identifier the provider fails the delete rather than skip the snapshot
SNAPSHOT_OR_REFUSE = (
    "a final snapshot is taken first, or the delete fails without final_snapshot_identifier"
)
REFUSED = "the provider refuses to delete it"


@pytest.mark.parametrize(
    ("kind", "state", "effect"),
    [
        ("aws_db_instance", {"skip_final_snapshot": False}, SNAPSHOT_OR_REFUSE),
        ("aws_rds_cluster", {"deletion_protection": True, "skip_final_snapshot": True}, REFUSED),
        ("aws_dynamodb_table", {"deletion_protection_enabled": True}, REFUSED),
        ("aws_elasticache_cluster", {"final_snapshot_identifier": "last"}, SNAPSHOT_FIRST),
        ("aws_ebs_volume", {"final_snapshot": True}, SNAPSHOT_FIRST),
        (
            "aws_s3_bucket",
            {"force_destroy": False},
            "the provider refuses to delete it while it holds objects",
        ),
    ],
)
def test_a_guard_that_keeps_the_data_lowers_the_severity(
    kind: str, state: dict[str, object], effect: str
) -> None:
    path = next(iter(state))
    for raw, environment, severity in [
        (_delete(f"{kind}.main", **state), "production", Severity.HIGH),
        (_replace(f"{kind}.main", **state), None, Severity.MEDIUM),
    ]:
        (found,) = data.evaluate(context(raw, environment=environment))
        assert found.severity is severity
        shown = evidence(found)[path]
        assert found.reason.endswith(f", but {path} = {shown}: {effect}")


@pytest.mark.parametrize(
    ("kind", "state"),
    [
        ("aws_db_instance", {"skip_final_snapshot": True, "deletion_protection": False}),
        ("aws_elasticache_cluster", {"final_snapshot_identifier": ""}),
        ("aws_elasticache_cluster", {"final_snapshot_identifier": None}),
        ("aws_ebs_volume", {"final_snapshot": False}),
        # null proves no guard, whatever the provider's default would be
        ("aws_db_instance", {"skip_final_snapshot": None}),
        ("aws_s3_bucket", {"force_destroy": None}),
        ("aws_s3_bucket", {"force_destroy": True}),
    ],
)
def test_a_guard_that_is_off_keeps_nothing(kind: str, state: dict[str, object]) -> None:
    (found,) = data.evaluate(context(_delete(f"{kind}.main", **state), environment=None))
    assert found.severity is Severity.HIGH
    assert found.reason.endswith("existing data cannot be recovered")


def test_every_guard_that_holds_is_listed() -> None:
    raw = _delete(
        "aws_db_instance.main",
        skip_final_snapshot=False,
        final_snapshot_identifier="last",
        deletion_protection=True,
    )
    (found,) = data.evaluate(context(raw))
    assert found.reason == (
        "aws_db_instance holds data; it is removed, but "
        f"skip_final_snapshot = false: {SNAPSHOT_OR_REFUSE}; "
        "deletion_protection = true: the provider refuses to delete it"
    )


def test_terraform_reason_for_a_deletion_is_evidence() -> None:
    raw = resource_change(
        "aws_s3_bucket.logs",
        actions=("delete",),
        before={},
        reason="delete_because_no_resource_config",
    )
    (found,) = data.evaluate(context(raw))
    assert evidence(found)["terraform reason"] == "delete_because_no_resource_config"


@pytest.mark.parametrize(
    "raw",
    [
        _replace("aws_instance.web"),
        _delete("aws_instance.web"),
        resource_change("aws_db_instance.main", before={"a": 1}, after={"a": 2}),
        resource_change("aws_db_instance.main", actions=("create",), after={}),
    ],
)
def test_stateless_types_and_other_actions_are_silent(raw: Raw) -> None:
    assert list(data.evaluate(context(raw, environment="production"))) == []


@pytest.mark.parametrize(
    ("kind", "state"),
    [
        ("aws_db_instance", {"replicate_source_db": "primary"}),
        ("aws_rds_cluster", {"replication_source_identifier": "arn:aws:rds:x:1:cluster:main"}),
        ("aws_elasticache_cluster", {"engine": "memcached"}),
        ("aws_elasticache_serverless_cache", {"engine": "memcached"}),
    ],
)
def test_a_copy_of_data_kept_elsewhere_is_silent(kind: str, state: dict[str, object]) -> None:
    for raw in (_delete(f"{kind}.main", **state), _replace(f"{kind}.main", **state)):
        assert list(data.evaluate(context(raw, environment="production"))) == []


@pytest.mark.parametrize(
    ("kind", "state"),
    [
        ("aws_db_instance", {"replicate_source_db": "", "skip_final_snapshot": True}),
        ("aws_db_instance", {"replicate_source_db": None, "skip_final_snapshot": True}),
        ("aws_elasticache_cluster", {"engine": "redis"}),
        ("aws_elasticache_serverless_cache", {"engine": "valkey"}),
    ],
)
def test_a_store_that_keeps_its_own_data_is_flagged(kind: str, state: dict[str, object]) -> None:
    (found,) = data.evaluate(context(_delete(f"{kind}.main", **state), environment=None))
    assert found.severity is Severity.HIGH


@pytest.mark.parametrize(
    ("kind", "state", "severities"),
    [
        # a key always has a waiting period: unusable at once, restorable until it ends
        ("aws_kms_key", {"deletion_window_in_days": 7}, (Severity.HIGH, Severity.MEDIUM)),
        # AWS always waits: 30 days when the window is unset
        ("aws_kms_key", {"deletion_window_in_days": None}, (Severity.HIGH, Severity.MEDIUM)),
        (
            "aws_secretsmanager_secret",
            {"recovery_window_in_days": 30},
            (Severity.HIGH, Severity.MEDIUM),
        ),
        (
            "aws_secretsmanager_secret",
            {"recovery_window_in_days": 0},
            (Severity.CRITICAL, Severity.HIGH),
        ),
        (
            "aws_secretsmanager_secret",
            {"recovery_window_in_days": None},
            (Severity.CRITICAL, Severity.HIGH),
        ),
        ("aws_ecr_repository", {"force_delete": False}, (Severity.HIGH, Severity.MEDIUM)),
        ("aws_ecr_repository", {"force_delete": True}, (Severity.CRITICAL, Severity.HIGH)),
        ("aws_backup_vault", {"force_destroy": True}, (Severity.CRITICAL, Severity.HIGH)),
        # logs are records: they fail `check` in production only
        ("aws_cloudwatch_log_group", {}, (Severity.HIGH, Severity.LOW)),
        (
            "aws_cloudwatch_log_group",
            {"deletion_protection_enabled": True},
            (Severity.MEDIUM, Severity.INFO),
        ),
    ],
    ids=[
        "kms-window",
        "kms-unset-window",
        "secret-window",
        "secret-no-window",
        "secret-null-window",
        "ecr-refuses",
        "ecr-forced",
        "backup-vault-forced",
        "log-group",
        "log-group-protected",
    ],
)
def test_keys_secrets_images_backups_and_logs(
    kind: str, state: dict[str, object], severities: tuple[Severity, Severity]
) -> None:
    raw = _delete(f"{kind}.main", **state)
    found = [
        next(data.evaluate(context(raw, environment=environment))).severity
        for environment in ("production", "dev")
    ]
    assert tuple(found) == severities


def test_a_store_deleted_with_others_lists_them() -> None:
    # the root of a deletion wave names the resources that go with it
    raw = _delete("aws_s3_bucket.assets", force_destroy=True)
    situation = Situation(wave=("aws_cloudfront_distribution.cdn",))
    (found,) = data.evaluate(context(raw, environment="production", situation=situation))
    assert evidence(found)["deleted with it"] == "aws_cloudfront_distribution.cdn"


def test_a_log_group_the_provider_keeps_is_only_a_note() -> None:
    raw = _delete("aws_cloudwatch_log_group.app", skip_destroy=True)
    (found,) = data.evaluate(context(raw, environment="production"))
    assert (found.rule, found.severity, found.title, found.reason) == (
        data.ID,
        Severity.INFO,
        "Removed from state, left in place",
        "aws_cloudwatch_log_group is only dropped from state; the object and its records stay",
    )
    assert evidence(found)["skip_destroy"] == "true"


def test_logs_are_records() -> None:
    (found,) = data.evaluate(context(_delete("aws_cloudwatch_log_group.app"), environment="dev"))
    assert (found.title, found.reason) == (
        "Records deleted",
        "aws_cloudwatch_log_group holds records; it is removed, existing records cannot be "
        "recovered",
    )


def test_a_store_under_a_new_key_suggests_moved() -> None:
    raw = _delete('aws_dynamodb_table.orders["a"]')
    situation = Situation(rekeyed_as='aws_dynamodb_table.orders["b"]')
    (found,) = data.evaluate(context(raw, situation=situation))
    assert found.reason.startswith(
        'aws_dynamodb_table holds data; it is recreated as aws_dynamodb_table.orders["b"], '
    )
    assert evidence(found)["moved"] == (
        'if aws_dynamodb_table.orders["a"] became aws_dynamodb_table.orders["b"], add moved '
        '{ from = aws_dynamodb_table.orders["a"], to = aws_dynamodb_table.orders["b"] }'
    )
