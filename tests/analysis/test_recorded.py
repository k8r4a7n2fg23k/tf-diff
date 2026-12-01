"""Plans recorded from LocalStack 4.9 (AWS provider 5.100), a kind cluster and terraform_data.

Expected findings are written by hand against docs/rules-spec.md section 10, not generated: a
change in the rules shows up here as a diff to argue about. Secrets are CANARY-* strings.
"""

import io
from pathlib import Path

import pytest
from rich.console import Console

from factories import evidence
from tfdiff.analysis.engine import analyze
from tfdiff.model.findings import Confidence, Severity
from tfdiff.model.settings import Settings
from tfdiff.report import document, markdown, sarif, terminal
from tfdiff.terraform.parser import parse

FIXTURES = Path(__file__).parent.parent / "fixtures"
CRITICAL, HIGH, MEDIUM, INFO = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO
SURE, GUESS = Confidence.HIGH, Confidence.LOW

# (case, environment flag, findings); None: the plan's Environment tags decide
CASES: list[tuple[str, str | None, list[tuple[str, Severity, Confidence, str]]]] = [
    # 1-6: tags, a new launch template version, scaling up
    ("localstack-routine", None, []),
    (
        "localstack-dangerous",
        None,
        [
            ("public-database", CRITICAL, SURE, "aws_db_instance.orders[0]"),
            (
                "security-group-wide-open",
                CRITICAL,
                SURE,
                'module.network.aws_vpc_security_group_ingress_rule.ssh["0.0.0.0/0"]',
            ),
            (
                "s3-public-access-weakened",
                HIGH,
                SURE,
                "module.data.aws_s3_bucket_public_access_block.audit[0]",
            ),
            ("sensitive-value-changed", INFO, SURE, "module.app.aws_ssm_parameter.secret"),
        ],
    ),
    # 29: the subnets and what sits in them are rebuilt with the VPC
    (
        "localstack-rebuild",
        None,
        [("wide-blast-radius", HIGH, SURE, "module.network.aws_vpc.main")],
    ),
    (
        "localstack-rotation",
        None,
        [("sensitive-value-changed", INFO, SURE, "module.app.aws_ssm_parameter.token")],
    ),
    # 15: the public access block and versioning go with their bucket
    (
        "localstack-teardown",
        None,
        [
            ("stateful-data-loss", CRITICAL, SURE, "module.data.aws_dynamodb_table.orders[0]"),
            ("stateful-data-loss", CRITICAL, SURE, "module.data.aws_s3_bucket.audit[0]"),
        ],
    ),
    # 46, 48, 49, 54, 55
    (
        "localstack-stores",
        None,
        [
            ("stateful-data-loss", CRITICAL, SURE, "aws_secretsmanager_secret.immediate[0]"),
            ("stateful-data-loss", HIGH, SURE, "aws_cloudwatch_log_group.audit[0]"),
            ("stateful-data-loss", HIGH, SURE, "aws_kms_key.data[0]"),
            ("stateful-data-loss", HIGH, SURE, "aws_secretsmanager_secret.windowed[0]"),
            ("stateful-data-loss", INFO, SURE, "aws_cloudwatch_log_group.kept[0]"),
        ],
    ),
    # Kubernetes is not in the catalog until 0.7: judged as a plain resource
    (
        "kind-dropdb",
        "production",
        [
            (
                "destroy-production-resource",
                HIGH,
                SURE,
                "kubernetes_persistent_volume_claim_v1.data[0]",
            )
        ],
    ),
    (
        "kind-relabel",
        "production",
        [("replace-resource", MEDIUM, SURE, "kubernetes_deployment_v1.api")],
    ),
    (
        "kind-rollout",
        "production",
        [("sensitive-value-changed", INFO, SURE, "kubernetes_secret_v1.db")],
    ),
    (
        "kind-scaledown",
        "production",
        [("reduce-capacity", HIGH, GUESS, "kubernetes_deployment_v1.api")],
    ),
    # 8 and 9
    ("rename-with-moved", "production", []),
    (
        "rename-without-moved",
        "production",
        [("destroy-production-resource", HIGH, SURE, "terraform_data.db")],
    ),
]


@pytest.mark.parametrize(
    ("case", "environment", "expected"), CASES, ids=[case for case, *_ in CASES]
)
def test_a_recorded_plan_gives_the_findings_the_spec_expects(
    case: str, environment: str | None, expected: list[tuple[str, Severity, Confidence, str]]
) -> None:
    text = (FIXTURES / case / "plan.json").read_text(encoding="utf-8")
    report = analyze(parse(text), Settings(environment=environment))
    found = [
        (finding.rule, finding.severity, finding.confidence, finding.address)
        for finding in report.findings
    ]
    assert found == expected
    buffer = io.StringIO()
    terminal.render(Console(file=buffer, width=100, color_system=None), report)
    rendered = [
        buffer.getvalue(),
        document.render(report),
        markdown.render(report),
        sarif.render(report, "plan.json"),
    ]
    assert not any("CANARY" in text for text in rendered)


def test_the_rebuilt_network_lists_every_member() -> None:
    text = (FIXTURES / "localstack-rebuild" / "plan.json").read_text(encoding="utf-8")
    (finding,) = analyze(parse(text), Settings()).findings
    assert finding.reason.startswith("replacing it rebuilds 8 other resources (threshold 5)")


def test_a_rename_without_moved_suggests_the_block() -> None:
    text = (FIXTURES / "rename-without-moved" / "plan.json").read_text(encoding="utf-8")
    (finding,) = analyze(parse(text), Settings(environment="production")).findings
    assert evidence(finding)["moved"] == (
        "if terraform_data.db became terraform_data.database, add moved "
        "{ from = terraform_data.db, to = terraform_data.database }"
    )
