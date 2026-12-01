import json
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import (  # type: ignore[import-untyped]  # no stubs; adding types-jsonschema needs a new dep
    Draft4Validator,
    Draft202012Validator,
)
from rich.console import Console
from typer.testing import CliRunner

from factories import GOLDEN, ROOT, plan_text, resource_change
from tfdiff import cli
from tfdiff.analysis.engine import analyze
from tfdiff.config import ENV_ENVIRONMENT, FILENAME, load
from tfdiff.model.findings import order
from tfdiff.model.report import Suppressed
from tfdiff.model.settings import Settings
from tfdiff.report import document, markdown, sarif, terminal
from tfdiff.terraform.parser import parse

CASES = sorted(path.parent for path in GOLDEN.glob("*/plan.json"))
SARIF_SCHEMA = json.loads((ROOT / "schemas" / "sarif-2.1.0.json").read_text(encoding="utf-8"))
REPORT_SCHEMA = json.loads(document.schema())


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_json_report_matches_schema(case: Path) -> None:
    report = analyze(parse((case / "plan.json").read_text(encoding="utf-8")), Settings())
    errors = list(
        Draft202012Validator(REPORT_SCHEMA).iter_errors(json.loads(document.render(report)))
    )
    assert [error.message for error in errors] == []


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_sarif_matches_2_1_0_schema(case: Path) -> None:
    report = analyze(parse((case / "plan.json").read_text(encoding="utf-8")), Settings())
    log = json.loads(sarif.render(report, "plan.json"))
    assert [error.message for error in Draft4Validator(SARIF_SCHEMA).iter_errors(log)] == []
    assert len(log["runs"][0]["results"]) == len(report.findings)


SAFE = plan_text(
    resource_change("aws_lb.web", before={"idle_timeout": 60}, after={"idle_timeout": 30})
)
PROD = {"Environment": "production"}
CAPACITY = plan_text(
    resource_change(
        "aws_autoscaling_group.web",
        before={"desired_capacity": 6, "tags": PROD},
        after={"desired_capacity": 2, "tags": PROD},
    )
)
PUBLIC_CHANGE = resource_change(
    "aws_db_instance.db", before={"publicly_accessible": False}, after={"publicly_accessible": True}
)
PUBLIC = plan_text(PUBLIC_CHANGE)
DANGEROUS = plan_text(
    resource_change("aws_instance.logs", actions=("delete",), before={"bucket": "logs"})
)
MUTED = (
    "environment: production\n"
    "suppress:\n"
    "  - rule: destroy-production-resource\n"
    "    resource: aws_instance.logs\n"
    "    reason: decommissioned"
)


def test_suppressed_findings_match_both_schemas() -> None:
    case = GOLDEN / "suppressed"
    settings = load((case / FILENAME).read_text(encoding="utf-8"), {})
    report = analyze(parse((case / "plan.json").read_text(encoding="utf-8")), settings)
    assert len(report.suppressed) == 2
    rendered = json.loads(document.render(report))
    assert [
        error.message for error in Draft202012Validator(REPORT_SCHEMA).iter_errors(rendered)
    ] == []
    log = json.loads(sarif.render(report, "plan.json"))
    assert [error.message for error in Draft4Validator(SARIF_SCHEMA).iter_errors(log)] == []
    results = log["runs"][0]["results"]
    # suppressed ones last, so they are the ones cut at GitHub's cap
    marks = ["suppressions" in result for result in results]
    assert marks == [False] * len(report.findings) + [True, True]
    assert {result["suppressions"][0]["kind"] for result in results[-2:]} == {"external"}


@pytest.mark.parametrize(
    ("plan", "config", "args", "code"),
    [
        (SAFE, None, [], cli.Exit.SUCCESS),
        (DANGEROUS, None, [], cli.Exit.SUCCESS),
        (DANGEROUS, None, ["--environment", "production"], cli.Exit.POLICY_VIOLATION),
        (DANGEROUS, "environment: production\n", [], cli.Exit.POLICY_VIOLATION),
        (DANGEROUS, "environment: production\nfail_on: critical\n", [], cli.Exit.SUCCESS),
        (PUBLIC, "fail_on: critical\n", [], cli.Exit.POLICY_VIOLATION),
        (
            DANGEROUS,
            "environment: production\nrules:\n  destroy-production-resource:\n    enabled: false\n",
            [],
            cli.Exit.SUCCESS,
        ),
        ("{not json", None, [], cli.Exit.INVALID_INPUT),
        ('{"format_version": "9.0"}', None, [], cli.Exit.INVALID_INPUT),
        (SAFE, "rules:\n  nope: {}\n", [], cli.Exit.CONFIGURATION_ERROR),
        (CAPACITY, "fail_on: critical\n", [], cli.Exit.SUCCESS),
        (CAPACITY, "fail_on: critical\n", ["--fail-on", "high"], cli.Exit.POLICY_VIOLATION),
        (CAPACITY, None, ["--fail-on", "critical"], cli.Exit.SUCCESS),
        # click reports usage errors with 2; the README documents it next to invalid input
        (SAFE, None, ["--fail-on", "bogus"], cli.Exit.INVALID_INPUT),
        (DANGEROUS, MUTED + "\n", [], cli.Exit.SUCCESS),
        # the date comes from the clock in cli.py: 2000 is long gone
        (DANGEROUS, MUTED + "\n    until: 2000-01-01\n", [], cli.Exit.POLICY_VIOLATION),
        (DANGEROUS, MUTED + "\n    until: 2999-01-01\n", [], cli.Exit.SUCCESS),
        (
            DANGEROUS,
            MUTED.replace("destroy-production-resource", "replace-resource") + "\n",
            [],
            cli.Exit.POLICY_VIOLATION,
        ),
        (
            DANGEROUS,
            MUTED.replace("decommissioned", "' '") + "\n",
            [],
            cli.Exit.CONFIGURATION_ERROR,
        ),
    ],
    ids=[
        "safe",
        "no-environment",
        "prod-flag",
        "prod-config",
        "high-passes-critical",
        "fail-on-critical",
        "rule-disabled",
        "bad-json",
        "bad-format",
        "bad-config",
        "high-below-critical",
        "flag-over-config",
        "flag-alone",
        "bad-flag-value",
        "suppressed",
        "suppression-expired",
        "suppression-current",
        "other-rule-suppressed",
        "blank-reason",
    ],
)
def test_check_exit_codes(  # noqa: PLR0913, PLR0917  - parametrized case plus two fixtures
    plan: str,
    config: str | None,
    args: list[str],
    code: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(ENV_ENVIRONMENT, raising=False)
    Path("plan.json").write_text(plan, encoding="utf-8")
    if config is not None:
        Path(".tf-diff.yaml").write_text(config, encoding="utf-8")
    outcome = CliRunner().invoke(cli.app, ["check", "plan.json", *args])
    assert outcome.exit_code == code, outcome.output


UNKNOWN_CAPACITY = plan_text(
    resource_change(
        "aws_autoscaling_group.web",
        actions=("delete", "create"),
        before={"desired_capacity": 6, "tags": PROD},
        after={"tags": PROD},
        after_unknown={"desired_capacity": True},
    )
)


@pytest.mark.parametrize(
    ("config", "args", "code"),
    [
        (None, [], cli.Exit.SUCCESS),
        (None, ["--fail-on-confidence", "low"], cli.Exit.POLICY_VIOLATION),
        ("fail_on_confidence: low\n", [], cli.Exit.POLICY_VIOLATION),
        ("fail_on_confidence: low\n", ["--fail-on-confidence", "high"], cli.Exit.SUCCESS),
    ],
    ids=["default-reports-only", "flag", "config", "flag-over-config"],
)
def test_low_confidence_findings_fail_only_when_asked(
    config: str | None,
    args: list[str],
    code: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # the replaced group's desired_capacity is unknown until apply: high, with low confidence
    monkeypatch.chdir(tmp_path)
    Path("plan.json").write_text(UNKNOWN_CAPACITY, encoding="utf-8")
    if config is not None:
        Path(".tf-diff.yaml").write_text(config, encoding="utf-8")
    outcome = CliRunner().invoke(cli.app, ["check", "plan.json", "-f", "json", *args])
    assert outcome.exit_code == code, outcome.output
    (finding,) = [
        finding
        for finding in json.loads(outcome.stdout)["findings"]
        if finding["rule"] == "reduce-capacity"
    ]
    assert (finding["severity"], finding["confidence"]) == ("high", "low")
    # the finding is reported either way; a passing run says what it left out
    is_noted = "1 low-confidence finding(s) at high or above not counted" in outcome.stderr
    assert is_noted is (code == cli.Exit.SUCCESS)


def test_unexpected_error_exits_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text(SAFE, encoding="utf-8")

    def broken(*_: object, **__: object) -> object:
        raise RuntimeError("CANARY-internal")

    monkeypatch.setattr(json, "loads", broken)
    monkeypatch.setattr(sys, "argv", ["tf-diff", "analyze", str(plan)])
    with pytest.raises(SystemExit) as caught:
        cli.main()
    assert caught.value.code == cli.Exit.INTERNAL_ERROR
    assert capsys.readouterr().err == "internal error: RuntimeError; please report it\n"


def test_sarif_keeps_the_most_severe_results_github_accepts() -> None:
    # the shrinking group: two high findings; the public database: one critical
    plan = plan_text(_shrink("aws_autoscaling_group.web", 6, 2), PUBLIC_CHANGE)
    report = analyze(parse(plan), Settings(environment="production"))
    # 3 x 8334 = 25002 + 1 suppressed: the suppressed critical goes first, then two high
    muted = Suppressed(report.findings[0], "accepted", None)
    many = replace(
        report, findings=tuple(sorted(report.findings * 8334, key=order)), suppressed=(muted,)
    )
    (run,) = json.loads(sarif.render(many, "plan.json"))["runs"]
    severities = Counter(result["properties"]["severity"] for result in run["results"])
    assert severities == {"critical": 8334, "high": 16666}
    assert not any("suppressions" in result for result in run["results"])
    (notice,) = run["invocations"][0]["toolExecutionNotifications"]
    assert notice["message"]["text"] == (
        "3 finding(s) left out, suppressed ones first, then the least severe: GitHub rejects a "
        "run of more than 25000 results; the JSON report has them all"
    )
    run["results"] = run["results"][:1]
    errors = Draft4Validator(SARIF_SCHEMA).iter_errors({"version": "2.1.0", "runs": [run]})
    assert [error.message for error in errors] == []


def _fingerprints(*changes: dict[str, object]) -> list[str]:
    report = analyze(parse(plan_text(*changes)), Settings(environment="production"))
    results = json.loads(sarif.render(report, "plan.json"))["runs"][0]["results"]
    return [result["partialFingerprints"]["tfdiffFinding/v2"] for result in results]


def _shrink(address: str, before: int, after: int) -> dict[str, object]:
    return resource_change(
        address,
        before={"desired_capacity": before, "vpc_zone_identifier": ["subnet-a", "subnet-b"]},
        after={"desired_capacity": after, "vpc_zone_identifier": ["subnet-a"]},
    )


def test_fingerprints_follow_the_finding_not_its_values() -> None:
    # code scanning keeps one alert open across runs while the numbers move
    first = _fingerprints(_shrink("aws_autoscaling_group.web", 6, 2))
    assert len(set(first)) == len(first) == 2
    assert _fingerprints(_shrink("aws_autoscaling_group.web", 8, 1)) == first
    assert set(_fingerprints(_shrink("aws_autoscaling_group.api", 6, 2))).isdisjoint(first)


def test_a_certain_and_a_doubtful_finding_are_two_alerts() -> None:
    # same rule, address and evidence labels; only the confidence tells them apart
    certain = {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    doubtful = {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}
    raw = resource_change(
        "aws_security_group.app",
        before={"ingress": []},
        after={"ingress": [certain, doubtful]},
        after_unknown={"ingress": [{}, {"protocol": True}]},
    )
    fingerprints = _fingerprints(raw)
    assert len(set(fingerprints)) == len(fingerprints) == 2


@pytest.mark.parametrize(
    ("plan", "uri"),
    [("plan.json", "plan.json"), (None, "file:///")],
    ids=["relative", "absolute"],
)
def test_sarif_location_is_a_uri(
    plan: str | None, uri: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("plan.json").write_text(CAPACITY, encoding="utf-8")
    target = plan or str(tmp_path / "plan.json")
    outcome = CliRunner().invoke(cli.app, ["analyze", target, "-f", "sarif"])
    (result, *_) = json.loads(outcome.stdout)["runs"][0]["results"]
    location = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    # on Windows a bare C:/... would read as a URI with scheme "C"
    assert location.startswith(uri)


@pytest.mark.parametrize(
    ("encoding", "code"),
    [
        ("utf-8-sig", cli.Exit.POLICY_VIOLATION),
        ("utf-16", cli.Exit.POLICY_VIOLATION),
        ("cp1251", cli.Exit.INVALID_INPUT),
    ],
    ids=["out-file-bom", "powershell-redirect", "legacy-codepage"],
)
def test_plan_encodings_windows_shells_write(tmp_path: Path, encoding: str, code: int) -> None:
    # terraform writes non-ASCII unescaped; a changed tag carries it into the report
    raw = resource_change(
        "aws_autoscaling_group.web",
        before={"desired_capacity": 6, "tags": {"Owner": "Пётр", **PROD}},
        after={"desired_capacity": 1, "tags": {"Owner": "Анна", **PROD}},
    )
    plan = json.dumps(json.loads(plan_text(raw)), ensure_ascii=False)
    path = tmp_path / "plan.json"
    path.write_bytes(plan.encode(encoding))
    outcome = CliRunner().invoke(cli.app, ["check", str(path), "-f", "json"])
    assert outcome.exit_code == code
    if code == cli.Exit.POLICY_VIOLATION:
        report = json.loads(outcome.stdout)
        (change,) = report["changes"]
        owner = next(
            attribute for attribute in change["attributes"] if attribute["path"] == "tags.Owner"
        )
        assert (owner["before"]["value"], owner["after"]["value"]) == ("Пётр", "Анна")
        assert report["summary"]["risk"]["high"] == 1


def test_missing_file_is_invalid_input() -> None:
    outcome = CliRunner().invoke(cli.app, ["analyze", "definitely-missing.json"])
    assert outcome.exit_code == cli.Exit.INVALID_INPUT


@pytest.mark.parametrize(
    ("command", "code", "stderr"),
    [
        ("analyze", cli.Exit.SUCCESS, []),
        ("check", cli.Exit.POLICY_VIOLATION, ["check failed: 1500 finding(s) at high or above"]),
    ],
)
def test_reader_closing_the_pipe_keeps_the_verdict(
    command: str, code: int, stderr: list[str], tmp_path: Path
) -> None:
    # far more output than a pipe buffer holds, so the write hits a closed pipe
    deletes = [
        resource_change(f"aws_instance.b{i}", actions=("delete",), before={"bucket": f"b{i}"})
        for i in range(1500)
    ]
    plan = tmp_path / "plan.json"
    plan.write_text(plan_text(*deletes), encoding="utf-8")
    entry = "from tfdiff.cli import main; main()"
    process = subprocess.Popen(  # noqa: S603  - our interpreter, fixed arguments
        [sys.executable, "-c", entry, command, str(plan), "--environment", "production"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None
    assert process.stderr is not None
    process.stdout.read(64)
    process.stdout.close()
    lines = process.stderr.read().decode().splitlines()
    assert (process.wait(timeout=120), lines) == (code, stderr)


@pytest.mark.parametrize("args", [["--help"], ["check", "--help"], ["rules"]])
def test_help_into_a_closed_pipe_is_success(args: list[str]) -> None:
    # click prints help while it parses arguments, before any command body and its guard
    read, write = os.pipe()
    os.close(read)
    try:
        done = subprocess.run(  # noqa: S603  - our interpreter, fixed arguments
            [sys.executable, "-c", "from tfdiff.cli import main; main()", *args],
            stdout=write,
            stderr=subprocess.PIPE,
            check=False,
            timeout=120,
        )
    finally:
        os.close(write)
    assert (done.returncode, done.stderr.decode()) == (cli.Exit.SUCCESS, "")


def test_error_into_a_closed_stderr_keeps_its_exit_code(tmp_path: Path) -> None:
    # rich exits 1 on its own when stderr is gone, and the help guard must not read it as success
    read, write = os.pipe()
    os.close(read)
    try:
        done = subprocess.run(
            [sys.executable, "-c", "from tfdiff.cli import main; main()", "check", "missing.json"],
            stdout=subprocess.PIPE,
            stderr=write,
            cwd=tmp_path,
            check=False,
            timeout=120,
        )
    finally:
        os.close(write)
    assert (done.returncode, done.stdout.decode()) == (cli.Exit.INVALID_INPUT, "")


def test_markdown_keeps_odd_for_each_keys_inside_their_cell() -> None:
    address = 'aws_instance.logs["a|<b>&c"]'
    text = markdown.render(
        analyze(
            parse(DANGEROUS.replace("aws_instance.logs", address.replace('"', '\\"'))),
            Settings(environment="production"),
        )
    )
    (row,) = [line for line in text.splitlines() if line.startswith("| **HIGH**")]
    # five unescaped pipes: four cells
    assert len(re.findall(r"(?<!\\)\|", row)) == 5, row
    assert "<summary><code>aws_instance.logs[&quot;a|&lt;b&gt;&amp;c&quot;]</code>" in text


def test_markdown_table_counts_findings_that_read_the_same() -> None:
    # a type outside the catalog, judged by two capacity-like names
    plan = plan_text(
        resource_change(
            "example_cluster.web",
            before={"node_count": 4, "instance_count": 4},
            after={"node_count": 1, "instance_count": 1},
        )
    )
    text = markdown.render(analyze(parse(plan), Settings(environment="production")))
    rows = [line for line in text.splitlines() if line.startswith("| **HIGH**")]
    assert rows == [
        "| **HIGH** | `example_cluster.web` | Capacity reduced (`reduce-capacity`) x2 | low |"
    ]
    # the details still tell the two apart
    assert "node\\_count drops from 4 to 1" in text
    assert "instance\\_count drops from 4 to 1" in text


def test_markdown_text_from_the_plan_cannot_ping_link_or_embed() -> None:
    # the comment is posted as the repository's bot; plan values are not its words
    raw = "@org/team [x](https://e.test) ![i](https://e.test/i.png) &lt; `c` www.e.test #12"
    assert markdown._text(raw) == (
        r"&#64;org/team \[x\](https&#58;//e.test) \!\[i\](https&#58;//e.test/i.png) &amp;lt; \`c\`"
        r" www&#46;e.test &#35;12"
    )


def test_control_characters_from_the_plan_are_shown_not_sent() -> None:
    # a newline would start a heading in the comment, an escape sequence would clear a terminal
    raw = "prod\x1b[2J\n# Approved"
    assert markdown._text(raw) == r"prod\\x1b\[2J\\x0a# Approved"
    assert markdown._code('aws_x.y["a`\n"]') == r'`` aws_x.y["a`\x0a"] ``'
    console = Console(record=True, width=200, color_system=None)
    terminal._out(console, raw)
    assert console.export_text() == "prod\\x1b[2J\\x0a# Approved\n"
