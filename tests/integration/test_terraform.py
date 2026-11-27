"""Real terraform and tofu on examples/production-simulation (terraform_data only: no network).

UPDATE_GOLDEN=1 also records the plan as tests/golden/{terraform,opentofu}-<major.minor>/plan.json.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from factories import GOLDEN, ROOT
from tfdiff.analysis.engine import analyze
from tfdiff.model.settings import Settings
from tfdiff.terraform.parser import parse

EXAMPLE = ROOT.parent / "examples" / "production-simulation"
# binary -> golden directory prefix; both read the same plan JSON (format 1.2)
BINARIES = {"terraform": "terraform", "tofu": "opentofu"}

pytestmark = pytest.mark.terraform


def _run(binary: str, workdir: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603  - fixed binary, fixed arguments
        [binary, *args],
        cwd=workdir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"},
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


@pytest.fixture(scope="module", params=sorted(BINARIES))
def planned(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> tuple[str, Path]:
    """The binary and a workdir: state from baseline.tfvars, tfplan from dangerous.tfvars."""
    name: str = request.param
    binary = shutil.which(name)
    if binary is None:
        pytest.skip(f"{name} is not installed")
    workdir = tmp_path_factory.mktemp(name)
    shutil.copytree(EXAMPLE, workdir, dirs_exist_ok=True)
    _run(binary, workdir, "init", "-input=false")
    _run(binary, workdir, "apply", "-input=false", "-auto-approve", "-var-file=baseline.tfvars")
    _run(binary, workdir, "plan", "-input=false", "-var-file=dangerous.tfvars", "-out=tfplan")
    return binary, workdir


@pytest.fixture(scope="module")
def recorded(planned: tuple[str, Path]) -> str:
    binary, workdir = planned
    name = Path(binary).stem
    text = _run(binary, workdir, "show", "-json", "tfplan")
    if os.environ.get("UPDATE_GOLDEN"):
        # tofu names its version `terraform_version` too
        version = json.loads(_run(binary, workdir, "version", "-json"))["terraform_version"]
        target = GOLDEN / f"{BINARIES[name]}-{'.'.join(version.split('.')[:2])}" / "plan.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(json.loads(text), indent=2) + "\n", encoding="utf-8")
    return text


def _tfdiff(*args: str, stdin: int | None = None) -> subprocess.CompletedProcess[str]:
    entry = "from tfdiff.cli import main; main()"
    return subprocess.run(  # noqa: S603  - our interpreter, fixed arguments
        [sys.executable, "-c", entry, *args],
        stdin=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ((), "binary plan file (`terraform plan -out`), not JSON"),
        (("show", "tfplan"), "terraform's text output, not JSON"),
        (("show", "-no-color", "tfplan"), "terraform's text output, not JSON"),
        (("show", "-json"), "state, not a plan"),
        (("plan", "-json", "-input=false", "-var-file=dangerous.tfvars"), "plan -json` log"),
    ],
    ids=["binary", "text", "text-no-color", "state", "log"],
)
def test_wrong_output_is_named(
    planned: tuple[str, Path], command: tuple[str, ...], message: str
) -> None:
    binary, workdir = planned
    plan = workdir / "tfplan"
    if command:
        plan = workdir / "wrong.txt"
        plan.write_text(_run(binary, workdir, *command), encoding="utf-8")
    done = _tfdiff("check", str(plan))
    assert done.returncode == 2
    assert done.stderr.startswith(f"error: {plan}: ")
    assert message in done.stderr


def test_plan_piped_from_show_json(planned: tuple[str, Path], recorded: str) -> None:
    binary, workdir = planned
    saved = workdir / "tfplan.json"
    saved.write_text(recorded, encoding="utf-8")
    args = ("check", "--environment", "production", "-f", "json")
    # a real pipe between two processes
    with subprocess.Popen(  # noqa: S603  - fixed binary, fixed arguments
        [binary, "show", "-json", "tfplan"], cwd=workdir, stdout=subprocess.PIPE
    ) as show:
        assert show.stdout is not None
        piped = _tfdiff(*args, "-", stdin=show.stdout.fileno())
    assert show.returncode == 0
    from_file = _tfdiff(*args, str(saved))
    assert (piped.returncode, piped.stdout) == (1, from_file.stdout)


def test_dangerous_change_is_flagged(recorded: str) -> None:
    report = analyze(parse(recorded), Settings(environment="production"))
    found = {(finding.rule, finding.address) for finding in report.findings}
    # no remove-redundancy: the replaced database keeps 2 known subnets in `input`; its computed
    # `output` mirror goes unknown on replace and is no evidence
    assert found == {
        ("destroy-production-resource", "module.app.terraform_data.worker[1]"),
        ("destroy-production-resource", "module.app.terraform_data.worker[2]"),
        ("destroy-production-resource", 'module.network.terraform_data.subnet["zone-c"]'),
        ("destroy-production-resource", "terraform_data.cache[0]"),
        ("replace-resource", "module.database.terraform_data.primary"),
        ("sensitive-value-changed", "module.database.terraform_data.primary"),
        ("wide-blast-radius", "module.database.terraform_data.primary"),
        ("wide-blast-radius", 'module.network.terraform_data.subnet["zone-c"]'),
    }
    assert "CANARY" not in repr(report)
