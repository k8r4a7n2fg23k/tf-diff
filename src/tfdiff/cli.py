"""Entry point. The only module that touches the filesystem, environment and exit codes."""

import codecs
import errno
import io
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path
from typing import Annotated, TextIO
from urllib.parse import quote

import typer
from rich.console import Console
from typer.core import TyperGroup
from typing_extensions import override

from tfdiff import __version__, config
from tfdiff.analysis.engine import analyze as run_analysis
from tfdiff.analysis.engine import lookup
from tfdiff.model import graph as graphs
from tfdiff.model.enums import StrEnum
from tfdiff.model.errors import ConfigError, InputError, TfDiffError
from tfdiff.model.findings import Confidence, Severity
from tfdiff.model.plan import Plan
from tfdiff.model.report import Report
from tfdiff.model.settings import Settings
from tfdiff.model.text import printable
from tfdiff.report import document, markdown, sarif, terminal
from tfdiff.rules.registry import RULES, RULES_VERSION
from tfdiff.terraform.parser import MAX_SIZE, PLAN_FILE, parse


class Exit(IntEnum):
    """Exit codes are a contract with CI scripts: never renumber."""

    SUCCESS = 0
    POLICY_VIOLATION = 1
    INVALID_INPUT = 2
    CONFIGURATION_ERROR = 3
    INTERNAL_ERROR = 4


class Format(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"


class GraphFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


# a write to a closed pipe: EPIPE on posix, EINVAL on Windows
_CLOSED = frozenset({errno.EPIPE, errno.EINVAL})


def _drop(error: OSError, stream: TextIO) -> None:
    if error.errno not in _CLOSED:
        raise error
    # the interpreter flushes the stream again at exit, and a failed flush there exits 120
    os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


@contextmanager
def _closed_pipe() -> Iterator[None]:
    try:
        yield
    except OSError as error:
        _drop(error, sys.stdout)
        raise typer.Exit(0) from None
    except SystemExit as stop:
        # typer prints help with a rich Console of its own, which points stdout at devnull and
        # exits 1 on a closed pipe; ours raise instead (_Console), so nothing else exits here
        if stop.code != 1:
            raise
        raise typer.Exit(0) from None


class _Group(TyperGroup):
    """Help piped into `head` exits 0, like a report does.

    click prints help while it parses arguments, before any command runs; typer's rich turns
    the closed pipe into exit 1 on posix, and on Windows it gets through as an internal error.
    """

    # typer's own annotation is its vendored click Context, which differs between versions
    @override
    def make_context(  # type: ignore[override]  # see above
        self,
        info_name: str | None,
        args: list[str],
        parent: typer.Context | None = None,
        **extra: object,
    ) -> typer.Context:
        with _closed_pipe():
            return super().make_context(info_name, args, parent, **extra)  # type: ignore[return-value]  # see above

    @override
    def invoke(self, ctx: typer.Context) -> object:  # type: ignore[override]  # see above
        with _closed_pipe():
            return super().invoke(ctx)


# pretty exceptions print locals, and locals hold plan values: off
app = typer.Typer(
    cls=_Group,
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    help="Explain Terraform plans and flag risky infrastructure changes.",
)

# str, not Path: Path("./-") == Path("-"), and `./-` has to stay a file named "-"
PlanArg = Annotated[
    str,
    typer.Argument(
        help="Output of `terraform show -json <planfile>`; - reads it from stdin.",
        metavar="PLAN",
        show_default=False,
    ),
]
STDIN = "-"
ConfigOpt = Annotated[
    Path | None, typer.Option("--config", "-c", help=f"Config file (default: ./{config.FILENAME}).")
]
EnvironmentOpt = Annotated[
    str | None,
    typer.Option(
        help=f"Environment name, overrides config and ${config.ENV_ENVIRONMENT}; "
        '"" leaves it to resource tags.'
    ),
]
FormatOpt = Annotated[Format, typer.Option("--format", "-f", help="Report format.")]


class _Console(Console):
    @override
    def on_broken_pipe(self) -> None:
        # rich exits 1 here, which `check` callers read as a policy violation: let the caller decide
        raise BrokenPipeError(errno.EPIPE, "pipe closed")


def _stdout() -> Console:
    return _Console(highlight=False, soft_wrap=True)


def _say(text: str) -> None:
    # soft_wrap: a CI log grep for a path or for "check failed" needs it on one line
    console = _Console(stderr=True, highlight=False, soft_wrap=True)
    try:
        console.print(text, markup=False)
    except OSError as error:
        # nobody reads stderr any more; the exit code still carries the verdict
        _drop(error, sys.stderr)


@contextmanager
def _exit_codes() -> Iterator[None]:
    try:
        yield
    except ConfigError as error:
        _fail(error, Exit.CONFIGURATION_ERROR)
    except InputError as error:
        _fail(error, Exit.INVALID_INPUT)


def _fail(error: TfDiffError, code: Exit) -> None:
    _say(f"error: {printable(str(error))}")
    raise typer.Exit(code)


def _decode(raw: bytes) -> str:
    # Windows PowerShell 5.1 writes `>` redirects as UTF-16 and Out-File as UTF-8 with a BOM
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def _read_plan(plan: str) -> Plan:
    name = "stdin" if plan == STDIN else plan
    raw = _stdin() if plan == STDIN else _file(plan)
    if raw.startswith(PLAN_FILE):
        if plan == STDIN:
            fix = "pipe `terraform show -json tfplan` in"
        else:
            fix = f"run `terraform show -json {plan} > {plan}.json`"
        raise InputError(f"{name}: binary plan file (`terraform plan -out`), not JSON: {fix}")
    try:
        return parse(_decode(raw))
    except UnicodeDecodeError:
        raise InputError(f"{name}: not UTF-8 or UTF-16 text") from None
    except InputError as error:
        raise type(error)(f"{name}: {error}") from None


def _file(plan: str) -> bytes:
    # messages name the plan as typed: Path drops `./` and flips slashes on Windows
    path = Path(plan)
    try:
        if path.is_dir():
            raise InputError(f"{plan}: is a directory, expected the plan JSON file")
        # read, not stat: a FIFO or `<(terraform show -json tfplan)` has no size until it is read
        with path.open("rb") as stream:
            raw = stream.read(MAX_SIZE + 1)
    except FileNotFoundError:
        raise InputError(f"{plan}: no such file") from None
    except OSError as error:
        raise InputError(f"{plan}: cannot read ({error.strerror})") from None
    return _bounded(plan, raw)


def _stdin() -> bytes:
    # `<&-` starts us without stdin, like `>&-` without stdout in main()
    if sys.stdin is None:
        raise InputError("stdin: closed")
    # nobody types a plan by hand: waiting for one looks like a hang
    if sys.stdin.isatty():
        raise InputError(
            "stdin: is a terminal; pipe the plan in (terraform show -json tfplan | tf-diff check -)"
        )
    return _bounded("stdin", sys.stdin.buffer.read(MAX_SIZE + 1))


def _bounded(name: str, raw: bytes) -> bytes:
    # read one byte over the limit: enough to know, without holding an unbounded stream
    if len(raw) > MAX_SIZE:
        raise InputError(f"{name}: larger than {MAX_SIZE} bytes")
    return raw


def _settings(
    path: Path | None,
    environment: str | None,
    fail_on: Severity | None = None,
    fail_on_confidence: Confidence | None = None,
) -> Settings:
    candidate = path or Path(config.FILENAME)
    text: str | None = None
    if path is not None or candidate.is_file():
        try:
            text = _decode(candidate.read_bytes())
        except OSError as error:
            raise ConfigError(f"{candidate}: cannot read ({error.strerror})") from None
        except UnicodeDecodeError:
            raise ConfigError(f"{candidate}: not UTF-8 or UTF-16 text") from None
    return config.load(
        text,
        os.environ,
        environment=environment,
        fail_on=fail_on,
        fail_on_confidence=fail_on_confidence,
        # UTC: CI runners and laptops agree on the day a suppression expires
        today=datetime.now(timezone.utc).date(),
        source=str(candidate),
    )


@contextmanager
def _pipe_guard() -> Iterator[None]:
    """Let `| head` close the pipe early: not an error, and the verdict still sets the exit code."""
    try:
        yield
        sys.stdout.flush()
    except OSError as error:
        _drop(error, sys.stdout)


def _emit(report: Report, output: Format, plan: str) -> None:
    with _pipe_guard():
        match output:
            case Format.TERMINAL:
                terminal.render(_stdout(), report)
            case Format.JSON:
                sys.stdout.write(document.render(report))
            case Format.MARKDOWN:
                sys.stdout.write(markdown.render(report))
            case Format.SARIF:
                sys.stdout.write(sarif.render(report, _artifact(plan)))


def _artifact(plan: str) -> str:
    # the plan JSON has no .tf positions: the uri only says which plan it was;
    # fingerprints leave the uri out, so only the shown path changes
    if plan == STDIN:
        return "stdin"
    path = Path(plan)
    # an absolute Windows path as posix reads as a URI with scheme "C"
    return path.as_uri() if path.is_absolute() else quote(path.as_posix())


@app.command()
def analyze(
    plan: PlanArg,
    output: FormatOpt = Format.TERMINAL,
    config_path: ConfigOpt = None,
    environment: EnvironmentOpt = None,
) -> None:
    """Analyze a plan and print the report. Exits 0 whatever the findings; see `check`."""
    with _exit_codes():
        report = run_analysis(_read_plan(plan), _settings(config_path, environment))
        _emit(report, output, plan)


@app.command()
def check(  # noqa: PLR0913, PLR0917  - Typer: one parameter per option
    plan: PlanArg,
    output: FormatOpt = Format.TERMINAL,
    config_path: ConfigOpt = None,
    environment: EnvironmentOpt = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(help="Lowest severity that fails the check (default: high)."),
    ] = None,
    fail_on_confidence: Annotated[
        Confidence | None,
        typer.Option(help="Lowest confidence that fails the check (default: high)."),
    ] = None,
) -> None:
    """CI gate: exit 1 when a finding reaches --fail-on, 0 otherwise."""
    with _exit_codes():
        settings = _settings(config_path, environment, fail_on, fail_on_confidence)
        report = run_analysis(_read_plan(plan), settings)
        _emit(report, output, plan)
        severe = [
            found for found in report.findings if found.severity.rank >= settings.fail_on.rank
        ]
        failing = [
            found for found in severe if found.confidence.rank >= settings.fail_on_confidence.rank
        ]
        if doubtful := len(severe) - len(failing):
            # unknown until apply: the reviewer should look, but it does not block on its own
            _say(
                f"note: {doubtful} low-confidence finding(s) at {settings.fail_on} or above "
                "not counted; --fail-on-confidence low counts them"
            )
        if failing:
            _say(f"check failed: {len(failing)} finding(s) at {settings.fail_on} or above")
            raise typer.Exit(Exit.POLICY_VIOLATION)


@app.command()
def explain(
    plan: PlanArg,
    address: Annotated[
        str, typer.Argument(help="Full resource address.", metavar="ADDRESS", show_default=False)
    ],
    config_path: ConfigOpt = None,
    environment: EnvironmentOpt = None,
) -> None:
    """Explain one resource: action, reasons, attributes, dependencies, risk."""
    with _exit_codes():
        parsed = _read_plan(plan)
        report = run_analysis(parsed, _settings(config_path, environment))
        assessment = lookup(report, parsed, address)
        with _pipe_guard():
            terminal.explain(_stdout(), address, assessment)


@app.command()
def graph(
    plan: PlanArg,
    resource: Annotated[
        str | None, typer.Option(help="Show one resource's neighbourhood.", metavar="ADDRESS")
    ] = None,
    to: Annotated[
        str | None,
        typer.Option(help="With --resource: dependency path to here.", metavar="ADDRESS"),
    ] = None,
    output: Annotated[
        GraphFormat, typer.Option("--format", "-f", help="Graph format.")
    ] = GraphFormat.TERMINAL,
) -> None:
    """Print the dependency graph, or one resource's dependencies and blast radius."""
    with _exit_codes():
        parsed = _read_plan(plan)
        if resource is None and to is not None:
            raise InputError("--to needs --resource")
        for address in (resource, to):
            if address is not None and address not in parsed.graph.dependents:
                raise InputError(f"{address}: not in the plan")
        with _pipe_guard():
            if resource is None:
                _edges(parsed, output)
            else:
                _neighbourhood(parsed, resource, to, output)


def _edges(parsed: Plan, output: GraphFormat) -> None:
    edges = parsed.graph.dependents
    if output is GraphFormat.JSON:
        pairs = [[node, target] for node, targets in edges.items() for target in sorted(targets)]
        sys.stdout.write(document.dump({"nodes": list(edges), "edges": pairs}))
    else:
        terminal.edges(_stdout(), edges)


def _neighbourhood(parsed: Plan, resource: str, to: str | None, output: GraphFormat) -> None:
    ancestors = graphs.ancestors(parsed.graph, resource)
    radius = graphs.blast_radius(parsed.graph, resource)
    chain = None if to is None else graphs.path(parsed.graph, resource, to)
    if output is GraphFormat.JSON:
        view: document.Document = {
            "resource": resource,
            "dependencies": list(ancestors),
            "blast_radius": document.blast(radius),
        }
        if chain is not None:
            view["path"] = list(chain)
        sys.stdout.write(document.dump(view))
    else:
        terminal.graph(_stdout(), resource, ancestors, radius, chain)


@app.command()
def rules() -> None:
    """List built-in rules with their default severity."""
    with _pipe_guard():
        terminal.rules(_stdout(), RULES, RULES_VERSION)


@app.command()
def version() -> None:
    """Print tf-diff, rules and report schema versions."""
    with _pipe_guard():
        sys.stdout.write(
            f"tf-diff {__version__} (rules {RULES_VERSION}, "
            f"report schema {document.SCHEMA_VERSION})\n"
        )


@app.command()
def schema() -> None:
    """Print the JSON Schema of the JSON report."""
    with _pipe_guard():
        sys.stdout.write(document.schema())


def main() -> None:
    # `tf-diff ... >&-` starts us without stdout; writes then go nowhere instead of failing
    if sys.stdout is None:
        sys.stdout = Path(os.devnull).open("w", encoding="utf-8")  # noqa: SIM115  - lives as long as the process
    # reports are UTF-8 with LF whatever the platform (cp1251 cannot print box drawing), so a
    # report saved on Windows is byte for byte the one saved on Linux
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", newline="\n")
    try:
        app()
    except Exception as error:  # noqa: BLE001  - exit 4 is the contract for "our bug"
        # type only: the message of an unexpected error may carry a plan value
        sys.stderr.write(f"internal error: {type(error).__name__}; please report it\n")
        sys.exit(Exit.INTERNAL_ERROR)
