"""The plan-review workflow's PR comment step, run in node against a fake GitHub client."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from factories import ROOT

SCRIPT = ROOT.parent / ".github" / "scripts" / "pr-comment.js"
NODE = shutil.which("node")
MARKER = "<!-- tf-diff:report -->"
NOTE = "\n\n_Report cut: run `tf-diff analyze` for the rest._\n"

pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

# records every call the script makes; listComments returns the comments the test sets up
DRIVER = """
const comment = require(process.argv[2]);
const existing = JSON.parse(process.argv[4]);
const calls = [];
const record = (name) => async (args) => { calls.push({ name, ...args }); };
const github = {
  paginate: async (method, args) => { calls.push({ name: "list", ...args }); return existing; },
  rest: { issues: {
    listComments: "listComments",
    createComment: record("create"),
    updateComment: record("update"),
  } },
};
const context = { repo: { owner: "o", repo: "r" }, issue: { number: 7 } };
comment({ github, context, path: process.argv[3] })
  .then((outcome) => console.log(JSON.stringify({ outcome, calls })))
  .catch((error) => console.log(JSON.stringify({ outcome: `rejected: ${error.message}`, calls })));
"""


def _run(
    tmp_path: Path, report: str, existing: list[dict[str, object]]
) -> tuple[str, list[dict[str, object]]]:
    """Run the script once; returns what it did and every client call it made."""
    assert NODE is not None
    driver = tmp_path / "driver.js"
    driver.write_text(DRIVER, encoding="utf-8")
    body = tmp_path / "tf-diff.md"
    # bytes: write_text would turn \n into \r\n on Windows
    body.write_bytes(report.encode())
    done = subprocess.run(  # noqa: S603  - fixed binary, files written by this test
        [NODE, str(driver), str(SCRIPT), str(body), json.dumps(existing)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    reply = json.loads(done.stdout)
    return reply["outcome"], reply["calls"]


def _comment(number: int, author: str, body: str) -> dict[str, object]:
    return {"id": number, "user": {"type": author}, "body": body}


def test_first_run_creates_the_comment(tmp_path: Path) -> None:
    # another bot's comment (a coverage report, say) is not ours to overwrite
    existing = [_comment(1, "User", "looks fine"), _comment(2, "Bot", "## Coverage report")]
    outcome, calls = _run(tmp_path, f"{MARKER}\nreport", existing)
    assert outcome == "created"
    assert calls == [
        {"name": "list", "owner": "o", "repo": "r", "issue_number": 7, "per_page": 100},
        {
            "name": "create",
            "owner": "o",
            "repo": "r",
            "issue_number": 7,
            "body": f"{MARKER}\nreport",
        },
    ]


def test_next_run_updates_its_own_comment_only(tmp_path: Path) -> None:
    # a person quoting the report starts with the marker too; only the bot's comment is ours
    existing = [_comment(1, "User", f"{MARKER}\nquoted"), _comment(2, "Bot", f"{MARKER}\nold")]
    # written on Windows: CRLF line ends
    outcome, calls = _run(tmp_path, f"{MARKER}\r\nnew", existing)
    assert outcome == "updated"
    assert calls[-1] == {
        "name": "update",
        "owner": "o",
        "repo": "r",
        "comment_id": 2,
        "body": f"{MARKER}\r\nnew",
    }


def test_file_that_is_not_a_report_is_refused(tmp_path: Path) -> None:
    # an empty file once matched the first bot comment on the pull request
    outcome, calls = _run(tmp_path, "", [_comment(2, "Bot", "## Coverage report")])
    assert outcome.startswith("rejected: ")
    assert "not a tf-diff markdown report" in outcome
    assert calls == []


def test_report_over_the_github_limit_is_cut_before_a_block(tmp_path: Path) -> None:
    head = f"{MARKER}\nsummary"
    report = f"{head}\n<details><summary>a</summary>\n" + "x" * 70_000 + "\n</details>\n"
    _, (_, create) = _run(tmp_path, report, [])
    # the note must not sit inside the block cut open, where GitHub would fold it away
    assert create["body"] == head + NOTE


def test_a_block_closed_before_the_limit_is_kept(tmp_path: Path) -> None:
    head = f"{MARKER}\nsummary\n<details><summary>a</summary>\nx\n</details>\n### Other changes\n"
    report = head + "- create `aws_x.y`\n" * 5_000
    _, (_, create) = _run(tmp_path, report, [])
    assert create["body"] == report[:65_000] + NOTE


def test_the_cut_does_not_split_a_character(tmp_path: Path) -> None:
    # U+1F600 is two UTF-16 units in JS; the limit falls between them
    report = f"{MARKER}\n" + "x" * (65_000 - len(MARKER) - 2) + "\U0001f600"
    _, (_, create) = _run(tmp_path, report, [])
    assert create["body"] == report[:-1] + NOTE


def test_report_without_blocks_is_cut_at_the_limit(tmp_path: Path) -> None:
    report = f"{MARKER}\n" + "x" * 70_000
    _, (_, create) = _run(tmp_path, report, [])
    assert create["body"] == report[:65_000] + NOTE
