// Post the tf-diff Markdown report on a pull request, or update the comment an earlier run left.
const fs = require("fs");

const MARKER = "<!-- tf-diff:report -->";
// GitHub rejects comments over 65536 characters
const LIMIT = 65000;

function cut(body) {
  if (body.length <= LIMIT) {
    return body;
  }
  // end before a collapsed resource block the cut would open, or the note would hide inside
  // it; a block already closed stays
  let head = body.slice(0, LIMIT);
  const block = head.lastIndexOf("\n<details>");
  if (block > 0 && head.lastIndexOf("</details>") < block) {
    head = head.slice(0, block);
  }
  // slice counts UTF-16 units: don't leave half of an emoji in a tag value behind
  if (/[\uD800-\uDBFF]$/.test(head)) {
    head = head.slice(0, -1);
  }
  return head + "\n\n_Report cut: run `tf-diff analyze` for the rest._\n";
}

module.exports = async ({ github, context, path }) => {
  const report = fs.readFileSync(path, "utf8");
  // without the marker the next run could not find this comment, or would take someone else's
  if (!report.startsWith(MARKER)) {
    throw new Error(`${path} does not start with ${MARKER}: not a tf-diff markdown report`);
  }
  const body = cut(report);
  const { owner, repo } = context.repo;
  const issue_number = context.issue.number;
  const comments = await github.paginate(github.rest.issues.listComments, {
    owner,
    repo,
    issue_number,
    per_page: 100,
  });
  // a person quoting the report starts with the marker too
  const previous = comments.find(
    (comment) => comment.user.type === "Bot" && comment.body.startsWith(MARKER),
  );
  if (previous) {
    await github.rest.issues.updateComment({ owner, repo, comment_id: previous.id, body });
    return "updated";
  }
  await github.rest.issues.createComment({ owner, repo, issue_number, body });
  return "created";
};
