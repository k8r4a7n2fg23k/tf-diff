# Changelog

`RULES_VERSION` (in `tf-diff version`) changes when a rule's logic or severity changes, and the
JSON report's `schema_version` only on a breaking change to its shape. Both are noted here.

## 0.6.2 (2026-12-02)

- Rules version 3, see [docs/rules.md](docs/rules.md). Severity depends on what is lost and
  where, and one cause gives one finding.
  - A deleted prod resource is high. Critical is left for lost data and open databases.
  - A deleted or replaced data store gets only `stateful-data-loss`. A deleted read replica gets
    `destroy-production-resource`.
  - A guard like `deletion_protection` or a final snapshot counts only if the plan shows it on.
  - A bucket deleted with its versioning, policy and public access block is one finding.
  - A new VPC CIDR is one `wide-blast-radius` on the VPC.
  - A `for_each` key change is a replacement. A security group rule moved to a new key isn't
    reported again.
  - A delete and a create that look like a rename suggest a `moved` block.
  - KMS keys, Secrets Manager secrets, ECR repositories and Backup vaults count as data stores,
    log groups and SQS queues as records.
  - New rule `logging-disabled` for removed flow logs, S3 access logs and alarms.
  - `backup-disabled` covers S3 versioning, replication and AWS Backup plans.
  - Capacity, redundancy and encryption findings outside production are lower.
- Fixed: an unknown attribute inside a nested block was reported when the config set only the
  block.
- Clear errors for output of the `hashicorp/setup-terraform` wrapper and for Terraform before 1.1.

## 0.6.1 (2026-11-30)

- Fixed: `tf-diff --help | head` exited 1 on Linux.
- Fixed: an error with stderr closed exited 1 or 120 instead of its own code.

## 0.6.0 (2026-11-30)

- `tf-diff check -` reads the plan from stdin: `terraform show -json tfplan | tf-diff check -`.
- Clear errors for the usual wrong inputs: the binary file from `terraform plan -out`, the text of
  `terraform show`, a `terraform plan -json` log, an empty file.
- `terraform show -json` without a plan file prints state, not a plan. It used to pass `check`
  as "No changes" and is rejected now.
- Fixed: a value that turned sensitive in the change was printed in clear on the side where it
  wasn't sensitive yet.
- Replacements under `lifecycle { destroy = false }` are no longer rejected: they are creates.
- Rules version 2:
  - keys in `tags`, `labels` and `variables` aren't settings: a tag `encrypted = "false"` was a
    critical finding
  - `security-group-wide-open`: an admin port with one unknown bound is critical
  - `s3-public-access-weakened` fires on a deleted block only if it had a guard on
  - `backup-disabled` covers DocumentDB and Neptune
  - `destroy-production-resource` skips data sources
  - no blast radius for deposed objects left by create_before_destroy
- SARIF fingerprints include the confidence, so existing code scanning alerts reopen once.
- Control characters from the plan are escaped in all reports. Markdown doesn't turn URLs and
  `#123` into links.
- Config: a duplicate key, or a string where a number or boolean goes, is a config error.
- Dependencies have floors and ceilings. typer below 0.16 crashed with click 8.2.
- CI runs on Linux and Windows, Python 3.10 to 3.15, with real Terraform and OpenTofu.

## 0.5.0 (2026-11-26)

- OpenTofu: plans from `tofu show -json` are read the same way as Terraform's. Checked on
  OpenTofu 1.13.
- The report header now says what made the plan, Terraform or OpenTofu. It's taken from the
  provider registry; a plan with built-in providers only shows "Terraform or OpenTofu".

## 0.4.0 (2026-11-16)

- `suppress` in the config mutes one rule on one resource or a group of them, instead of dropping
  the whole resource with `ignore`.
  - `reason` is required, `until` is optional.
  - Suppressed findings don't fail `check`, but stay visible in their own block in the terminal,
    Markdown, JSON and SARIF reports.
  - After `until`, the finding is active again and the report warns about it.
- JSON report schema version 2 (adds `suppressed`).
- Fixed: a date that doesn't exist in the config (say, February 30) is a config error now, not an
  internal one.

## 0.3.0 (2026-11-08)

- `environment_tags` in the config: which tag keys hold the environment, for companies that use
  `Stage` or `env_name`. Before, prod-only checks silently turned off in that case.
- `production_names`: which environments count as production, e.g. to add `live`.
- Defaults are unchanged. An empty list or duplicates are a config error.

## 0.2.0 (2026-11-01)

- Python 3.10 to 3.15. tf-diff used to need 3.14; now it installs on the system Python of
  Ubuntu 22.04 (3.10). No change in behaviour.
- ruff and mypy now check the code against Python 3.10.

## 0.1.0 (2026-10-16)

First version: plan parsing, dependency graph, 12 rules, risk score, terminal / JSON / Markdown /
SARIF reports, `check` for CI.
