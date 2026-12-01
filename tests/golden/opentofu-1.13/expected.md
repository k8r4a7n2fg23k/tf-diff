<!-- tf-diff:report -->
## Terraform Risk Summary

**Environment:** not set · **Resources:** 12 inspected, 7 changed, 0 ignored
**Changes:** 2 update, 4 delete, 1 replace

> warning: no environment: nothing sets it and no resource has an environment tag (Environment, env), so production-only checks are off; set --environment

| Severity | Findings |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 1 |
| info | 1 |

### Findings

| Severity | Resource | Finding | Confidence |
|---|---|---|---|
| **LOW** | `module.database.terraform_data.primary` | Resource replaced (`replace-resource`) | high |
| **INFO** | `module.database.terraform_data.primary` | Sensitive value changes (`sensitive-value-changed`) | high |

<details><summary><code>module.database.terraform_data.primary</code>: replace, score 40/100</summary>

- why: the provider cannot update it in place
- why: triggers\_replace forces replacement
- why: 2 attribute(s) change: input.password, input.subnets\[2\]
- why: 2 attribute(s) known only after apply
- score factors: +10 low finding (replace-resource); +15 replace: the old object is destroyed; +15 6 dependent resource(s)

**Resource replaced** (`replace-resource`): triggers\_replace cannot be updated in place
- action: REPLACE (delete, create)
- environment: not set
- dependents: 4 direct, 2 indirect
- order: destroy before create: unavailable until the new one is up
- triggers\_replace: "gp2" -&gt; "gp3"

**Sensitive value changes** (`sensitive-value-changed`): a secret or credential changes; dependents must pick up the new value
- action: REPLACE (delete, create)
- environment: not set
- dependents: 4 direct, 2 indirect
- paths: input.password

</details>

### Other changes

- update: `module.app.terraform_data.api`
- update: `module.app.terraform_data.worker[0]`
- delete: `module.app.terraform_data.worker[1]`
- delete: `module.app.terraform_data.worker[2]`
- delete: `module.network.terraform_data.subnet["zone-c"]`
- delete: `terraform_data.cache[0]`
