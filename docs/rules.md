# Rules

Rules version 3 (`tf-diff version`). Any change to a rule's logic or severity bumps it.

Each finding has the action, environment, direct/indirect dependents, rule-specific evidence and
a confidence. Confidence is `low` when the deciding value is unknown until apply *and* the config
sets that attribute, or when a rule judges a type it doesn't know by attribute names. Computed
attributes the config doesn't set (provider defaults, echoes like `output`, `dynamic` blocks) go
unknown on every replace, so they don't produce findings at all.

By default `check` only fails on high confidence: an unknown value is worth a look, not a blocked
merge. `--fail-on-confidence low` changes that. Severities and on/off are per rule in
`.tf-diff.yaml`; a single rule can also be suppressed on chosen resources (see the README).

## Environment

Production is `production`, `prod` or `prd`, any case; `production_names` in the config replaces
that list. The environment comes from `--environment`, then `TF_DIFF_ENVIRONMENT`, then the config
file; blank counts as unset. If none is set, each resource's tags decide. The keys are
`Environment` and `env` unless `environment_tags` says otherwise (any case, earlier in the list
wins):

- `tags_all` first, since it includes the provider's `default_tags`.
- Tags before and after the change both count, production wins. Replacing a prod database with
  one tagged staging still destroys a prod database.
- Two keys disagree on a resource: production wins, otherwise the first key in the list that the
  resource has, and the report warns.
- Untagged resources (ASGs, SG rules) get the environment all tagged resources share; all
  production names count as the same here. Data source tags are skipped, they often point at
  shared infra.
- Tags disagree or nothing is tagged: untagged resources get no environment and the report warns
  that prod-only checks are off.

## Severity

A finding's severity comes from what it costs and where:

| Cost | Production | Elsewhere |
|---|---|---|
| Data lost: a database, volume, bucket, key, secret, image repository or backup vault | critical | high |
| Records lost: logs, archived events, queued messages | high | low |
| Database or admin port open to the internet | critical | critical |
| Other port open to the internet | high | high |
| Backups or encryption off | high | medium |
| Moved to the provider's key (still encrypted) | low | info |
| Logging or alerting removed | medium | low |
| Outage: a resource deleted, capacity or redundancy cut, a whole wave rebuilt with downtime | high | low |
| Replacement with downtime | medium | low |
| Replacement, new one first | low | info |
| A sensitive value changes | info | info |

A guard that keeps the data lowers a finding one step: `deletion_protection`, a final snapshot,
`force_destroy = false`, a recovery window. It counts only if the old state shows it on. A null
value is no guard, whatever the provider's default. KMS keys are the exception: AWS always waits
7 to 30 days before deleting one.

## One cause, one finding

- A data store that is deleted or replaced gets only `stateful-data-loss`. Turn that rule off and
  `destroy-production-resource` and `replace-resource` report it again. A read replica holds no data of its own and gets the plain ones.
- Several protections turned off on one change are one finding: backup retention 0 and
  `skip_final_snapshot = true` on a database is one `backup-disabled`.
- Deletes or replacements tied by dependencies are a wave. The wave's root gets the finding and lists
  the others as evidence. Members get no availability findings of their own.
- A setting or protection deleted together with what it belongs to (bucket versioning with its
  bucket, an SG rule with its group) is part of that removal and gets nothing. An alarm or a flow
  log counts as part of it only when everything it points at goes: an alarm deleted with its SNS
  topic while the watched group stays is reported.
- Deleting some instances of one `count` / `for_each` resource is one finding: "2 of 3 instances
  of aws_instance are deleted".
- A delete and a create at the same config address under different keys (`x["a"]` -> `x["b"]`)
  is a replacement. A security group rule that moved to a new key and opens the same thing is not
  newly open.
- A delete and a create whose values match 90% or more get a hint to add a `moved` block. The
  severity doesn't change.
- The object create_before_destroy leaves behind (deposed) is part of its replacement.

## Generic

Rules don't read keys inside `tags`, `tags_all`, `labels` and `variables` as settings: a tag called
`encrypted` is just a tag.

| Id | Fires when |
|---|---|
| `destroy-production-resource` | A managed resource is deleted in production. Data stores, settings and protections have their own rules. A type tf-diff doesn't know from a provider it hasn't catalogued says so in the evidence. |
| `replace-resource` | A resource is replaced. Evidence: forcing attributes, whether the old object goes before or after the new one exists, and `replace_by_request` / `replace_triggered_by`. Settings (policies, attachments, rules) are reapplied and skipped. |
| `wide-blast-radius` | A replacement rebuilds `threshold` or more other resources with it. Default 5. Dependents that are only updated don't count. |
| `reduce-capacity` | Capacity drops by `threshold` percent or more. Default 30. Known types: the catalog path, such as ASG `desired_capacity` (a lower `max_size` cuts it too), ECS `desired_count` or EKS node group `desired_size`. Other types: `desired_*`, `instance_count`, `node_count`, `replicas` and the like, low confidence. `min_size` alone is not capacity. |
| `remove-redundancy` | A zone or subnet list goes from 2+ entries to 1 or none, or a failover flag turns off (`multi_az`, ElastiCache automatic failover, OpenSearch zone awareness). Update or replace only. |
| `encryption-disabled` | Encryption turns off on update or replace, a KMS key is disabled, or a bucket's encryption config is removed (the bucket falls back to the AWS key: low). Types outside the catalog: `encrypted`, `storage_encrypted`, `kms_encrypted` and the like, low confidence. |
| `backup-disabled` | Backup retention drops to 0, `skip_final_snapshot` turns on, point-in-time recovery or S3 versioning turns off, or a versioning, replication, object lock, backup plan or selection resource is removed while its owner stays. |
| `logging-disabled` | S3 access logging, VPC flow logs, Redshift logging or a CloudWatch alarm is removed while what it watches stays. |
| `sensitive-value-changed` | A sensitive attribute the configuration sets changes; `"10"` -> `10` is no change. Only the path is reported, never the value. Hidden only because of its name (not by the provider): low confidence. |

## AWS

| Id | Fires when |
|---|---|
| `stateful-data-loss` | A data store is deleted or replaced, in any environment: RDS, Aurora, DocumentDB, Neptune, Redshift, DynamoDB, ElastiCache (Redis, Valkey), OpenSearch, S3, EBS, EFS, Kinesis, MSK, KMS keys, Secrets Manager secrets, ECR repositories, Backup vaults. Log groups, event archives and SQS queues lose records. Read replicas and memcached keep no data of their own and are skipped. A log group with `skip_destroy = true` stays in AWS: info only. |
| `public-database` | `publicly_accessible` becomes true on an RDS instance, a Multi-AZ DB cluster or an Aurora instance, on update or create. |
| `security-group-wide-open` | An ingress rule newly open to `0.0.0.0/0` or `::/0`. Critical on all traffic or admin/database ports (22, 3389, 3306, 5432, 6379, ...), high otherwise. Single ports 80 and 443 over a known protocol, and ICMP, are not reported. Unknown ports, protocol, source, rule direction or whole `ingress` list: low confidence. |
| `s3-public-access-weakened` | A public access guard turns off, or the block is deleted while a guard is on and the bucket stays. |

## Risk score

Per resource with findings, 0-100. The weights max out at exactly 100, so nothing gets clipped.

| Factor | Points |
|---|---|
| Highest finding: critical / high / medium / low / info | 60 / 40 / 25 / 10 / 0 |
| Action is delete or replace | +15 |
| Production | +10 |
| Dependents | +3 each, at most +15 |

It's a review order, not a probability. Its confidence is the lowest among the top-severity
findings. The report prints the factors, so you can check the sum.
