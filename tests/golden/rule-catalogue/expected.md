<!-- tf-diff:report -->
## Terraform Risk Summary

**Environment:** not set · **Resources:** 54 inspected, 54 changed, 0 ignored
**Changes:** 17 create, 24 update, 4 delete, 8 replace, 1 forget

> warning: resources are tagged for different environments (production, staging): untagged ones get none, set --environment

| Severity | Findings |
|---|---|
| critical | 13 |
| high | 3 |
| medium | 8 |
| low | 11 |
| info | 2 |

### Findings

| Severity | Resource | Finding | Confidence |
|---|---|---|---|
| **CRITICAL** | `aws_db_instance.engine_swap` | Data store replaced (`stateful-data-loss`) | high |
| **CRITICAL** | `aws_db_instance.exposed` | Database becomes publicly accessible (`public-database`) | high |
| **CRITICAL** | `aws_rds_cluster_instance.pending_exposure` | Database may become public (`public-database`) | low |
| **CRITICAL** | `aws_s3_bucket.archive` | Data store deleted (`stateful-data-loss`) | high |
| **CRITICAL** | `aws_s3_bucket.unexplained_delete` | Data store deleted (`stateful-data-loss`) | high |
| **CRITICAL** | `aws_security_group.mixed_sources` | Ingress opened to the internet (`security-group-wide-open`) | high |
| **CRITICAL** | `aws_security_group.mixed_sources` | Ingress may open to the internet (`security-group-wide-open`) | low |
| **CRITICAL** | `aws_security_group.pending_cidr` | Ingress may open to the internet (`security-group-wide-open`) | low |
| **CRITICAL** | `aws_security_group.web` | Ingress opened to the internet (`security-group-wide-open`) | high |
| **CRITICAL** | `aws_security_group_rule.everything` | Ingress opened to the internet (`security-group-wide-open`) | high |
| **CRITICAL** | `aws_security_group_rule.pending_port` | Ingress may open to the internet (`security-group-wide-open`) | low |
| **CRITICAL** | `aws_security_group_rule.pending_protocol` | Ingress may open to the internet (`security-group-wide-open`) | low |
| **CRITICAL** | `aws_vpc_security_group_ingress_rule.postgres` | Ingress opened to the internet (`security-group-wide-open`) | high |
| **HIGH** | `aws_dynamodb_table.tainted` | Data store replaced (`stateful-data-loss`) | high |
| **HIGH** | `aws_ebs_volume.data` | Data store replaced (`stateful-data-loss`) | high |
| **HIGH** | `aws_ebs_volume.plain` | Encryption disabled (`encryption-disabled`) | high |
| **MEDIUM** | `aws_db_instance.no_backups` | Backups disabled (`backup-disabled`) | high |
| **MEDIUM** | `aws_db_instance.pending_backups` | Backups may be disabled (`backup-disabled`) | low |
| **MEDIUM** | `aws_dynamodb_table.no_pitr` | Backups disabled (`backup-disabled`) | high |
| **MEDIUM** | `aws_efs_file_system.pending` | Encryption may be disabled (`encryption-disabled`) | low |
| **MEDIUM** | `aws_rds_cluster.no_snapshot` | Backups disabled (`backup-disabled`) | high |
| **MEDIUM** | `aws_s3_account_public_access_block.pending` | S3 public access block may weaken (`s3-public-access-weakened`) | low |
| **MEDIUM** | `aws_s3_bucket_public_access_block.flag_off` | S3 public access block weakened (`s3-public-access-weakened`) | high |
| **MEDIUM** | `aws_s3_bucket_public_access_block.removed` | S3 public access block removed (`s3-public-access-weakened`) | high |
| **LOW** | `aws_autoscaling_group.mixed_capacity` | Capacity may drop (`reduce-capacity`) | low |
| **LOW** | `aws_autoscaling_group.one_zone` | Redundancy removed (`remove-redundancy`) | high |
| **LOW** | `aws_db_instance.pending_az` | Redundancy may be disabled (`remove-redundancy`) | low |
| **LOW** | `aws_db_instance.single_az` | Redundancy disabled (`remove-redundancy`) | high |
| **LOW** | `aws_ecs_service.shrink` | Capacity reduced (`reduce-capacity`) | high |
| **LOW** | `aws_eks_node_group.pending_subnets` | Redundancy may drop (`remove-redundancy`) | low |
| **LOW** | `aws_eks_node_group.unknown_then_drop` | Redundancy removed (`remove-redundancy`) | high |
| **LOW** | `aws_instance.novel` | Resource replaced (`replace-resource`) | high |
| **LOW** | `aws_instance.unexplained` | Resource replaced (`replace-resource`) | high |
| **LOW** | `aws_lb.computed_subnets` | Resource replaced (`replace-resource`) | high |
| **LOW** | `aws_vpc.main` | Resource replaced (`replace-resource`) | high |
| **INFO** | `aws_db_instance.engine_swap` | Sensitive value changes (`sensitive-value-changed`) | low |
| **INFO** | `aws_instance.requested` | Resource replaced (`replace-resource`) | high |

<details><summary><code>aws_autoscaling_group.mixed_capacity</code>: update, score 10/100</summary>

- why: 3 attribute(s) change: a, desired\_count, min\_size
- why: 1 attribute(s) known only after apply
- score factors: +10 low finding (reduce-capacity)

**Capacity may drop** (`reduce-capacity`): desired\_capacity is unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- desired\_capacity: 4 -&gt; (known after apply)

</details>

<details><summary><code>aws_autoscaling_group.one_zone</code>: update, score 10/100</summary>

- why: 2 attribute(s) change: availability\_zones\[1\], availability\_zones\[2\]
- score factors: +10 low finding (remove-redundancy)

**Redundancy removed** (`remove-redundancy`): availability\_zones drops from 3 entries to 1
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- availability\_zones: 3 -&gt; 1

</details>

<details><summary><code>aws_db_instance.engine_swap</code>: replace, score 85/100</summary>

- why: the provider cannot update it in place
- why: engine, storage.type forces replacement
- why: 2 attribute(s) change: api\_token, password
- score factors: +60 critical finding (stateful-data-loss); +15 replace: the old object is destroyed; +10 production

**Data store replaced** (`stateful-data-loss`): aws\_db\_instance holds data; engine, storage.type forces a new one, existing data cannot be recovered
- action: REPLACE (delete, create)
- environment: production
- dependents: 0 direct, 0 indirect
- engine: "mysql" -&gt; "postgres"

**Sensitive value changes** (`sensitive-value-changed`): a secret or credential changes; dependents must pick up the new value
- action: REPLACE (delete, create)
- environment: production
- dependents: 0 direct, 0 indirect
- paths: api\_token, password

</details>

<details><summary><code>aws_db_instance.exposed</code>: update, score 60/100</summary>

- why: 1 attribute(s) change: publicly\_accessible
- score factors: +60 critical finding (public-database)

**Database becomes publicly accessible** (`public-database`): publicly\_accessible turns on: the endpoint resolves to a public IP
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- publicly\_accessible: false -&gt; true

</details>

<details><summary><code>aws_db_instance.no_backups</code>: update, score 25/100</summary>

- why: 1 attribute(s) change: backup\_retention\_period
- score factors: +25 medium finding (backup-disabled)

**Backups disabled** (`backup-disabled`): backup\_retention\_period: removes the way back after data loss
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- backup\_retention\_period: 7 -&gt; 0

</details>

<details><summary><code>aws_db_instance.pending_az</code>: update, score 10/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +10 low finding (remove-redundancy)

**Redundancy may be disabled** (`remove-redundancy`): multi\_az is unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- multi\_az: true -&gt; (known after apply)

</details>

<details><summary><code>aws_db_instance.pending_backups</code>: update, score 25/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +25 medium finding (backup-disabled)

**Backups may be disabled** (`backup-disabled`): backup\_retention\_period unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- backup\_retention\_period: 7 -&gt; (known after apply)

</details>

<details><summary><code>aws_db_instance.single_az</code>: update, score 10/100</summary>

- why: 1 attribute(s) change: multi\_az
- score factors: +10 low finding (remove-redundancy)

**Redundancy disabled** (`remove-redundancy`): multi\_az turns off
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- multi\_az: true -&gt; false

</details>

<details><summary><code>aws_dynamodb_table.no_pitr</code>: update, score 25/100</summary>

- why: 1 attribute(s) change: point\_in\_time\_recovery\[0\].enabled
- score factors: +25 medium finding (backup-disabled)

**Backups disabled** (`backup-disabled`): point\_in\_time\_recovery\[0\].enabled: point-in-time recovery turns off
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- point\_in\_time\_recovery\[0\].enabled: true -&gt; false

</details>

<details><summary><code>aws_dynamodb_table.tainted</code>: replace, score 55/100</summary>

- why: the resource is tainted
- score factors: +40 high finding (stateful-data-loss); +15 replace: the old object is destroyed

**Data store replaced** (`stateful-data-loss`): aws\_dynamodb\_table holds data; Terraform plans a new one, existing data cannot be recovered
- action: REPLACE (delete, create)
- environment: not set
- dependents: 0 direct, 0 indirect

</details>

<details><summary><code>aws_ebs_volume.data</code>: replace, score 55/100</summary>

- why: size forces replacement
- score factors: +40 high finding (stateful-data-loss); +15 replace: the old object is destroyed

**Data store replaced** (`stateful-data-loss`): aws\_ebs\_volume holds data; size forces a new one, existing data cannot be recovered
- action: REPLACE (delete, create)
- environment: not set
- dependents: 0 direct, 0 indirect
- size: 100 -&gt; 50

</details>

<details><summary><code>aws_ebs_volume.plain</code>: update, score 50/100</summary>

- why: 2 attribute(s) change: a\_size, encrypted
- score factors: +40 high finding (encryption-disabled); +10 production

**Encryption disabled** (`encryption-disabled`): encrypted: data is no longer encrypted
- action: UPDATE
- environment: production
- dependents: 0 direct, 0 indirect
- encrypted: true -&gt; false

</details>

<details><summary><code>aws_ecs_service.shrink</code>: update, score 10/100</summary>

- why: 1 attribute(s) change: desired\_count
- score factors: +10 low finding (reduce-capacity)

**Capacity reduced** (`reduce-capacity`): desired\_count drops from 10 to 3, by 70% (threshold 30%)
- action: UPDATE
- environment: staging
- dependents: 0 direct, 0 indirect
- desired\_count: 10 -&gt; 3

</details>

<details><summary><code>aws_efs_file_system.pending</code>: update, score 25/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +25 medium finding (encryption-disabled)

**Encryption may be disabled** (`encryption-disabled`): encrypted unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- encrypted: true -&gt; (known after apply)

</details>

<details><summary><code>aws_eks_node_group.pending_subnets</code>: update, score 10/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +10 low finding (remove-redundancy)

**Redundancy may drop** (`remove-redundancy`): subnet\_ids spans 2 entries now and is unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- subnet\_ids: 2 -&gt; (known after apply)

</details>

<details><summary><code>aws_eks_node_group.unknown_then_drop</code>: update, score 10/100</summary>

- why: 1 attribute(s) change: subnet\_ids\[1\]
- why: 1 attribute(s) known only after apply
- score factors: +10 low finding (remove-redundancy)

**Redundancy removed** (`remove-redundancy`): subnet\_ids drops from 2 entries to 1
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- subnet\_ids: 2 -&gt; 1

</details>

<details><summary><code>aws_instance.novel</code>: replace, score 25/100</summary>

- why: replace\_because\_of\_a\_future\_terraform\_reason
- score factors: +10 low finding (replace-resource); +15 replace: the old object is destroyed

**Resource replaced** (`replace-resource`): Terraform plans replacement (replace\_because\_of\_a\_future\_terraform\_reason)
- action: REPLACE (delete, create)
- environment: not set
- dependents: 0 direct, 0 indirect
- order: destroy before create: unavailable until the new one is up

</details>

<details><summary><code>aws_instance.requested</code>: replace, score 15/100</summary>

- why: replacement was requested with -replace
- why: create\_before\_destroy: the new object exists before the old one goes
- score factors: +0 info finding (replace-resource); +15 replace: the old object is destroyed

**Resource replaced** (`replace-resource`): replacement requested (replace\_by\_request)
- action: REPLACE (create, delete)
- environment: not set
- dependents: 0 direct, 0 indirect
- order: create before destroy

</details>

<details><summary><code>aws_instance.unexplained</code>: replace, score 25/100</summary>

- score factors: +10 low finding (replace-resource); +15 replace: the old object is destroyed

**Resource replaced** (`replace-resource`): Terraform plans replacement (no reason given)
- action: REPLACE (delete, create)
- environment: not set
- dependents: 0 direct, 0 indirect
- order: destroy before create: unavailable until the new one is up

</details>

<details><summary><code>aws_lb.computed_subnets</code>: replace, score 25/100</summary>

- why: name forces replacement
- why: 2 attribute(s) known only after apply
- score factors: +10 low finding (replace-resource); +15 replace: the old object is destroyed

**Resource replaced** (`replace-resource`): name cannot be updated in place
- action: REPLACE (delete, create)
- environment: not set
- dependents: 0 direct, 0 indirect
- order: destroy before create: unavailable until the new one is up
- name: "old" -&gt; "new"

</details>

<details><summary><code>aws_rds_cluster.no_snapshot</code>: update, score 25/100</summary>

- why: 1 attribute(s) change: skip\_final\_snapshot
- score factors: +25 medium finding (backup-disabled)

**Backups disabled** (`backup-disabled`): skip\_final\_snapshot: a delete would take no final snapshot
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- skip\_final\_snapshot: false -&gt; true

</details>

<details><summary><code>aws_rds_cluster_instance.pending_exposure</code>: update, score 60/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +60 critical finding (public-database)

**Database may become public** (`public-database`): publicly\_accessible is unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- publicly\_accessible: false -&gt; (known after apply)

</details>

<details><summary><code>aws_s3_account_public_access_block.pending</code>: update, score 25/100</summary>

- why: 1 attribute(s) known only after apply
- score factors: +25 medium finding (s3-public-access-weakened)

**S3 public access block may weaken** (`s3-public-access-weakened`): 1 public access guard(s) unknown until apply
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- restrict\_public\_buckets: true -&gt; (known after apply)

</details>

<details><summary><code>aws_s3_bucket.archive</code>: delete, score 85/100</summary>

- why: the resource was removed from configuration
- score factors: +60 critical finding (stateful-data-loss); +15 delete: the old object is destroyed; +10 production

**Data store deleted** (`stateful-data-loss`): aws\_s3\_bucket holds data; it is removed, existing data cannot be recovered
- action: DELETE
- environment: production
- dependents: 0 direct, 0 indirect
- terraform reason: delete\_because\_no\_resource\_config

</details>

<details><summary><code>aws_s3_bucket.unexplained_delete</code>: delete, score 85/100</summary>

- score factors: +60 critical finding (stateful-data-loss); +15 delete: the old object is destroyed; +10 production

**Data store deleted** (`stateful-data-loss`): aws\_s3\_bucket holds data; it is removed, existing data cannot be recovered
- action: DELETE
- environment: production
- dependents: 0 direct, 0 indirect

</details>

<details><summary><code>aws_s3_bucket_public_access_block.flag_off</code>: update, score 25/100</summary>

- why: 1 attribute(s) change: block\_public\_acls
- score factors: +25 medium finding (s3-public-access-weakened)

**S3 public access block weakened** (`s3-public-access-weakened`): 1 public access guard(s) turn off
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- block\_public\_acls: true -&gt; false

</details>

<details><summary><code>aws_s3_bucket_public_access_block.removed</code>: delete, score 40/100</summary>

- score factors: +25 medium finding (s3-public-access-weakened); +15 delete: the old object is destroyed

**S3 public access block removed** (`s3-public-access-weakened`): deleting the block turns off 1 public access guard(s)
- action: DELETE
- environment: not set
- dependents: 0 direct, 0 indirect
- resource: aws\_s3\_bucket\_public\_access\_block
- block\_public\_acls: true -&gt; null

</details>

<details><summary><code>aws_security_group.mixed_sources</code>: update, score 60/100</summary>

- why: 4 attribute(s) change: ingress\[0\].from\_port, ingress\[0\].ipv6\_cidr\_blocks\[0\], ingress\[0\].protocol, ingress\[0\].to\_port
- why: 1 attribute(s) known only after apply
- score factors: +60 critical finding (security-group-wide-open)

**Ingress opened to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to ::/0
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 22-22 from ::/0

**Ingress may open to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to (known after apply)
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 22-22 from (known after apply)

</details>

<details><summary><code>aws_security_group.pending_cidr</code>: update, score 60/100</summary>

- why: 3 attribute(s) change: ingress\[0\].from\_port, ingress\[0\].protocol, ingress\[0\].to\_port
- why: 1 attribute(s) known only after apply
- score factors: +60 critical finding (security-group-wide-open)

**Ingress may open to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to (known after apply)
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 3389-3389 from (known after apply)

</details>

<details><summary><code>aws_security_group.web</code>: update, score 60/100</summary>

- why: 8 attribute(s) change: ingress\[0\].cidr\_blocks\[0\], ingress\[0\].from\_port, ingress\[0\].protocol, ingress\[0\].to\_port, ingress\[1\].from\_port and 3 more
- score factors: +60 critical finding (security-group-wide-open)

**Ingress opened to the internet** (`security-group-wide-open`): 2 ingress rule(s) newly open to 0.0.0.0/0, ::/0
- action: UPDATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 22-22 from 0.0.0.0/0
- ingress: tcp ports 8080-8080 from ::/0

</details>

<details><summary><code>aws_security_group_rule.everything</code>: create, score 60/100</summary>

- why: new resource
- score factors: +60 critical finding (security-group-wide-open)

**Ingress opened to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to 0.0.0.0/0
- action: CREATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: -1 ports all from 0.0.0.0/0

</details>

<details><summary><code>aws_security_group_rule.pending_port</code>: create, score 60/100</summary>

- why: new resource
- score factors: +60 critical finding (security-group-wide-open)

**Ingress may open to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to 0.0.0.0/0
- action: CREATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 22-? from 0.0.0.0/0

</details>

<details><summary><code>aws_security_group_rule.pending_protocol</code>: create, score 60/100</summary>

- why: new resource
- score factors: +60 critical finding (security-group-wide-open)

**Ingress may open to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to 0.0.0.0/0
- action: CREATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: ? ports 22-22 from 0.0.0.0/0

</details>

<details><summary><code>aws_vpc.main</code>: replace, score 40/100</summary>

- why: cidr\_block forces replacement
- score factors: +10 low finding (replace-resource); +15 replace: the old object is destroyed; +15 12 dependent resource(s)

**Resource replaced** (`replace-resource`): cidr\_block cannot be updated in place
- action: REPLACE (delete, create)
- environment: not set
- dependents: 12 direct, 0 indirect
- order: destroy before create: unavailable until the new one is up
- cidr\_block: "10.0.0.0/16" -&gt; "10.1.0.0/16"

</details>

<details><summary><code>aws_vpc_security_group_ingress_rule.postgres</code>: create, score 60/100</summary>

- why: new resource
- score factors: +60 critical finding (security-group-wide-open)

**Ingress opened to the internet** (`security-group-wide-open`): 1 ingress rule(s) newly open to 0.0.0.0/0
- action: CREATE
- environment: not set
- dependents: 0 direct, 0 indirect
- ingress: tcp ports 5432-5432 from 0.0.0.0/0

</details>

### Other changes

- update: `aws_autoscaling_group.pending_size`
- update: `aws_autoscaling_group.second_list`
- forget: `aws_instance.forgotten`
- update: `aws_lb.busy`
- update: `aws_lb.five`
- delete: `aws_s3_bucket.archive (deposed 0a1b2c3d)`
- create: `aws_security_group_rule.egress`
- create: `aws_subnet.part[0]`
- create: `aws_subnet.part[10]`
- create: `aws_subnet.part[11]`
- create: `aws_subnet.part[1]`
- create: `aws_subnet.part[2]`
- create: `aws_subnet.part[3]`
- create: `aws_subnet.part[4]`
- create: `aws_subnet.part[5]`
- create: `aws_subnet.part[6]`
- create: `aws_subnet.part[7]`
- create: `aws_subnet.part[8]`
- create: `aws_subnet.part[9]`
