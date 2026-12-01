"""AWS types tf-diff knows. Data only: adding a type is adding a line, rules stay as they are.

Started from the 296 types the 30 most used terraform-aws-modules declare; the guards and
switches were checked against the provider schema, the AWS API docs and LocalStack.
"""

from tfdiff.model.values import Path
from tfdiff.rules.catalog import (
    BACKUP,
    ENCRYPTION,
    LOGGING,
    Capacity,
    Check,
    Entry,
    Guard,
    Impact,
    Keeper,
    Role,
    Switch,
    Test,
)

ON = Check(Test.TRUE)
OFF = Check(Test.FALSE)

# guards, read from the state the provider deletes with
_PROTECTED = Keeper(("deletion_protection",), Guard.REFUSE, ON, "the provider refuses to delete it")
_PROTECTED_ENABLED = Keeper(
    ("deletion_protection_enabled",),
    Guard.REFUSE,
    ON,
    "the provider refuses to delete it",
)
# without final_snapshot_identifier the provider fails the delete instead of snapshotting
_FINAL_SNAPSHOT = Keeper(
    ("skip_final_snapshot",),
    Guard.SNAPSHOT,
    OFF,
    "a final snapshot is taken first, or the delete fails without final_snapshot_identifier",
)
_NAMED_SNAPSHOT = Keeper(
    ("final_snapshot_identifier",),
    Guard.SNAPSHOT,
    Check(Test.SET),
    "a final snapshot is taken first",
)


def _refuse_unless_forced(name: str, holds: str) -> Keeper:
    return Keeper(
        (name,),
        Guard.REFUSE,
        OFF,
        f"the provider refuses to delete it while it holds {holds}",
    )


# switches: a protection on before and off after
def _retention(path: Path) -> Switch:
    return Switch(
        BACKUP,
        path,
        Impact.PROTECTION,
        Check(Test.POSITIVE),
        Check(Test.ZERO),
        "removes the way back after data loss",
    )


_SKIP_SNAPSHOT = Switch(
    BACKUP,
    ("skip_final_snapshot",),
    Impact.PROTECTION,
    OFF,
    ON,
    "a delete would take no final snapshot",
)


def _unencrypted(path: Path) -> Switch:
    return Switch(ENCRYPTION, path, Impact.UNENCRYPTED, ON, OFF, "data is no longer encrypted")


_RDS = (
    _retention(("backup_retention_period",)),
    _SKIP_SNAPSHOT,
    _unencrypted(("storage_encrypted",)),
)

DATA = Role.DATA

CATALOG: dict[str, Entry] = {
    # databases
    "aws_db_instance": Entry(
        DATA,
        keepers=(_FINAL_SNAPSHOT, _PROTECTED),
        copy_when=(("replicate_source_db",), Check(Test.SET)),
        switches=_RDS,
        redundancy=(("multi_az",),),
        public=("publicly_accessible",),
    ),
    "aws_rds_cluster": Entry(
        DATA,
        keepers=(_FINAL_SNAPSHOT, _PROTECTED),
        copy_when=(("replication_source_identifier",), Check(Test.SET)),
        switches=_RDS,
        # multi-AZ DB clusters only; Aurora sets it per instance
        public=("publicly_accessible",),
    ),
    "aws_docdb_cluster": Entry(DATA, keepers=(_FINAL_SNAPSHOT, _PROTECTED), switches=_RDS),
    "aws_neptune_cluster": Entry(DATA, keepers=(_FINAL_SNAPSHOT, _PROTECTED), switches=_RDS),
    "aws_rds_cluster_instance": Entry(Role.COPY, public=("publicly_accessible",)),
    "aws_redshift_cluster": Entry(
        DATA,
        keepers=(_FINAL_SNAPSHOT,),
        switches=(
            _retention(("automated_snapshot_retention_period",)),
            _SKIP_SNAPSHOT,
            _unencrypted(("encrypted",)),
        ),
        capacity=(Capacity(("number_of_nodes",)),),
        public=("publicly_accessible",),
    ),
    "aws_dsql_cluster": Entry(DATA, keepers=(_PROTECTED_ENABLED,)),
    "aws_dynamodb_table": Entry(
        DATA,
        keepers=(_PROTECTED_ENABLED,),
        switches=(
            Switch(
                BACKUP,
                ("point_in_time_recovery", 0, "enabled"),
                Impact.PROTECTION,
                ON,
                OFF,
                "point-in-time recovery turns off",
            ),
            # DynamoDB always encrypts at rest; off means an AWS owned key instead of KMS
            Switch(
                ENCRYPTION,
                ("server_side_encryption", 0, "enabled"),
                Impact.PROVIDER_KEY,
                ON,
                OFF,
                "the table moves to an AWS owned key: no key policy, no key audit trail",
            ),
        ),
    ),
    # caches and search
    "aws_elasticache_cluster": Entry(
        DATA,
        keepers=(_NAMED_SNAPSHOT,),
        copy_when=(("engine",), Check(Test.EQUALS, "memcached")),
        switches=(
            _retention(("snapshot_retention_limit",)),
            _unencrypted(("transit_encryption_enabled",)),
        ),
        capacity=(Capacity(("num_cache_nodes",)),),
    ),
    "aws_elasticache_replication_group": Entry(
        DATA,
        keepers=(_NAMED_SNAPSHOT,),
        switches=(
            _retention(("snapshot_retention_limit",)),
            _unencrypted(("at_rest_encryption_enabled",)),
            _unencrypted(("transit_encryption_enabled",)),
        ),
        capacity=(
            Capacity(("num_cache_clusters",)),
            Capacity(("num_node_groups",)),
            Capacity(("replicas_per_node_group",)),
        ),
        redundancy=(("automatic_failover_enabled",), ("multi_az_enabled",)),
    ),
    "aws_elasticache_serverless_cache": Entry(
        DATA,
        copy_when=(("engine",), Check(Test.EQUALS, "memcached")),
        switches=(_retention(("snapshot_retention_limit",)),),
    ),
    "aws_elasticache_global_replication_group": Entry(DATA),
    "aws_opensearch_domain": Entry(
        DATA,
        switches=(
            _unencrypted(("encrypt_at_rest", 0, "enabled")),
            _unencrypted(("node_to_node_encryption", 0, "enabled")),
        ),
        capacity=(Capacity(("cluster_config", 0, "instance_count")),),
        redundancy=(("cluster_config", 0, "zone_awareness_enabled"),),
    ),
    "aws_opensearchserverless_collection": Entry(DATA),
    # storage
    "aws_s3_bucket": Entry(DATA, keepers=(_refuse_unless_forced("force_destroy", "objects"),)),
    "aws_s3_directory_bucket": Entry(
        DATA, keepers=(_refuse_unless_forced("force_destroy", "objects"),)
    ),
    "aws_s3tables_table_bucket": Entry(DATA),
    "aws_s3tables_table": Entry(DATA),
    "aws_s3vectors_vector_bucket": Entry(DATA),
    "aws_s3vectors_index": Entry(DATA),
    "aws_s3files_file_system": Entry(DATA),
    "aws_ebs_volume": Entry(
        DATA,
        keepers=(
            Keeper(
                ("final_snapshot",),
                Guard.SNAPSHOT,
                ON,
                "a final snapshot is taken first",
            ),
        ),
        switches=(_unencrypted(("encrypted",)),),
    ),
    "aws_efs_file_system": Entry(DATA, switches=(_unencrypted(("encrypted",)),)),
    "aws_ecr_repository": Entry(DATA, keepers=(_refuse_unless_forced("force_delete", "images"),)),
    "aws_ecrpublic_repository": Entry(
        DATA, keepers=(_refuse_unless_forced("force_destroy", "images"),)
    ),
    "aws_backup_vault": Entry(
        DATA, keepers=(_refuse_unless_forced("force_destroy", "recovery points"),)
    ),
    # streams
    "aws_kinesis_stream": Entry(
        DATA,
        switches=(
            Switch(
                ENCRYPTION,
                ("encryption_type",),
                Impact.UNENCRYPTED,
                Check(Test.EQUALS, "KMS"),
                Check(Test.EQUALS, "NONE"),
                "records are no longer encrypted",
            ),
        ),
    ),
    "aws_msk_cluster": Entry(DATA, capacity=(Capacity(("number_of_broker_nodes",)),)),
    "aws_msk_serverless_cluster": Entry(DATA),
    # keys and secrets: they stop working at once and are restorable for a while
    "aws_kms_key": Entry(
        DATA,
        keepers=(
            Keeper(
                ("deletion_window_in_days",),
                Guard.WINDOW,
                # AWS waits 7 to 30 days, 30 when unset: a key is never deleted at once
                Check(Test.POSITIVE, absent=True),
                "unusable at once, restorable until the waiting period ends; then everything "
                "encrypted with it is unreadable",
            ),
        ),
        switches=(
            Switch(
                ENCRYPTION,
                ("is_enabled",),
                Impact.OUTAGE,
                ON,
                OFF,
                "everything encrypted with it becomes unreadable until it is enabled again",
            ),
        ),
    ),
    "aws_kms_external_key": Entry(
        DATA,
        keepers=(
            Keeper(
                ("deletion_window_in_days",),
                Guard.WINDOW,
                # AWS waits 7 to 30 days, 30 when unset: a key is never deleted at once
                Check(Test.POSITIVE, absent=True),
                "unusable at once, restorable until the waiting period ends",
            ),
        ),
    ),
    "aws_kms_replica_key": Entry(Role.COPY),
    "aws_kms_replica_external_key": Entry(Role.COPY),
    "aws_secretsmanager_secret": Entry(
        DATA,
        keepers=(
            Keeper(
                ("recovery_window_in_days",),
                Guard.WINDOW,
                Check(Test.POSITIVE),
                "unreadable at once, restorable with RestoreSecret until the recovery window ends",
            ),
        ),
    ),
    # operational records
    "aws_cloudwatch_log_group": Entry(
        Role.RECORDS,
        keepers=(
            Keeper(
                ("skip_destroy",),
                Guard.RETAIN,
                ON,
                "the provider leaves it in place",
            ),
            _PROTECTED_ENABLED,
        ),
    ),
    "aws_cloudwatch_log_stream": Entry(Role.RECORDS),
    "aws_cloudwatch_event_archive": Entry(Role.RECORDS),
    "aws_sqs_queue": Entry(
        Role.RECORDS,
        switches=(_unencrypted(("sqs_managed_sse_enabled",)),),
    ),
    # protections of a resource that stays
    "aws_s3_bucket_versioning": Entry(
        Role.SAFEGUARD,
        owner="aws_s3_bucket",
        removal=(BACKUP, Impact.PROTECTION),
        switches=(
            Switch(
                BACKUP,
                ("versioning_configuration", 0, "status"),
                Impact.PROTECTION,
                Check(Test.EQUALS, "Enabled"),
                Check(Test.EQUALS, "Suspended"),
                "overwritten and deleted objects can no longer be restored",
            ),
        ),
    ),
    "aws_s3_bucket_object_lock_configuration": Entry(
        Role.SAFEGUARD, owner="aws_s3_bucket", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_s3_bucket_replication_configuration": Entry(
        Role.SAFEGUARD, owner="aws_s3_bucket", removal=(BACKUP, Impact.PROTECTION)
    ),
    # S3 falls back to SSE-S3: still encrypted, with an AWS managed key
    "aws_s3_bucket_server_side_encryption_configuration": Entry(
        Role.SAFEGUARD, owner="aws_s3_bucket", removal=(ENCRYPTION, Impact.PROVIDER_KEY)
    ),
    "aws_s3_bucket_logging": Entry(
        Role.SAFEGUARD, owner="aws_s3_bucket", removal=(LOGGING, Impact.VISIBILITY)
    ),
    # judged by s3-public-access-weakened, which knows which guards were on
    "aws_s3_bucket_public_access_block": Entry(Role.SAFEGUARD, owner="aws_s3_bucket"),
    "aws_s3_account_public_access_block": Entry(Role.SAFEGUARD),
    "aws_efs_backup_policy": Entry(
        Role.SAFEGUARD,
        owner="aws_efs_file_system",
        removal=(BACKUP, Impact.PROTECTION),
        switches=(
            Switch(
                BACKUP,
                ("backup_policy", 0, "status"),
                Impact.PROTECTION,
                Check(Test.EQUALS, "ENABLED"),
                Check(Test.EQUALS, "DISABLED"),
                "automatic backups stop",
            ),
        ),
    ),
    "aws_efs_replication_configuration": Entry(
        Role.SAFEGUARD, owner="aws_efs_file_system", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_db_instance_automated_backups_replication": Entry(
        Role.SAFEGUARD, owner="aws_db_instance", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_redshift_snapshot_copy": Entry(
        Role.SAFEGUARD, owner="aws_redshift_cluster", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_redshift_snapshot_schedule_association": Entry(
        Role.SAFEGUARD, owner="aws_redshift_cluster", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_backup_plan": Entry(Role.SAFEGUARD, removal=(BACKUP, Impact.PROTECTION)),
    "aws_backup_selection": Entry(
        Role.SAFEGUARD, owner="aws_backup_plan", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_backup_vault_lock_configuration": Entry(
        Role.SAFEGUARD, owner="aws_backup_vault", removal=(BACKUP, Impact.PROTECTION)
    ),
    "aws_flow_log": Entry(Role.SAFEGUARD, removal=(LOGGING, Impact.VISIBILITY)),
    "aws_redshift_logging": Entry(
        Role.SAFEGUARD, owner="aws_redshift_cluster", removal=(LOGGING, Impact.VISIBILITY)
    ),
    "aws_cloudwatch_metric_alarm": Entry(Role.SAFEGUARD, removal=(LOGGING, Impact.VISIBILITY)),
    "aws_cloudwatch_composite_alarm": Entry(Role.SAFEGUARD, removal=(LOGGING, Impact.VISIBILITY)),
    # capacity and spread of stateless compute
    "aws_autoscaling_group": Entry(
        Role.PRIMARY,
        capacity=(Capacity(("desired_capacity",), ceiling=("max_size",)),),
        spread=(("vpc_zone_identifier",), ("availability_zones",)),
    ),
    "aws_ecs_service": Entry(Role.PRIMARY, capacity=(Capacity(("desired_count",)),)),
    "aws_eks_node_group": Entry(
        Role.PRIMARY,
        capacity=(
            Capacity(
                ("scaling_config", 0, "desired_size"), ceiling=("scaling_config", 0, "max_size")
            ),
        ),
        spread=(("subnet_ids",),),
    ),
    "aws_lb": Entry(Role.PRIMARY, spread=(("subnets",),)),
}

# settings of another resource: a policy, an attachment, a rule, a subscription. Deleting one
# changes its owner, whose own rules judge that; it is not a resource destroyed
CONFIG_TYPES = frozenset(
    {
        "aws_acm_certificate_validation",
        "aws_api_gateway_base_path_mapping",
        "aws_api_gateway_deployment",
        "aws_api_gateway_integration",
        "aws_api_gateway_integration_response",
        "aws_api_gateway_method",
        "aws_api_gateway_method_response",
        "aws_api_gateway_method_settings",
        "aws_api_gateway_resource",
        "aws_apigatewayv2_api_mapping",
        "aws_apigatewayv2_authorizer",
        "aws_apigatewayv2_deployment",
        "aws_apigatewayv2_integration",
        "aws_apigatewayv2_integration_response",
        "aws_apigatewayv2_route",
        "aws_apigatewayv2_route_response",
        "aws_appautoscaling_policy",
        "aws_appautoscaling_scheduled_action",
        "aws_appautoscaling_target",
        "aws_autoscaling_attachment",
        "aws_autoscaling_lifecycle_hook",
        "aws_autoscaling_notification",
        "aws_autoscaling_policy",
        "aws_autoscaling_schedule",
        "aws_autoscaling_traffic_source_attachment",
        "aws_cloudfront_cache_policy",
        "aws_cloudfront_monitoring_subscription",
        "aws_cloudfront_origin_request_policy",
        "aws_cloudfront_response_headers_policy",
        "aws_cloudwatch_dashboard",
        "aws_cloudwatch_event_permission",
        "aws_cloudwatch_event_target",
        "aws_cloudwatch_log_account_policy",
        "aws_cloudwatch_log_data_protection_policy",
        "aws_cloudwatch_log_metric_filter",
        "aws_cloudwatch_log_resource_policy",
        "aws_cloudwatch_log_subscription_filter",
        "aws_cloudwatch_query_definition",
        "aws_db_instance_role_association",
        "aws_dsql_cluster_policy",
        "aws_dynamodb_resource_policy",
        "aws_ec2_tag",
        "aws_ecr_lifecycle_policy",
        "aws_ecr_pull_through_cache_rule",
        "aws_ecr_registry_policy",
        "aws_ecr_registry_scanning_configuration",
        "aws_ecr_replication_configuration",
        "aws_ecr_repository_policy",
        "aws_ecrpublic_repository_policy",
        "aws_ecs_cluster_capacity_providers",
        "aws_efs_file_system_policy",
        "aws_eks_access_entry",
        "aws_eks_access_policy_association",
        "aws_eks_identity_provider_config",
        "aws_eks_pod_identity_association",
        "aws_elasticache_user",
        "aws_elasticache_user_group_association",
        "aws_iam_group_membership",
        "aws_iam_group_policy",
        "aws_iam_group_policy_attachment",
        "aws_iam_policy_attachment",
        "aws_iam_role_policy",
        "aws_iam_role_policy_attachment",
        "aws_iam_user_group_membership",
        "aws_iam_user_login_profile",
        "aws_iam_user_policy",
        "aws_iam_user_policy_attachment",
        "aws_iam_user_ssh_key",
        "aws_lambda_function_event_invoke_config",
        "aws_lambda_function_recursion_config",
        "aws_lambda_layer_version_permission",
        "aws_lambda_permission",
        "aws_lambda_provisioned_concurrency_config",
        "aws_lb_listener_certificate",
        "aws_lb_target_group_attachment",
        "aws_msk_cluster_policy",
        "aws_msk_configuration",
        "aws_msk_scram_secret_association",
        "aws_mskconnect_worker_configuration",
        "aws_network_interface_attachment",
        "aws_opensearch_domain_policy",
        "aws_opensearch_domain_saml_options",
        "aws_opensearch_package_association",
        "aws_opensearchserverless_access_policy",
        "aws_opensearchserverless_lifecycle_policy",
        "aws_opensearchserverless_security_policy",
        "aws_ram_resource_association",
        "aws_rds_cluster_role_association",
        "aws_redshift_cluster_iam_roles",
        "aws_redshift_scheduled_action",
        "aws_redshift_usage_limit",
        "aws_route53_resolver_firewall_rule",
        "aws_route53_resolver_rule_association",
        "aws_route_table_association",
        "aws_s3_bucket_accelerate_configuration",
        "aws_s3_bucket_acl",
        "aws_s3_bucket_analytics_configuration",
        "aws_s3_bucket_cors_configuration",
        "aws_s3_bucket_intelligent_tiering_configuration",
        "aws_s3_bucket_inventory",
        "aws_s3_bucket_lifecycle_configuration",
        "aws_s3_bucket_metadata_configuration",
        "aws_s3_bucket_metric",
        "aws_s3_bucket_notification",
        "aws_s3_bucket_ownership_controls",
        "aws_s3_bucket_policy",
        "aws_s3_bucket_request_payment_configuration",
        "aws_s3_bucket_website_configuration",
        "aws_s3_object",
        "aws_s3files_file_system_policy",
        "aws_s3files_mount_target",
        "aws_s3files_synchronization_configuration",
        "aws_s3tables_table_bucket_policy",
        "aws_s3tables_table_policy",
        "aws_s3vectors_vector_bucket_policy",
        "aws_secretsmanager_secret_policy",
        "aws_secretsmanager_secret_rotation",
        "aws_secretsmanager_secret_version",
        "aws_security_group_rule",
        "aws_sns_topic_data_protection_policy",
        "aws_sns_topic_policy",
        "aws_sns_topic_subscription",
        "aws_sqs_queue_policy",
        "aws_sqs_queue_redrive_allow_policy",
        "aws_sqs_queue_redrive_policy",
        "aws_vpc_dhcp_options_association",
        "aws_vpc_ipv4_cidr_block_association",
        "aws_vpc_security_group_egress_rule",
        "aws_vpc_security_group_ingress_rule",
        "aws_vpc_security_group_rules_exclusive",
        "aws_vpc_security_group_vpc_association",
        "aws_vpn_gateway_attachment",
        "aws_vpn_gateway_route_propagation",
    }
)
