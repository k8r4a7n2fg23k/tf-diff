"""Scenarios that need the whole plan: waves, owners, new keys, renames, fewer instances.

Numbers in the ids are the scenarios of docs/rules-spec.md, section 10.
"""

import pytest

from factories import Raw, evidence, plan_text, report, resource_change, verdicts
from tfdiff.analysis.situation import MAX_PAIRS, situations
from tfdiff.model.findings import Confidence, Severity
from tfdiff.terraform.parser import parse

SURE, CRITICAL = Confidence.HIGH, Severity.CRITICAL
WEB = {"ami": "ami-1", "instance_type": "t3.micro", "subnet_id": "subnet-1"}


def _resource(address: str, *references: str) -> Raw:
    kind, name = address.split(".")
    expressions = {
        f"ref{index}": {"references": [target]} for index, target in enumerate(references)
    }
    return {
        "address": address,
        "mode": "managed",
        "type": kind,
        "name": name,
        "expressions": expressions,
    }


def _configuration(*resources: Raw) -> Raw:
    return {"root_module": {"resources": list(resources)}}


def _delete(address: str, **before: object) -> Raw:
    return resource_change(address, actions=("delete",), before=before)


def _rebuild(address: str, actions: tuple[str, ...]) -> Raw:
    return resource_change(
        address,
        actions=actions,
        before={"cidr_block": "10.0.0.0/16"},
        after={"cidr_block": "10.1.0.0/16"},
        replace_paths=[["cidr_block"]],
    )


@pytest.mark.parametrize(
    ("force_destroy", "severity"),
    [(False, Severity.HIGH), (True, CRITICAL)],
    ids=["15", "15-forced"],
)
def test_a_bucket_deleted_with_its_settings_is_one_finding(
    force_destroy: bool, severity: Severity
) -> None:
    settings = (
        "aws_s3_bucket_versioning.logs",
        "aws_s3_bucket_public_access_block.logs",
        "aws_s3_bucket_policy.logs",
    )
    found = report(
        _delete("aws_s3_bucket.logs", bucket="logs", force_destroy=force_destroy),
        *(_delete(address, bucket="logs") for address in settings),
        configuration=_configuration(
            _resource("aws_s3_bucket.logs"),
            *(_resource(address, "aws_s3_bucket.logs.id") for address in settings),
        ),
    )
    assert verdicts(found) == [("stateful-data-loss", severity, SURE, "aws_s3_bucket.logs")]


def test_a_setting_removed_from_a_bucket_that_stays_is_reported() -> None:
    found = report(
        resource_change("aws_s3_bucket.logs", actions=("no-op",), before={}, after={}),
        _delete("aws_s3_bucket_versioning.logs", bucket="logs"),
        configuration=_configuration(
            _resource("aws_s3_bucket.logs"),
            _resource("aws_s3_bucket_versioning.logs", "aws_s3_bucket.logs.id"),
        ),
    )
    assert verdicts(found) == [
        ("backup-disabled", Severity.HIGH, SURE, "aws_s3_bucket_versioning.logs")
    ]


SUBNETS = tuple(f"aws_subnet.s{index}" for index in range(8))
NETWORK = _configuration(
    _resource("aws_vpc.main"), *(_resource(address, "aws_vpc.main.id") for address in SUBNETS)
)


@pytest.mark.parametrize(
    ("actions", "severity"),
    [(("delete", "create"), Severity.HIGH), (("create", "delete"), Severity.MEDIUM)],
    ids=["29", "29-create-first"],
)
def test_a_new_vpc_cidr_is_one_finding_on_the_root(
    actions: tuple[str, ...], severity: Severity
) -> None:
    found = report(
        _rebuild("aws_vpc.main", actions),
        *(_rebuild(address, actions) for address in SUBNETS),
        configuration=NETWORK,
    )
    assert verdicts(found) == [("wide-blast-radius", severity, SURE, "aws_vpc.main")]


def test_dependents_updated_in_place_are_not_rebuilt() -> None:
    # the subnets pick up the new VPC id without being replaced: no wave
    found = report(
        _rebuild("aws_vpc.main", ("delete", "create")),
        *(
            resource_change(address, before={"vpc_id": "vpc-1"}, after={"vpc_id": "vpc-2"})
            for address in SUBNETS
        ),
        configuration=NETWORK,
    )
    assert verdicts(found) == [("replace-resource", Severity.MEDIUM, SURE, "aws_vpc.main")]


def test_a_deleted_network_is_reported_on_its_root() -> None:
    found = report(
        _delete("aws_vpc.main", cidr_block="10.0.0.0/16"),
        *(_delete(address, cidr_block="10.0.0.0/24") for address in SUBNETS),
        configuration=NETWORK,
    )
    (finding,) = found.findings
    assert (finding.rule, finding.address) == ("destroy-production-resource", "aws_vpc.main")
    assert evidence(finding)["deleted with it"] == ", ".join(SUBNETS)


@pytest.mark.parametrize(
    ("environment", "expected"),
    [
        ("production", [("destroy-production-resource", Severity.HIGH, SURE, "aws_instance.w[1]")]),
        ("dev", []),
    ],
    ids=["13", "13-dev"],
)
def test_fewer_instances_is_one_finding(environment: str, expected: list[object]) -> None:
    found = report(
        resource_change("aws_instance.w[0]", actions=("no-op",), before=WEB, after=WEB),
        _delete("aws_instance.w[2]", **WEB),
        _delete("aws_instance.w[1]", **WEB),
        environment=environment,
    )
    assert verdicts(found) == expected
    if expected:
        assert found.findings[0].reason == "2 of 3 instances of aws_instance are deleted"


def test_a_new_instance_key_is_a_replacement() -> None:
    found = report(
        _delete('aws_instance.web["a"]', **WEB),
        resource_change('aws_instance.web["b"]', actions=("create",), after=WEB),
    )
    assert verdicts(found) == [("replace-resource", Severity.MEDIUM, SURE, 'aws_instance.web["a"]')]


SSH = {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"}


@pytest.mark.parametrize(
    ("after", "expected"),
    [
        (SSH, []),
        (
            {**SSH, "from_port": 3389, "to_port": 3389},
            [
                (
                    "security-group-wide-open",
                    CRITICAL,
                    SURE,
                    'aws_vpc_security_group_ingress_rule.web["b"]',
                )
            ],
        ),
    ],
    ids=["12", "12-new-port"],
)
def test_a_rule_under_a_new_key_is_judged_by_what_it_opens(
    after: dict[str, object], expected: list[object]
) -> None:
    found = report(
        _delete('aws_vpc_security_group_ingress_rule.web["a"]', **SSH),
        resource_change(
            'aws_vpc_security_group_ingress_rule.web["b"]', actions=("create",), after=after
        ),
    )
    assert verdicts(found) == expected


def test_a_rename_without_moved_is_a_delete_with_a_hint() -> None:
    # id and arn are computed: unknown on the create, they say nothing either way; private_ip
    # is unknown too and the old object never had it
    found = report(
        _delete("aws_instance.old", **WEB, id="i-1", arn="arn:aws:ec2:i-1"),
        resource_change(
            "aws_instance.new",
            actions=("create",),
            after=WEB,
            after_unknown={"id": True, "arn": True, "private_ip": True},
        ),
    )
    (finding,) = found.findings
    assert (finding.rule, finding.severity) == ("destroy-production-resource", Severity.HIGH)
    assert evidence(finding)["moved"] == (
        "if aws_instance.old became aws_instance.new, add moved { from = aws_instance.old, "
        "to = aws_instance.new }"
    )


def test_a_renamed_database_still_loses_its_data() -> None:
    db = {"engine": "postgres", "identifier": "orders", "skip_final_snapshot": True}
    found = report(
        _delete("aws_db_instance.old", **db),
        resource_change("module.db.aws_db_instance.main", actions=("create",), after=db),
    )
    (finding,) = found.findings
    assert (finding.rule, finding.severity) == ("stateful-data-loss", CRITICAL)
    assert "moved" in evidence(finding)


@pytest.mark.parametrize(
    ("kept", "is_hinted"),
    # 9 of 10 known values repeated is a rename, 8 of 10 is another object
    [(9, True), (8, False)],
)
def test_a_rename_repeats_nine_tenths_of_the_values(kept: int, is_hinted: bool) -> None:
    old = {f"a{index}": index for index in range(10)}
    new = {key: (value if int(key[1:]) < kept else -1) for key, value in old.items()}
    found = report(
        _delete("aws_instance.old", **old),
        resource_change("aws_instance.new", actions=("create",), after=new),
    )
    (finding,) = found.findings
    assert ("moved" in evidence(finding)) is is_hinted


@pytest.mark.parametrize(
    ("old", "new", "unknown", "is_hinted"),
    [
        # 10 values, 2 computed: 7 of the 8 left is under nine tenths
        (
            {f"a{index}": index for index in range(10)},
            {"a2": -1, **{f"a{index}": index for index in range(3, 10)}},
            {"a0": True, "a1": True},
            False,
        ),
        # one known value, and it repeats
        ({"name": "orders"}, {"name": "orders"}, {"id": True}, True),
    ],
    ids=["computed-values-do-not-count", "a-single-value"],
)
def test_the_share_counts_only_values_the_new_object_knows(
    old: dict[str, object], new: dict[str, object], unknown: dict[str, bool], is_hinted: bool
) -> None:
    found = report(
        _delete("aws_instance.old", **old),
        resource_change("aws_instance.new", actions=("create",), after=new, after_unknown=unknown),
    )
    (finding,) = found.findings
    assert ("moved" in evidence(finding)) is is_hinted


def test_a_rename_needs_one_lookalike() -> None:
    # two creates match the deleted object: which one it became is a guess
    found = report(
        _delete("aws_instance.old", **WEB),
        resource_change("aws_instance.a", actions=("create",), after=WEB),
        resource_change("aws_instance.b", actions=("create",), after=WEB),
    )
    (finding,) = found.findings
    assert "moved" not in evidence(finding)


def test_a_replaced_database_is_only_data_loss() -> None:
    # 23: no replace-resource next to it
    found = report(
        resource_change(
            "aws_db_instance.main",
            actions=("delete", "create"),
            before={"identifier": "a", "skip_final_snapshot": True},
            after={"identifier": "b", "skip_final_snapshot": True},
            replace_paths=[["identifier"]],
        )
    )
    assert verdicts(found) == [("stateful-data-loss", CRITICAL, SURE, "aws_db_instance.main")]


def test_the_leftover_of_create_before_destroy_is_part_of_the_replacement() -> None:
    # 32: the deposed object is the old one, its removal is the replacement's
    found = report(
        resource_change(
            "aws_instance.web",
            actions=("create", "delete"),
            before=WEB,
            after={**WEB, "ami": "ami-2"},
            replace_paths=[["ami"]],
        ),
        resource_change("aws_instance.web", actions=("delete",), before=WEB, deposed="0a1b"),
    )
    assert verdicts(found) == [("replace-resource", Severity.LOW, SURE, "aws_instance.web")]


def test_a_deleted_default_route_is_an_outage() -> None:
    # 59: a route is not in the catalog's settings, it carries traffic
    found = report(_delete("aws_route.default", destination_cidr_block="0.0.0.0/0"))
    assert verdicts(found) == [
        ("destroy-production-resource", Severity.HIGH, SURE, "aws_route.default")
    ]


def test_a_stack_destroyed_whole_is_one_finding_per_store_and_root() -> None:
    # 14: settings and members go into the evidence of what they belong to
    found = report(
        _delete("aws_vpc.main", cidr_block="10.0.0.0/16"),
        *(_delete(address, cidr_block="10.0.0.0/24") for address in SUBNETS),
        _delete("aws_db_instance.orders", skip_final_snapshot=True),
        _delete("aws_s3_bucket.logs", force_destroy=True),
        _delete("aws_s3_bucket_versioning.logs", bucket="logs"),
        configuration=_configuration(
            *(_resource(address, "aws_vpc.main.id") for address in SUBNETS),
            _resource("aws_vpc.main"),
            _resource("aws_db_instance.orders", "aws_subnet.s0.id"),
            _resource("aws_s3_bucket.logs"),
            _resource("aws_s3_bucket_versioning.logs", "aws_s3_bucket.logs.id"),
        ),
    )
    assert verdicts(found) == [
        ("stateful-data-loss", CRITICAL, SURE, "aws_db_instance.orders"),
        ("stateful-data-loss", CRITICAL, SURE, "aws_s3_bucket.logs"),
        ("destroy-production-resource", Severity.HIGH, SURE, "aws_vpc.main"),
    ]


@pytest.mark.parametrize(
    ("gone", "expected"),
    [
        # what the alarm watched goes too: part of that removal
        (
            ("aws_cloudwatch_metric_alarm.cpu", "aws_autoscaling_group.web", "aws_sns_topic.ops"),
            ["aws_autoscaling_group.web", "aws_sns_topic.ops"],
        ),
        # only its topic goes, the group stays unwatched
        (
            ("aws_cloudwatch_metric_alarm.cpu", "aws_sns_topic.ops"),
            ["aws_cloudwatch_metric_alarm.cpu", "aws_sns_topic.ops"],
        ),
    ],
    ids=["with-its-target", "target-stays"],
)
def test_an_alarm_counts_as_gone_only_with_everything_it_points_at(
    gone: tuple[str, ...], expected: list[str]
) -> None:
    every = ("aws_autoscaling_group.web", "aws_sns_topic.ops", "aws_cloudwatch_metric_alarm.cpu")
    found = report(
        *(
            _delete(address, name="x")
            if address in gone
            else resource_change(address, actions=("no-op",), before={}, after={})
            for address in every
        ),
        configuration=_configuration(
            _resource("aws_autoscaling_group.web"),
            _resource("aws_sns_topic.ops"),
            _resource(
                "aws_cloudwatch_metric_alarm.cpu",
                "aws_autoscaling_group.web.name",
                "aws_sns_topic.ops.arn",
            ),
        ),
    )
    assert sorted(finding.address for finding in found.findings) == expected


def test_a_dropped_replica_is_a_lost_resource() -> None:
    found = report(_delete("aws_db_instance.replica", replicate_source_db="main"))
    assert verdicts(found) == [
        ("destroy-production-resource", Severity.HIGH, SURE, "aws_db_instance.replica")
    ]


def test_a_leftover_does_not_count_as_one_more_instance() -> None:
    found = report(
        resource_change(
            "aws_instance.w[0]",
            actions=("create", "delete"),
            before=WEB,
            after={**WEB, "ami": "ami-2"},
            replace_paths=[["ami"]],
        ),
        resource_change("aws_instance.w[0]", actions=("delete",), before=WEB, deposed="0a1b"),
        _delete("aws_instance.w[1]", **WEB),
    )
    assert [finding.reason for finding in found.findings] == [
        "1 of 2 instances of aws_instance are deleted",
        "ami cannot be updated in place",
    ]


def test_new_keys_pair_with_old_ones_in_key_order() -> None:
    # the plan lists d before c, the pairs still go a with c and b with d
    found = report(
        _delete('aws_instance.web["a"]', ami="a"),
        _delete('aws_instance.web["b"]', ami="b"),
        resource_change('aws_instance.web["d"]', actions=("create",), after={"ami": "d"}),
        resource_change('aws_instance.web["c"]', actions=("create",), after={"ami": "c"}),
    )
    assert [finding.reason for finding in found.findings] == [
        'recreated as aws_instance.web["c"]: the instance key changed',
        'recreated as aws_instance.web["d"]: the instance key changed',
    ]


def _hinted(*changes: Raw) -> list[str]:
    return [
        finding.address for finding in report(*changes).findings if "moved" in evidence(finding)
    ]


def test_an_update_is_not_where_a_deleted_object_went() -> None:
    assert _hinted(
        _delete("aws_instance.old", **WEB),
        resource_change("aws_instance.new", actions=("create",), after=WEB),
        resource_change("aws_instance.other", before=WEB, after={**WEB, "tags": {"a": "b"}}),
    ) == ["aws_instance.old"]


def test_two_deletes_like_one_create_are_a_guess() -> None:
    assert (
        _hinted(
            _delete("aws_instance.a", **WEB),
            _delete("aws_instance.b", **WEB),
            resource_change("aws_instance.new", actions=("create",), after=WEB),
        )
        == []
    )


def test_a_delete_with_nothing_known_does_not_stop_the_search() -> None:
    assert _hinted(
        _delete("aws_instance.blank"),
        _delete("aws_instance.old", **WEB),
        resource_change("aws_instance.new", actions=("create",), after=WEB),
    ) == ["aws_instance.old"]


def test_the_rename_search_stops_only_past_its_cap() -> None:
    # 100 deletes x 100 creates is exactly the cap: still searched
    side = 100
    assert side * side == MAX_PAIRS
    deletes = [
        _delete(f"aws_instance.old{index:03}", ami=f"a{index}", n=index) for index in range(side)
    ]
    creates = [
        resource_change(
            f"aws_instance.new{index:03}",
            actions=("create",),
            after={"ami": "a0" if index == 0 else f"b{index}", "n": index},
        )
        for index in range(side)
    ]
    assert _hinted(*deletes, *creates) == ["aws_instance.old000"]


def test_a_wave_takes_every_member_once() -> None:
    # vpc -> two subnets -> an instance in both -> its elastic IP: the instance is reached twice
    members = ("aws_subnet.a", "aws_subnet.b", "aws_instance.c", "aws_eip.d")
    plan = plan_text(
        *(_rebuild(address, ("delete", "create")) for address in ("aws_vpc.main", *members)),
        configuration=_configuration(
            _resource("aws_vpc.main"),
            _resource("aws_subnet.a", "aws_vpc.main.id"),
            _resource("aws_subnet.b", "aws_vpc.main.id"),
            _resource("aws_instance.c", "aws_subnet.a.id", "aws_subnet.b.id"),
            _resource("aws_eip.d", "aws_instance.c.id"),
        ),
    )
    parsed = parse(plan)
    found = {
        change.address: situation
        for change, situation in zip(parsed.changes, situations(parsed), strict=True)
    }
    assert found["aws_vpc.main"].wave == tuple(sorted(members))
    assert [found[address].is_carried for address in members] == [True] * len(members)


def test_an_address_gone_whole_does_not_hide_one_that_shrinks() -> None:
    found = report(
        _delete("aws_instance.a[0]", **WEB),
        resource_change("aws_instance.w[0]", actions=("no-op",), before=WEB, after=WEB),
        _delete("aws_instance.w[1]", **WEB),
    )
    assert [finding.reason for finding in found.findings] == [
        "aws_instance is deleted in a production environment",
        "1 of 2 instances of aws_instance are deleted",
    ]
