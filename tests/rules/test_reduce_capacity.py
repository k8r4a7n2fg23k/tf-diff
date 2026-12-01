import pytest

from factories import context, evidence, resource_change
from tfdiff.model.findings import Confidence, Severity
from tfdiff.model.settings import Settings
from tfdiff.rules.generic.capacity import REDUCE, reduce


def _service(before: object, after: object, unknown: bool = False) -> dict[str, object]:
    return resource_change(
        "module.api.aws_ecs_service.api",
        before={"desired_count": before},
        after={} if unknown else {"desired_count": after},
        after_unknown={"desired_count": True} if unknown else {},
    )


@pytest.mark.parametrize(
    ("before", "after", "fires"),
    [
        (6, 2, True),
        (10, 7, True),
        (10, 8, False),
        ("10", 7, True),
        (10, "10", False),
        (2, 5, False),
        (0, 0, False),
        (0, 2, False),
        (1, 0, True),
        (1000, 701, False),
        (None, 3, False),
    ],
    ids=[
        "66pct",
        "30pct-boundary",
        "20pct",
        "string-before",
        "type-noise",
        "increase",
        "zero",
        "from-zero",
        "one-to-zero",
        "just-under-threshold",
        "added",
    ],
)
def test_capacity_drop_against_default_threshold(
    before: object, after: object, fires: bool
) -> None:
    found = list(reduce(context(_service(before, after), environment="production")))
    assert [(finding.rule, finding.severity) for finding in found] == (
        [(REDUCE, Severity.HIGH)] if fires else []
    )


@pytest.mark.parametrize(
    ("before", "after", "threshold"), [(100, 43, 57), (100, 71, 29), (50, 21, 58)]
)
def test_drop_exactly_at_threshold_fires(before: int, after: int, threshold: int) -> None:
    settings = Settings(thresholds={REDUCE: threshold})
    (found,) = reduce(context(_service(before, after), settings=settings))
    assert found.reason.endswith(f"(threshold {threshold}%)")
    stricter = Settings(thresholds={REDUCE: threshold + 1})
    assert list(reduce(context(_service(before, after), settings=stricter))) == []


@pytest.mark.parametrize(("before", "expected"), [(4, [Confidence.LOW]), (0, [])], ids=["4", "0"])
def test_unknown_capacity_is_low_confidence(before: int, expected: list[Confidence]) -> None:
    # nothing to lose from zero, whatever it becomes
    found = list(reduce(context(_service(before, None, unknown=True))))
    assert [finding.confidence for finding in found] == expected
    assert all("desired_count is unknown" in finding.reason for finding in found)


def test_capacity_too_large_for_a_float_is_skipped() -> None:
    # json holds integers of any size; float() of 400 digits overflows
    assert list(reduce(context(_service(10**400, 1)))) == []


@pytest.mark.parametrize(
    ("before", "after", "fires"),
    [
        # min_size alone takes nothing away: the group keeps its desired_capacity
        (
            {"min_size": 3, "desired_capacity": 3, "max_size": 6},
            {"min_size": 1, "desired_capacity": 3, "max_size": 6},
            False,
        ),
        (
            {"min_size": 2, "desired_capacity": 6, "max_size": 8},
            {"min_size": 2, "desired_capacity": 2, "max_size": 8},
            True,
        ),
        # a ceiling under the running count forces it down
        (
            {"min_size": 1, "desired_capacity": 3, "max_size": 4},
            {"min_size": 1, "desired_capacity": 3, "max_size": 1},
            True,
        ),
    ],
    ids=["min-size-only", "desired-drops", "max-below-desired"],
)
def test_an_autoscaling_group_counts_what_runs(
    before: dict[str, int], after: dict[str, int], fires: bool
) -> None:
    raw = resource_change("aws_autoscaling_group.web", before=before, after=after)
    found = list(reduce(context(raw, environment="production")))
    assert [(finding.severity, finding.confidence) for finding in found] == (
        [(Severity.HIGH, Confidence.HIGH)] if fires else []
    )


def test_outside_production_a_drop_is_low() -> None:
    (found,) = reduce(context(_service(6, 2), environment="dev"))
    assert found.severity is Severity.LOW


def test_an_unknown_type_is_judged_by_name_with_low_confidence() -> None:
    raw = resource_change(
        "kubernetes_deployment_v1.api",
        before={"spec": [{"replicas": 3}]},
        after={"spec": [{"replicas": 1}]},
    )
    (found,) = reduce(context(raw, environment="production"))
    assert (found.severity, found.confidence) == (Severity.HIGH, Confidence.LOW)


@pytest.mark.parametrize(
    ("after", "labels", "reason"),
    [
        ({"desired_capacity": 2, "max_size": 2}, ["desired_capacity"], "6 to 2, by 67%"),
        (
            {"desired_capacity": 6, "max_size": 1},
            ["desired_capacity", "max_size"],
            "6 to 1, by 83%",
        ),
        # the count left the config: whatever it becomes, the ceiling caps it
        (
            {"desired_capacity": None, "max_size": 2},
            ["desired_capacity", "max_size"],
            "6 to 2, by 67%",
        ),
    ],
    ids=["ceiling-at-the-count", "ceiling-below", "count-null"],
)
def test_a_ceiling_is_evidence_when_it_cuts(
    after: dict[str, object], labels: list[str], reason: str
) -> None:
    raw = resource_change(
        "aws_autoscaling_group.web", before={"desired_capacity": 6, "max_size": 8}, after=after
    )
    (found,) = reduce(context(raw, environment="production"))
    shown = evidence(found)
    assert [label for label in shown if label in {"desired_capacity", "max_size"}] == labels
    assert found.reason == f"desired_capacity drops from {reason} (threshold 30%)"
    if "max_size" in labels:
        assert shown["max_size"] == f"8 -> {after['max_size']}"


def test_a_count_gone_from_the_config_under_the_same_ceiling_says_nothing() -> None:
    raw = resource_change(
        "aws_autoscaling_group.web",
        before={"desired_capacity": 6, "max_size": 8},
        after={"desired_capacity": None, "max_size": 8},
    )
    assert list(reduce(context(raw, environment="production"))) == []
