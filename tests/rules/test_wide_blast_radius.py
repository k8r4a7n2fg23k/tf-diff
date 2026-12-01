import pytest

from factories import Raw, context, evidence, resource_change
from tfdiff.model.findings import Severity
from tfdiff.model.settings import Settings
from tfdiff.rules.generic import blast
from tfdiff.rules.rule import SHOWN, Situation


def _wave(size: int) -> tuple[str, ...]:
    return tuple(f"aws_subnet.s{index:02}" for index in range(size))


def _vpc(actions: tuple[str, ...] = ("create", "delete")) -> Raw:
    return resource_change(
        "aws_vpc.main",
        actions=actions,
        before={"cidr_block": "10.0.0.0/16"},
        after={"cidr_block": "10.1.0.0/16"},
        replace_paths=[["cidr_block"]],
    )


@pytest.mark.parametrize(
    ("size", "is_disruptive", "environment", "severity"),
    [
        (5, True, "production", Severity.HIGH),
        (5, False, "production", Severity.MEDIUM),
        (5, True, "dev", Severity.LOW),
        (4, True, "production", None),
    ],
    ids=["prod-downtime", "prod-rollover", "dev", "below-threshold"],
)
def test_a_replacement_that_rebuilds_many_others(
    size: int, is_disruptive: bool, environment: str, severity: Severity | None
) -> None:
    actions = ("delete", "create") if is_disruptive else ("create", "delete")
    situation = Situation(wave=_wave(size), is_disruptive=is_disruptive)
    raw = _vpc(actions)
    found = list(blast.evaluate(context(raw, environment=environment, situation=situation)))
    assert [finding.severity for finding in found] == ([] if severity is None else [severity])


def test_a_delete_is_not_a_rebuild() -> None:
    raw = resource_change("aws_vpc.main", actions=("delete",), before={"cidr_block": "10.0.0.0/16"})
    situation = Situation(wave=_wave(10), is_disruptive=True)
    assert list(blast.evaluate(context(raw, environment="production", situation=situation))) == []


def test_a_list_at_the_cut_is_complete() -> None:
    situation = Situation(wave=_wave(SHOWN), is_disruptive=True)
    (found,) = blast.evaluate(context(_vpc(), situation=situation))
    assert evidence(found)["rebuilt with it"] == ", ".join(_wave(SHOWN))


def test_threshold_comes_from_settings_and_the_list_is_cut() -> None:
    situation = Situation(wave=_wave(15), is_disruptive=True)
    settings = Settings(thresholds={blast.ID: 3})
    (found,) = blast.evaluate(context(_vpc(), settings=settings, situation=situation))
    assert found.reason.startswith("replacing it rebuilds 15 other resources (threshold 3)")
    assert evidence(found)["rebuilt with it"].endswith("and 5 more")


@pytest.mark.parametrize(
    ("is_disruptive", "order"),
    [
        (True, "some are destroyed before their replacement exists"),
        (False, "every replacement exists before the old object goes"),
    ],
)
def test_the_reason_says_whether_the_wave_goes_down(is_disruptive: bool, order: str) -> None:
    actions = ("delete", "create") if is_disruptive else ("create", "delete")
    situation = Situation(wave=_wave(5), is_disruptive=is_disruptive)
    (found,) = blast.evaluate(context(_vpc(actions), situation=situation))
    assert (found.title, found.reason) == (
        "Wide blast radius",
        f"replacing it rebuilds 5 other resources (threshold 5); {order}",
    )
