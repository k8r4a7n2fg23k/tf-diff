import pytest

from tfdiff.model.values import Known, Null, Sensitive, Unknown, Value
from tfdiff.rules import catalog
from tfdiff.rules.catalog import Check


@pytest.mark.parametrize(
    ("check", "value", "expected"),
    [
        (Check(catalog.Test.TRUE), Known("false"), False),
        # neither a flag nor a number: no verdict either way
        (Check(catalog.Test.FALSE), Known("maybe"), None),
        (Check(catalog.Test.POSITIVE), Known("many"), None),
        (Check(catalog.Test.ZERO), Known(-1), False),
        # null proves nothing unless the cloud leaves no choice
        (Check(catalog.Test.FALSE), Null(), None),
        (Check(catalog.Test.POSITIVE, absent=True), Null(), True),
        (Check(catalog.Test.POSITIVE, absent=True), Known(0), False),
        (Check(catalog.Test.SET), Known(""), False),
        (Check(catalog.Test.SET), Null(), False),
        (Check(catalog.Test.EQUALS, "Enabled"), Known("Suspended"), False),
        (Check(catalog.Test.TRUE, absent=False), Unknown(), None),
        (Check(catalog.Test.SET), Sensitive(is_changed=False, is_masked=True), None),
    ],
    ids=[
        "string-flag",
        "not-a-flag",
        "not-a-number",
        "negative-is-not-zero",
        "null-flag",
        "null-under-an-invariant",
        "known-under-an-invariant",
        "empty-string",
        "null-is-unset",
        "other-value",
        "unknown",
        "redacted",
    ],
)
def test_a_check_says_yes_no_or_cannot_tell(check: Check, value: Value, expected: object) -> None:
    assert check.holds(value) is expected
