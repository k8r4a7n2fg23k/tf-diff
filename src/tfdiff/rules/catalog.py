"""What tf-diff knows about a resource type: data only, rules read it.

A type the catalog does not list is a `primary` resource, and rules fall back to generic attribute
names with low confidence.
"""

from dataclasses import dataclass

from tfdiff.model.enums import StrEnum
from tfdiff.model.values import (
    Known,
    Null,
    Path,
    Scalar,
    Sensitive,
    Unknown,
    Value,
    flag,
    number,
)

# the rules the catalog's switches and removals feed
BACKUP = "backup-disabled"
ENCRYPTION = "encryption-disabled"
LOGGING = "logging-disabled"

# prefixes where a type missing from the catalog holds no data: aws was measured, the others only
# keep their own inputs
CHARTED = ("aws_", "terraform_", "null_", "time_")


class Role(StrEnum):
    # data that exists only there: business data, keys, secrets, images, backups
    DATA = "data"
    # operational records: logs, archived events, queued messages
    RECORDS = "records"
    # removing it takes a protection off a resource that stays
    SAFEGUARD = "safeguard"
    # a setting of another resource: a policy, an attachment, a rule, a subscription
    CONFIG = "config"
    # a replica or an instance whose data lives in another resource
    COPY = "copy"
    PRIMARY = "primary"


class Impact(StrEnum):
    """What a finding costs; the severity comes from it and the environment."""

    DATA_LOSS = "data-loss"
    RECORDS_LOSS = "records-loss"
    EXPOSURE_ADMIN = "exposure-admin"
    # backups, snapshots, versioning, replication, public access guards
    PROTECTION = "protection"
    UNENCRYPTED = "unencrypted"
    # still encrypted, with the provider's key instead of the owner's
    PROVIDER_KEY = "provider-key"
    VISIBILITY = "visibility"
    # an outage or lost headroom: capacity, redundancy, a rebuild that takes things down
    OUTAGE = "outage"
    # a rebuild with downtime of the resource itself
    REBUILD = "rebuild"
    # a rebuild where the new object exists before the old one goes
    ROLLOVER = "rollover"
    NOTICE = "notice"


class Test(StrEnum):
    """How a value is read: as a flag, as a positive number, or against a fixed text."""

    TRUE = "true"
    FALSE = "false"
    POSITIVE = "positive"
    ZERO = "zero"
    SET = "set"
    EQUALS = "equals"


@dataclass(frozen=True, slots=True)
class Check:
    test: Test
    expected: Scalar = ""
    # the answer for a null value, only where the cloud leaves no choice: a KMS key always has a
    # deletion window. A provider default is not one: null proves no guard
    absent: bool | None = None

    def holds(self, value: Value) -> bool | None:
        """Whether the value passes; None when it is unknown or redacted."""
        if isinstance(value, Unknown | Sensitive):
            return None
        if isinstance(value, Null) and self.absent is not None:
            return self.absent
        answer: bool | None = None
        match self.test:
            case Test.TRUE | Test.FALSE:
                state = flag(value)
                answer = None if state is None else state is (self.test is Test.TRUE)
            case Test.POSITIVE | Test.ZERO:
                amount = number(value)
                if amount is not None:
                    answer = amount > 0 if self.test is Test.POSITIVE else amount == 0
            case Test.SET:
                # absent or "" is a definite "not set"
                answer = isinstance(value, Known) and value.value != ""
            case Test.EQUALS:
                answer = value == Known(self.expected)
        return answer


class Guard(StrEnum):
    # the provider or the cloud refuses to delete while data is there or the flag is on
    REFUSE = "refuse"
    # the data is copied out first
    SNAPSHOT = "snapshot"
    # restorable for a while; stops working at once
    WINDOW = "window"
    # the provider only drops it from state, the object stays
    RETAIN = "retain"


@dataclass(frozen=True, slots=True)
class Keeper:
    """A setting that keeps the data when the resource is deleted."""

    path: Path
    guard: Guard
    # holds for the value before the change, which the provider deletes with
    keeps: Check
    effect: str


@dataclass(frozen=True, slots=True)
class Switch:
    """A protection kept in one attribute; a rule reports it going from `on` to `off`."""

    rule: str
    path: Path
    impact: Impact
    on: Check
    off: Check
    effect: str


@dataclass(frozen=True, slots=True)
class Capacity:
    path: Path
    # an upper bound that forces the count down when it drops below it
    ceiling: Path | None = None


@dataclass(frozen=True, slots=True)
class Entry:
    role: Role
    # SAFEGUARD and CONFIG: the type it belongs to, deleted together they are one change. None:
    # it goes with whatever it points at, and only when all of that goes
    owner: str | None = None
    # SAFEGUARD: the rule and impact of removing it
    removal: tuple[str, Impact] | None = None
    keepers: tuple[Keeper, ...] = ()
    # COPY of a DATA type when this attribute holds the value: a replica, a memcached cache
    copy_when: tuple[Path, Check] | None = None
    switches: tuple[Switch, ...] = ()
    capacity: tuple[Capacity, ...] = ()
    spread: tuple[Path, ...] = ()
    redundancy: tuple[Path, ...] = ()
    public: Path | None = None
