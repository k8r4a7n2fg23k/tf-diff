from tfdiff.rules.aws import catalog as aws
from tfdiff.rules.aws import s3, security_group
from tfdiff.rules.catalog import Entry, Role
from tfdiff.rules.generic import (
    blast,
    capacity,
    data,
    destroy,
    exposure,
    replace,
    safeguards,
    sensitive,
)
from tfdiff.rules.rule import Rule

# bump with any change to a rule's logic or severity
RULES_VERSION = "3"

RULES: tuple[Rule, ...] = (
    safeguards.BACKUP_RULE,
    destroy.RULE,
    safeguards.ENCRYPTION_RULE,
    safeguards.LOGGING_RULE,
    exposure.RULE,
    capacity.REDUCE_RULE,
    capacity.REDUNDANCY_RULE,
    replace.RULE,
    data.RULE,
    s3.RULE,
    security_group.RULE,
    sensitive.RULE,
    blast.RULE,
)

BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}

_CONFIG = Entry(Role.CONFIG)


def entry_for(kind: str) -> Entry | None:
    """Return what the catalog knows about a resource type; None for a type it does not list."""
    if kind in aws.CATALOG:
        return aws.CATALOG[kind]
    return _CONFIG if kind in aws.CONFIG_TYPES else None
