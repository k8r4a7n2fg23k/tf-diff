"""Where each change stands in the plan, worked out once so no rule repeats it.

A wave is a group of deletes, or of replacements, tied by dependencies: its root is a change none
of whose dependencies goes too, and the root speaks for the whole wave. A delete and a create at
the same config address are one object under a new key. A delete whose content reappears under
another address is probably a rename without a `moved` block.
"""

from collections import Counter, defaultdict, deque
from collections.abc import Iterator
from dataclasses import replace
from itertools import accumulate

from tfdiff.model.graph import Graph
from tfdiff.model.plan import Action, Change, Plan, config_address
from tfdiff.model.values import Known, Path, Unknown, Value
from tfdiff.rules.catalog import Role
from tfdiff.rules.registry import entry_for
from tfdiff.rules.rule import Situation

# share of the deleted object's known values the new one must repeat to look like a rename
RENAME_MATCH = 0.9
# a hint, not a verdict: a mass migration is not worth a quadratic pass
MAX_PAIRS = 10_000
OWNED = frozenset({Role.CONFIG, Role.SAFEGUARD})


def situations(plan: Plan) -> list[Situation]:
    """Return one Situation per change of `plan.changes`, in the same order."""
    changes = plan.changes
    found = [Situation() for _ in changes]
    # a deposed object is create_before_destroy's leftover, a data source is only read
    live = [
        index
        for index, change in enumerate(changes)
        if not change.deposed and change.resource.mode == "managed"
    ]
    rekeyed = _rekey(changes, live, found)
    deletes = {
        changes[index].address: index
        for index in live
        if changes[index].action is Action.DELETE and index not in rekeyed
    }
    replaces = {
        changes[index].address: index for index in live if changes[index].action is Action.REPLACE
    }
    _shrink(changes, deletes, found)
    _rename(changes, live, rekeyed, found)
    _waves(plan.graph, changes, deletes, found)
    _waves(plan.graph, changes, replaces, found)
    _owners(plan.graph, changes, deletes, found)
    return found


def _rekey(changes: tuple[Change, ...], live: list[int], found: list[Situation]) -> set[int]:
    """Pair deletes with creates at the same config address; return the indexes paired."""
    deleted: dict[str, list[int]] = defaultdict(list)
    created: dict[str, list[int]] = defaultdict(list)
    for index in live:
        change = changes[index]
        if change.action is Action.DELETE:
            deleted[config_address(change.address)].append(index)
        elif change.action is Action.CREATE:
            created[config_address(change.address)].append(index)
    paired: set[int] = set()
    for address, gone in deleted.items():
        # changes come sorted by address: the first old key pairs with the first new one;
        # unequal counts: the extra deletes are plain deletes, the extra creates plain creates
        for old, fresh in zip(gone, created.get(address, []), strict=False):  # pragma: no mutate
            # nothing orders a delete and a create of different keys: count it as downtime
            found[old] = replace(found[old], rekeyed_as=changes[fresh].address, is_disruptive=True)
            found[fresh] = replace(found[fresh], rekeyed_from=changes[old])
            paired.update((old, fresh))
    return paired


def _shrink(changes: tuple[Change, ...], deletes: dict[str, int], found: list[Situation]) -> None:
    # instances of one config address deleted while others stay: one finding for all of them
    existing: dict[str, int] = defaultdict(int)
    for change in changes:
        if not change.deposed and change.action is not Action.CREATE:
            existing[config_address(change.address)] += 1
    gone: dict[str, list[int]] = defaultdict(list)
    for address, index in deletes.items():
        gone[config_address(address)].append(index)
    for address, indexes in gone.items():
        if len(indexes) == existing[address]:
            continue
        first, *rest = indexes
        found[first] = replace(found[first], shrink=(len(indexes), existing[address]))
        for index in rest:
            found[index] = replace(found[index], is_carried=True)


def _rename(
    changes: tuple[Change, ...], live: list[int], rekeyed: set[int], found: list[Situation]
) -> None:
    # a delete and a create of one type whose values match: hint at a `moved` block
    deletes: dict[str, list[int]] = defaultdict(list)
    creates: dict[str, list[int]] = defaultdict(list)
    for index in live:
        action = changes[index].action
        if index not in rekeyed and action in {Action.DELETE, Action.CREATE}:
            group = deletes if action is Action.DELETE else creates
            group[changes[index].resource.type].append(index)
    candidates: dict[int, list[int]] = defaultdict(list)
    chosen: Counter[int] = Counter()
    for kind, gone in deletes.items():
        for old, fresh in _lookalikes(changes, gone, creates.get(kind, [])):
            candidates[old].append(fresh)
            chosen[fresh] += 1
    for old, news in candidates.items():
        # only a one-to-one match is a hint; two lookalikes are a guess
        if len(news) == 1 and chosen[news[0]] == 1:
            found[old] = replace(found[old], renamed_as=changes[news[0]].address)


def _lookalikes(
    changes: tuple[Change, ...], gone: list[int], new: list[int]
) -> Iterator[tuple[int, int]]:
    if len(gone) * len(new) > MAX_PAIRS:
        return
    # id, arn, output: computed, unknown on every create, so they can't tell
    shown = [
        (fresh, after, {path for path, value in after.items() if isinstance(value, Unknown)})
        for fresh in new
        for after in [dict(changes[fresh].after)]
    ]
    for old in gone:
        known = {path: value for path, value in changes[old].before if isinstance(value, Known)}
        # the known paths under each prefix, so a hidden `output` drops `output.size` too
        under: dict[Path, list[Path]] = defaultdict(list)
        for path in known:
            for prefix in accumulate((part,) for part in path):
                under[prefix].append(path)
        for fresh, after, hidden in shown:
            if _is_alike(known, after, {path for top in hidden for path in under.get(top, ())}):
                yield old, fresh


def _is_alike(known: dict[Path, Known], after: dict[Path, Value], covered: set[Path]) -> bool:
    compared = len(known) - len(covered)
    misses = 0
    for path, value in known.items():
        if path not in covered and after.get(path) != value:
            misses += 1
            # most pairs differ: stop as soon as the share can't be reached any more
            if compared - misses < RENAME_MATCH * compared:
                return False
    return compared > 0


def _waves(
    graph: Graph, changes: tuple[Change, ...], members: dict[str, int], found: list[Situation]
) -> None:
    # group deletes or replacements tied by dependencies under their roots
    # members come in address order, so the roots and the waves they claim do too
    roots = [
        address
        for address in members
        if not any(dependency in members for dependency in graph.dependencies[address])
    ]
    assigned: set[str] = set(roots)
    for root in roots:
        wave: list[str] = []
        queue = deque(graph.dependents[root])
        while queue:
            address = queue.popleft()
            if address not in members or address in assigned:
                continue
            assigned.add(address)
            wave.append(address)
            queue.extend(graph.dependents[address])
        index = members[root]
        # destroy before create anywhere in the wave takes something down for a while
        disruptive = any(
            changes[members[address]].actions[0] == "delete" for address in (root, *wave)
        )
        found[index] = replace(
            found[index],
            wave=tuple(sorted(wave)),
            is_disruptive=found[index].is_disruptive or disruptive,
        )
        for address in wave:
            found[members[address]] = replace(found[members[address]], is_carried=True)


def _owners(
    graph: Graph, changes: tuple[Change, ...], deletes: dict[str, int], found: list[Situation]
) -> None:
    # a setting or protection deleted with what it configures is part of that removal
    for address, index in deletes.items():
        entry = entry_for(changes[index].resource.type)
        if entry is None or entry.role not in OWNED:
            continue
        dependencies = graph.dependencies[address]
        if entry.owner is not None:
            is_gone = any(
                dependency in deletes and changes[deletes[dependency]].resource.type == entry.owner
                for dependency in dependencies
            )
        else:
            # an alarm or a flow log names no single owner: its SNS topic or IAM role going
            # proves nothing, everything it points at going does
            is_gone = bool(dependencies) and all(
                dependency in deletes for dependency in dependencies
            )
        if is_gone:
            found[index] = replace(found[index], is_owner_gone=True)
