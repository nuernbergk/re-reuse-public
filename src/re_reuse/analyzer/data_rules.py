from typing import TYPE_CHECKING

from .records import SerializableAddress

if TYPE_CHECKING:
    from ..templates import DataRuleEntry, Rule
    from . import Analyzer


def resolve_entry(
    analyzer: Analyzer, entry: DataRuleEntry
) -> list[SerializableAddress]:
    """
    Works fundamentally differently from the function rules.
    Most saliently, this doesn't go through the analyzer.data points,
    but rather scans addresses from functions. This is because all
    necessary data will be there, but also because sometimes we will
    create at locations that do not have any yet.
    """

    if entry.at is not None:
        return [SerializableAddress(entry.at, width=analyzer.addr_width)]
    else:
        current_set: set[SerializableAddress] | None = None
        for rule in entry.must:
            if current_set is None:
                current_set = resolve_one_data_rule(analyzer, rule)
            else:
                if rule["type"] == "in memory region":
                    current_set = {
                        addr
                        for addr in current_set
                        if analyzer.get_memory_region_name(addr) == rule["region"]
                    }
                else:
                    current_set.intersection_update(
                        resolve_one_data_rule(analyzer, rule)
                    )

        for rule in entry.must_not:
            if current_set is not None:
                if rule["type"] == "in memory region":
                    current_set = {
                        addr
                        for addr in current_set
                        if analyzer.get_memory_region_name(addr) != rule["region"]
                    }
                else:
                    current_set.difference_update(resolve_one_data_rule(analyzer, rule))

        return list(current_set) if current_set is not None else []


def resolve_one_data_rule(analyzer: Analyzer, rule: Rule) -> set[SerializableAddress]:
    match rule["type"]:
        case "read by":
            return rule_read_by(analyzer, rule)
        case "compared":
            return rule_compared(analyzer, rule)
        case "read as value by":
            return rule_read_as_value_by(analyzer, rule)
        case "accessed with offsets":
            return rule_accessed_with_offsets(analyzer, rule)
        case "written in case or if eq":
            return rule_written_in_case_or_if_eq(analyzer, rule)
        case _:
            raise ValueError(f"Unknown rule type: {rule['type']}")


def rule_written_in_case_or_if_eq(
    analyzer: Analyzer, rule: Rule
) -> set[SerializableAddress]:
    # we only check data that has already been understood to be data here
    # this is because if it hasn't this kind of check wouldn't work otherwise
    # (likely because of some arithmetic going on)
    res: set[SerializableAddress] = set()
    if "value" not in rule:
        raise ValueError("Missing 'value' in rule")
    for data in analyzer.data.values():
        for write in data.written_by:
            if write.func_addr is None:
                continue
            function = analyzer.functions[write.func_addr]

            if "by" in rule and not function.get_renamed_name().startswith(rule["by"]):
                continue

            blocks = [
                block
                for jt in function.jump_tables
                for label, block in jt.items()
                if label == rule["value"]
            ] + [
                cmp.block
                for cmp in function.comparisons
                if (cmp.rhs.value == rule["value"] or cmp.lhs.value == rule["value"])
            ]

            if any(
                block.min <= write.from_addr <= block.max
                for block in blocks
                if block and block.max is not None
            ):
                res.add(data.addr)

    return res


def rule_read_by(analyzer: Analyzer, rule: Rule) -> set[SerializableAddress]:
    res: set[SerializableAddress] = set()
    for func in analyzer.functions.values():
        if func.get_renamed_name().startswith(rule["function"]):
            res.update(list(func.reads))
    return res


def rule_read_as_value_by(analyzer: Analyzer, rule: Rule) -> set[SerializableAddress]:
    res: set[SerializableAddress] = set()
    for func in analyzer.functions.values():
        if func.get_renamed_name().startswith(rule["function"]):
            res.update(
                [
                    SerializableAddress(val, width=analyzer.addr_width)
                    for val in func.read_values.values()
                    if val.bit_length() <= 32
                ]
            )
    return res


def rule_compared(analyzer: Analyzer, rule: Rule) -> set[SerializableAddress]:
    res: set[SerializableAddress] = set()
    for func in analyzer.functions.values():
        if func.get_renamed_name().startswith(rule["function"]):
            compare_addrs = [cmp.lhs.addr for cmp in func.comparisons] + [
                cmp.rhs.addr for cmp in func.comparisons
            ]

            res.update([c for c in compare_addrs if c is not None])
    return res


def rule_accessed_with_offsets(
    analyzer: Analyzer, rule: Rule
) -> set[SerializableAddress]:
    res: set[SerializableAddress] = set()
    for func in analyzer.functions.values():
        if "by" not in rule or func.get_renamed_name().startswith(rule["by"]):
            read_accesses = list(func.writes)
            write_accesses = list(func.reads)
            if "access type" in rule:
                if rule["access type"] == "write":
                    accesses = write_accesses
                elif rule["access type"] == "read":
                    accesses = read_accesses
                else:
                    raise ValueError(f"Unknown access type: {rule['access type']}")
            else:
                accesses = read_accesses + write_accesses

            for addr in accesses:
                if all(int(addr) + offset in accesses for offset in rule["offsets"]):
                    res.add(addr)
    return res
