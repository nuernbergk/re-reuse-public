from typing import TYPE_CHECKING

from rapidfuzz.distance import LCSseq, Levenshtein

from .records import Block, FunctionRecord, SerializableAddress
from .reporter import display_rule

if TYPE_CHECKING:
    from ..templates import FunctionRuleEntry, Rule
    from . import Analyzer


def process_one_rule_file(analyzer: Analyzer, rules: dict[str, FunctionRuleEntry]):
    for key, entry in rules.items():
        if not entry.should and not entry.must:
            raise ValueError(f"Rule {key} has no 'should' or 'must' key")
        # go through all the functions in the program
        analyzer.reporter.log_heading(f"{key}", 4)

        if entry.must:
            analyzer.reporter.log("# must:", 2)
            for rule in entry.must:
                analyzer.reporter.log(f"- {display_rule(rule)}", 4)
        if entry.must_not:
            analyzer.reporter.log("# must not:", 2)
            for rule in entry.must_not:
                analyzer.reporter.log(f"- {display_rule(rule)}", 4)

        for func in analyzer.functions.values():
            should = [
                apply_one_rule(analyzer, rule, func, key) for rule in entry.should
            ]
            thresholds = [
                should[i] >= (rule.get("threshold", 0))
                for i, rule in enumerate(entry.should)
            ]

            should_not = [
                apply_one_rule(analyzer, rule, func, key) for rule in entry.should_not
            ]

            must_not = [
                apply_one_rule(analyzer, rule, func, key) >= rule["threshold"]
                if "threshold" in rule
                else 1
                for rule in entry.must_not
            ]

            must = [
                apply_one_rule(analyzer, rule, func, key) >= (rule.get("threshold", 1))
                for rule in entry.must
            ]

            reports = [
                apply_one_rule(analyzer, rule, func, key) for rule in entry.report
            ]

            func.additional[key] = {}
            func.additional[key]["should"] = should
            func.additional[key]["must"] = must
            func.additional[key]["thresholds"] = thresholds
            func.additional[key]["should not"] = should_not
            func.additional[key]["must not"] = must_not
            func.additional[key]["report"] = reports

        renames: list[FunctionRecord] = []

        candidates = [
            (
                f,
                sum(f.additional[key]["should"]),
                sum(f.additional[key]["should not"]),
            )
            for f in analyzer.functions.values()
            if all(f.additional[key]["must"])
            if not any(f.additional[key]["must not"])
            if all(f.additional[key]["thresholds"])
        ]

        analyzer.reporter.report_candidates(key, entry, candidates)

        if entry.should_not and len([s for _, s, _ in candidates if s >= 1]) > 1:
            # don't apply to the functions that have the highest number of "should not"
            # fulfilled UNLESS there's just one candidate function
            highest_should_not = max(candidates, key=lambda x: x[2])
            candidates.remove(highest_should_not)

        if not entry.should:
            renames = [f for (f, _, _) in candidates]
        else:
            if candidates != []:
                score = max([s for _, s, _ in candidates])

                if score >= entry.threshold:
                    renames = [f for f, s, _ in candidates if s == score]

        sig = entry.signature

        for i, func in enumerate(renames):
            suffix = f"_{i}" if len(renames) > 1 else ""

            name = analyzer.apply_signature(
                func.addr, sig, analyzer.functions, suffix=suffix
            )
            analyzer.reporter.report_func_rename(func, name)

            call_chain_renames: set[SerializableAddress] = set()
            # don't rename call chain by default
            if entry.rename_call_chain:
                call_chain_renames = analyzer.rename_call_chain(
                    func, sig, entry.rename_call_chain, suffix=suffix
                )

            analyzer.reporter.report_call_chain_renames(
                [
                    analyzer.functions[addr]
                    for addr in call_chain_renames
                    if addr != func.addr
                ],
            )

        if renames == []:
            analyzer.reporter.warn(key, 2)


def apply_one_rule(
    analyzer: Analyzer, rule: Rule, func: FunctionRecord, key: str
) -> int:
    match rule["type"]:
        case "byte match":
            return rule_byte_match(func, rule, key)
        case "called":
            return rule_called(analyzer, func, rule)
        case "reads":
            return rule_reads(analyzer, func, rule)
        case "calls":
            return rule_calls(analyzer, func, rule)
        case "writes":
            return rule_writes(analyzer, func, rule)
        case "called after":
            return rule_called_after(analyzer, func, rule)
        case "is in area":
            return rule_is_in_area(analyzer, func, rule)
        case "num parameters":
            return rule_num_parameters(analyzer, func, rule)
        case "contains bytes":
            return rule_contains_bytes(func, rule)
        case "length":
            return rule_length(func, rule)
        case "is leaf":
            return rule_is_leaf(func)
        case "relative jumps":
            return rule_relative_jumps(func, rule)
        case "returns":
            return rule_returns(func, rule)
        case "has cases":
            return rule_has_cases(func, rule)
        case "has comparisons":
            return rule_has_comparisons(func, rule)
        case "called with strings":
            return rule_called_with_strings(analyzer, func, rule)
        case "called from case":
            return rule_called_from_case(analyzer, func, rule)
        case "called from comparison":
            return rule_called_from_comparison(analyzer, func, rule)
        case "references string":
            return rule_references_string(func, rule)
        case "decompile contains":
            return rule_decompile_contains(func, rule)
        case "is not":
            return rule_is_not(func, rule)
        case _:
            raise ValueError(f"Unknown rule type: {rule['type']}")


def rule_byte_match(func: FunctionRecord, rule: Rule, name: str) -> int:
    DEFAULT_MAX_DIST = 0

    max_dist = rule.get("max distance", DEFAULT_MAX_DIST)

    bytestring = bytes.fromhex(rule["bytes"])
    dist = Levenshtein.distance(bytestring, func.bytes)

    # for debugging purposes, keep this info
    func.additional[f"levenshtein to {name}"] = dist

    if dist <= max_dist:
        return 1
    else:
        return 0


def rule_called_from_comparison(
    analyzer: Analyzer, func: FunctionRecord, rule: Rule
) -> int:
    return sum(
        1
        for cf in func.called_from
        for cmp in analyzer.functions[cf.caller_addr].comparisons
        if (
            (
                "with value" in rule
                and rule["with value"] in (cmp.lhs.value, cmp.rhs.value)
            )
            or (
                "with symbol" in rule
                and rule["with symbol"]
                in (cmp.lhs.symbolic_name, cmp.rhs.symbolic_name)
            )
        )
        and (
            analyzer.functions[cf.caller_addr].get_renamed_name().startswith(rule["by"])
            if "by" in rule
            else True
        )
        and (
            (cmp.block and cf.call_site in cmp.block)
            if ("else" not in rule or not rule["else"])
            else (cmp.else_block and cf.call_site in cmp.else_block)
        )
    )


def rule_reads(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    func = func
    rv = func.read_values
    acc = 0
    if "value" in rule:
        if "address" in rule:
            if rule["address"] in rv and rv[rule["address"]] == rule["value"]:
                acc += 1
        elif "symbol" in rule:
            acc += sum(
                [
                    1
                    for key, val in rv.items()
                    if key in analyzer.data
                    and rule["value"] in val
                    and rule["symbol"] == analyzer.data[key].name
                ]
            )
        else:
            assert type(rule["value"]) is int
            acc += sum([1 for val in rv.values() if rule["value"] == val])
    elif "address" in rule:
        assert type(rule["address"]) is int
        acc += sum([1 for read in func.reads if rule["address"] == read])
    elif "symbol" in rule:
        assert type(rule["symbol"]) is str
        acc += sum(
            [
                1
                for read in func.reads
                if read in analyzer.data and rule["symbol"] == analyzer.data[read].name
            ]
        )
    else:
        raise ValueError(f"Invalid rule: {rule}")
    return acc


def rule_writes(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    if "address" in rule:
        return sum([1 for write in func.writes if rule["address"] == write])
    elif "symbol" in rule:
        assert type(rule["symbol"]) is str
        return sum(
            [1 for write in func.writes if rule["symbol"] == analyzer.data[write].name]
        )
    else:
        raise ValueError(f"Invalid rule: {rule}")


def rule_calls(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    acc = 0

    if not ("with value" in rule or "function" in rule):
        raise ValueError("rule calls: rule must contain 'with value', or 'function'")

    for call in func.calls:
        args = call.arg_values
        satisfies_with = rule["with value"] in args if "with value" in rule else True
        satisfies_function = (
            (
                analyzer.functions[call.callee_addr]
                .get_renamed_name()
                .startswith(rule["function"])
                if call.callee_addr in analyzer.functions
                else False
            )
            if "function" in rule
            else True
        )

        if satisfies_with and satisfies_function:
            acc += 1

    return acc


def rule_called_after(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    acc = 0
    for cf in func.called_from:
        # find all calls to the specified functions
        caller_calls = [
            call
            for call in analyzer.functions[cf.caller_addr].calls
            if call.callee_addr in analyzer.functions
            and analyzer.functions[call.callee_addr]
            .get_renamed_name()
            .startswith(rule["function"])
        ]

        acc += sum([1 for call in caller_calls if call.call_site < cf.call_site])

    return acc


def rule_is_in_area(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    return int(analyzer.get_memory_region_name(func.addr) == rule["area"])


def rule_num_parameters(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    func = analyzer.get_ghidra_function_at(func.addr)

    return int(func.getParameterCount() == rule["value"])


def rule_contains_bytes(func: FunctionRecord, rule: Rule) -> int:
    bs = bytes.fromhex(rule["bytes"])
    func_record = func
    return int(bs in func_record.bytes)


def rule_length(func: FunctionRecord, rule: Rule) -> int:
    if "max" not in rule and "min" not in rule:
        raise ValueError("rule_length: rule must have either 'max' or 'min' key")

    func_record = func

    matched = True
    if "max" in rule:
        matched &= len(func_record.bytes) <= rule["max"]
    if "min" in rule:
        matched &= len(func_record.bytes) >= rule["min"]

    return int(matched)


def rule_is_leaf(func: FunctionRecord) -> int:
    return int(len(func.calls) == 0)


def rule_relative_jumps(func: FunctionRecord, rule: Rule) -> int:
    return LCSseq.similarity(rule["jumps"], func.jumps_relative)


def rule_returns(func: FunctionRecord, rule: Rule) -> int:
    set_a = set(rule["values"])
    set_b = {r.value for r in func.returns if r.value}
    return len(set_a.intersection(set_b))


def rule_called(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    acc = 0

    if not ("with value" in rule or "with area" in rule or "by" in rule):
        raise ValueError(
            "rule called: rule must have either 'with value', 'with area', or 'by' key"
        )

    for cf in func.called_from:
        args = cf.arg_values

        satisfies_with_value = (
            rule["with value"] in args if "with value" in rule else True
        )

        satisfies_function = (
            analyzer.functions[cf.caller_addr].get_renamed_name().startswith(rule["by"])
            if "by" in rule
            else True
        )
        satisfies_with_area = (
            any(
                analyzer.get_memory_region_name(arg) == rule["with area"]
                for arg in args
            )
            if "with area" in rule
            else True
        )

        if satisfies_with_value and satisfies_function and satisfies_with_area:
            acc += 1
    return acc


def rule_has_cases(func: FunctionRecord, rule: Rule) -> int:
    labels_to_find: list[int] = list(rule["labels"])
    labels_in_func: list[int | str] = [k for jt in func.jump_tables for k in jt]
    return LCSseq.similarity(labels_to_find, labels_in_func)


def rule_has_comparisons(func: FunctionRecord, rule: Rule) -> int:
    labels_to_find: list[int] = list(rule["values"])
    labels_in_func: list[int] = [
        val
        for cmp in func.comparisons
        for val in (cmp.lhs.value, cmp.rhs.value)
        if val is not None
    ]
    return LCSseq.similarity(labels_to_find, labels_in_func)


def rule_called_with_strings(
    analyzer: Analyzer, func: FunctionRecord, rule: Rule
) -> int:
    acc = 0
    listing = analyzer.program.getListing()
    for cf in func.called_from:
        for arg in cf.arguments:
            # check if arg refers to a string
            if arg.value is not None and arg.value.bit_length() <= 32:
                addr = (
                    analyzer.program.getAddressFactory()
                    .getDefaultAddressSpace()
                    .getAddress(arg.value)
                )

                data = listing.getDataAt(addr)
                if data and data.hasStringValue():
                    if "substring" in rule:
                        if rule["substring"] in str(data.getValue()):  # pyright: ignore[reportUnknownArgumentType]
                            acc += 1
                    else:
                        acc += 1
    return acc


def rule_called_from_case(analyzer: Analyzer, func: FunctionRecord, rule: Rule) -> int:
    acc = 0

    label = rule["case label"]

    for cf in func.called_from:
        func = analyzer.functions[cf.caller_addr]
        if "by" in rule and not func.get_renamed_name().startswith(rule["by"]):
            # if a specific function is specified, we don't look at any others
            continue

        blocks: list[Block] = [jt[label] for jt in func.jump_tables if label in jt]

        # check if call site is in one of these blocks
        for block in blocks:
            if block.max is not None and block.min <= cf.call_site <= block.max:
                acc += 1

    return acc


def rule_references_string(func: FunctionRecord, rule: Rule) -> int:
    acc = 0

    for string in func.strings.values():
        if rule["substring"] in string:
            acc += 1

    return acc


def rule_decompile_contains(func: FunctionRecord, rule: Rule) -> int:
    return int(rule["substring"] in func.decompile)


def rule_is_not(func: FunctionRecord, rule: Rule) -> int:
    return int(not func.get_renamed_name().startswith(rule["function"]))
