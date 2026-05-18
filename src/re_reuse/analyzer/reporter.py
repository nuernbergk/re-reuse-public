from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..templates import FunctionRuleEntry, Rule
from .records import FunctionRecord, SerializableAddress


def display_rule(rule: Rule) -> str:
    res = ""
    res += rule["type"] + "; "
    for key, value in rule.items():
        if key != "type":
            res += f"{key}={value}; "
    return res.strip("; ")


class Reporter:
    def __init__(self, report_same_names: bool = False):
        self.str: str = ""
        self.report_same_names: bool = report_same_names
        self.renamed: set[SerializableAddress] = set()
        self.warning_keys: list[str] = []
        self.data_warning_keys: list[str] = []

    def log(self, str: str, indent: int):
        self.str += " " * indent + f"{str}\n"

    def warn(self, key: str, indent: int, data: bool = False):
        if data:
            self.data_warning_keys.append(key)
        else:
            self.warning_keys.append(key)
        self.str += " " * indent + f"Warning: no matches found for {key}\n"

    def log_heading(self, str: str, indent: int, line: str = "-"):
        left = line * (indent - 1) + " " + str + " "
        right = line * (80 - len(left)) + "\n"
        self.str += left + right

    def report_rule_kind(
        self, key: str, rules: list[Rule], func: FunctionRecord, kind: str
    ):
        if rules:
            self.log(f"{kind} scores:", 6)

        for rule, score in zip(
            rules,
            func.additional[key][kind],
            strict=True,
        ):
            self.log(f"- {display_rule(rule)}: {score}", 6)

    def report_candidates(
        self,
        key: str,
        entry: FunctionRuleEntry,
        list: list[tuple[FunctionRecord, int, int]],
    ):
        filtered = [x for x in list if x[1] > 0] if entry.should != [] else list
        sorted_list = sorted(filtered, key=lambda x: x[1], reverse=True)
        for func, score, _ in sorted_list:
            self.log(f"- candidate {func.addr}; score {score}", 2)
            self.report_rule_kind(key, entry.should, func, "should")
            self.report_rule_kind(key, entry.should_not, func, "should not")
            self.report_rule_kind(key, entry.report, func, "report")

    def report_func_rename(self, func: FunctionRecord, name: str):
        self.renamed.add(func.addr)
        self.log(
            f"decided on {name} at {func.addr}; previously {func.name_history[-2]}", 2
        )

    def report_call_chain_renames(self, funcs: list[FunctionRecord]):
        self.renamed.update([func.addr for func in funcs])
        if len(funcs) > 0:
            self.log(
                f"-> also renamed {
                    [f'{func.addr} ({func.name_history[-2]})' for func in funcs]
                }",
                3,
            )

    def dump(self, functions: dict[SerializableAddress, FunctionRecord]):
        res = ""

        if self.report_same_names:
            num_matching = 0
            num_were_unrenamed = 0
            non_matching: list[tuple[str, str]] = []

            for renamed_addr in self.renamed:
                renamed_name = functions[renamed_addr].get_renamed_name()
                original_name = functions[renamed_addr].name
                if renamed_name.startswith(original_name):
                    num_matching += 1
                elif functions[renamed_addr].unrenamed:
                    num_were_unrenamed += 1
                else:
                    non_matching.append((renamed_name, original_name))

            total = len(self.renamed)
            res += f"Renamed {total} functions; {num_matching} / {
                total
            } match original names\n  {num_were_unrenamed} had been unrenamed, {
                num_matching + num_were_unrenamed
            } / {total} valid matches\n"

            res += "Non-matches:\n"
            for renamed_name, original_name in non_matching:
                res += f"   {renamed_name} (was {original_name})\n"

        if self.warning_keys != []:
            res += "Didn't find matches for function rules:\n"
        for key in self.warning_keys:
            res += f"   {key}\n"
        if self.data_warning_keys != []:
            res += "Didn't find matches for data rules:\n"
        for key in self.data_warning_keys:
            res += f"   {key}\n"
        res += self.str
        return res
