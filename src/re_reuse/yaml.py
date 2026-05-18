# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnknownLambdaType=false

from io import TextIOWrapper
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from yaml.emitter import _WriteStream  # pyright: ignore[reportPrivateUsage]

from .analyzer.records import SerializableAddress


class HexDumper(yaml.SafeDumper):
    pass


# Integers as hex
HexDumper.add_representer(
    int,
    lambda dumper, data: dumper.represent_scalar("tag:yaml.org,2002:int", hex(data)),
)

HexDumper.add_representer(
    SerializableAddress,
    lambda dumper, data: dumper.represent_scalar(
        "tag:yaml.org,2002:str", str(data), style='"'
    ),
)

HexDumper.ignore_aliases = lambda self, data: True


def preprocess(file: TextIOWrapper, include_dir: Path) -> str:
    processed_lines: list[str] = []

    for line in file:
        if line.startswith("# include "):
            filename = line.split("# include ")[1].strip()
            with open(include_dir / filename) as include_file:
                processed_lines.append(include_file.read() + "\n")
        else:
            processed_lines.append(line)

    return "".join(processed_lines)


# Lists: use flow style ([...]) if all elements are simple types
def represent_list(dumper: HexDumper, data: Any):
    flow = all(isinstance(item, (int, float, str, bool, type(None))) for item in data)
    return dumper.represent_sequence("tag:yaml.org,2002:seq", data, flow_style=flow)


HexDumper.add_representer(list, represent_list)


def represent_str(dumper: HexDumper, data: Any):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


HexDumper.add_representer(str, represent_str)


def dump(data: Any, stream: _WriteStream[Any]):
    yaml.dump(
        data,
        stream,
        Dumper=HexDumper,
        default_flow_style=False,
    )


class ScoreDumper(yaml.SafeDumper):
    pass


score_representer_registered = False


def dump_scores(data: Any, stream: _WriteStream[Any]):
    global score_representer_registered
    if not score_representer_registered:
        from .clustering.internal import ClusterScore

        ScoreDumper.add_representer(
            ClusterScore,
            lambda dumper, data: dumper.represent_mapping(
                "tag:yaml.org,2002:map", data.__dict__
            ),
        )
        score_representer_registered = True

    yaml.dump(
        data,
        stream,
        Dumper=ScoreDumper,
        default_flow_style=False,
    )
