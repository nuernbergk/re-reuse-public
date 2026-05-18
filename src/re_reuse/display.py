import pickle
from pathlib import Path
from typing import Any

from rich.table import Table

from .shared.ui import console


def display_clusterings(clustering_dir: str, best_k: int | None = None):
    """
    Load all clusters.yaml files from clustering_dir and display
    a rich table comparing their evaluation scores.
    """
    clustering_path = Path(clustering_dir)
    pickle_files = sorted(clustering_path.rglob("clusters_sc.pickle"))

    if not pickle_files:
        console.log("[red]No clustering results found.[/red]")
        return

    # Load names and scores from lightweight YAML files (no pickle needed)
    rows: list[tuple[str, dict[str, Any]]] = []
    for pf in pickle_files:
        with pf.open("rb") as f:
            scores: dict[str, Any] = pickle.load(f)
        name = pf.parent.parent.name + "/" + pf.parent.name
        rows.append((name, scores))

    if not rows:
        console.log("[red]No scored clustering results found.[/red]")
        return

    # Determine score columns: all keys that have scalar (int/float) values
    aliases = {
        "medoid silhouette score": "silhouette",
        "number of singletons": "sngltns",
        "number of clusters": "clstrs",
        "number of pruned clusters": "pruned",
        "average name score": "name",
        "average bytestring score": "bytes",
        "average decompile score": "decomp",
        "average string sets score": "strs",
        "average binary score": "bin div",
        "total score": "total",
        "total penalized": "penalized",
    }
    score_keys = aliases.keys()
    ordering = [
        "total penalized",
        "average name score",
        "average decompile score",
        "average string sets score",
    ]

    # Find best (max) and worst (min) value per column
    best: dict[str, float] = {}
    worst: dict[str, float] = {}
    for key in score_keys:
        values: list[float] = [scores[key] for _, scores in rows]
        best[key] = max(values)
        worst[key] = min(values)

    lower_is_better = [
        "number of pruned clusters",
        "number of singletons",
    ]

    # Sort rows by the ordering columns, highest first
    rows.sort(key=lambda r: tuple(r[1].get(k, 0) for k in ordering), reverse=True)

    # Keep only the top k rows
    if best_k is not None:
        rows = rows[:best_k]

    # Build the table
    table = Table(title="Clustering Scores", show_lines=True, expand=True)
    table.add_column("name", style="bold", no_wrap=False, overflow="fold")
    for key in score_keys:
        header = aliases[key]
        table.add_column(header, justify="right", ratio=1)

    for name, scores in rows:
        cells = [name]
        for key in score_keys:
            val = scores[key]
            text = f"{val:.4f}" if isinstance(val, float) else str(val)
            if best[key] == worst[key]:
                cells.append(text)
            elif val == best[key]:
                if key in lower_is_better:
                    cells.append(f"[bold red]{text}[/bold red]")
                else:
                    cells.append(f"[bold green]{text}[/bold green]")
            elif val == worst[key]:
                if key in lower_is_better:
                    cells.append(f"[bold green]{text}[/bold green]")
                else:
                    cells.append(f"[bold red]{text}[/bold red]")
            else:
                cells.append(text)
        table.add_row(*cells)

    console.print(table)
