"""
Command-line interface for re-reuse.
"""

import argparse
from pathlib import Path

from .clustering import clustering_workflow
from .create import create_project_from_binaries
from .db import query_interactive
from .display import display_clusterings
from .do_renames import do_renames
from .mcp_server import run_mcp_server
from .shared.ui import console
from .summarize import summarize
from .templates import Template


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="TODO",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""TODO""",
    )
    _ = parser.add_argument(
        "action",
        choices=[
            "create",
            "summarize",
            "cluster",
            "display",
            "query",
            "do-renames",
            "mcp",
        ],
    )

    _ = parser.add_argument(
        "binary",
        type=str,
        help="Path to the raw binary file",
        nargs="?",
    )
    _ = parser.add_argument(
        "project", type=str, help="Name of the Ghidra project", nargs="?"
    )

    _ = parser.add_argument(
        "--project-dir",
        type=str,
        default="./ghidra_projects",
        help="Directory to store Ghidra projects (default: ./ghidra_projects)",
    )
    _ = parser.add_argument(
        "--include-dir",
        type=str,
        default="./include",
        help="Includable yaml files",
    )
    _ = parser.add_argument(
        "--template",
        type=str,
        default=None,
        help="Name of template to apply from templates/ folder",
    )
    _ = parser.add_argument(
        "--templates-dir",
        type=str,
        default="./templates",
        help="Directory containing templates (default: ./templates)",
    )

    _ = parser.add_argument(
        "--pattern",
        type=str,
        default=None,
        help=(
            "Glob pattern selecting multiple binaries to import into the same "
            "project (e.g. 'folder/**/*.bin'). Mutually exclusive with the "
            "positional binary argument."
        ),
    )
    _ = parser.add_argument(
        "--analyses-dir",
        type=str,
        help="Directory to save and retrieve analysis files (default: analyses/)",
        default="./analyses",
    )
    _ = parser.add_argument(
        "--clustering-dir",
        type=str,
        help="Directory to save clustering output files (default: clustering/)",
        default="./clustering",
    )
    _ = parser.add_argument(
        "--prune-functions",
        action="store_true",
        help="Skip auto-named functions (FUN_xxxxxxxx) during clustering",
    )
    _ = parser.add_argument(
        "--precomputed-distances",
        action="store_true",
        help="Use precomputed distance matrix from clustering_dir/distance_matrix.npy",
    )
    _ = parser.add_argument(
        "--skip-done",
        action="store_true",
        help="Skip computation for clusters that already have a clusters.pickle file",
    )
    _ = parser.add_argument(
        "--redo-evaluation",
        action="store_true",
        help="Recompute evaluation scores for already-computed clusterings (use with --skip-done)",
    )
    _ = parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=1,
        help="Number of concurrent clustering jobs (default: 1)",
    )
    _ = parser.add_argument(
        "--stop-after",
        type=int,
        default=1000,
        help="Stop clustering after this many iterations",
    )
    _ = parser.add_argument(
        "--config-file",
        type=str,
        default=None,
        help="YAML file specifying a single coefficient configuration (metric: value) to use instead of searching",
    )
    _ = parser.add_argument(
        "-M",
        type=float,
        default=1.5,
        help="Max cluster count multiplier (max_clusters = M * mean_functions_per_binary, default: 1.5)",
    )

    _ = parser.add_argument(
        "--best-k",
        type=int,
        default=None,
        help="Only display the top k rows (sorted by ordering columns)",
    )
    _ = parser.add_argument(
        "--run-rename-rules",
        action="store_true",
        help="run renaming rules even during analysis",
    )

    args = parser.parse_args()

    if args.action == "mcp":
        run_mcp_server()
        return
    elif args.action == "query":
        query_interactive(args.analyses_dir)
        return
    elif args.action == "display":
        display_clusterings(args.clustering_dir, best_k=args.best_k)
        return
    elif args.action == "do-renames":
        do_renames(args.project_dir, args.binary, args.analyses_dir)
        return

    if args.action == "create":
        # When --pattern is supplied, only a project name is needed positionally,
        # so a single positional is taken as the project name.
        if args.pattern and args.binary and not args.project:
            args.project = args.binary
            args.binary = None

        if args.pattern and args.binary:
            console.log(
                "[red]Error![/red] Pass either a positional binary or --pattern, "
                "not both."
            )
            exit(1)
        if not args.project:
            console.log("[red]Error![/red] Missing project name!")
            exit(1)
        if not args.binary and not args.pattern:
            console.log("[red]Error![/red] Missing binary (positional) or --pattern.")
            exit(1)

    if args.template:
        selected_template = Template.select_template(
            Path(args.templates_dir), args.template, Path(args.include_dir)
        )
    else:
        selected_template = Template.select_template_interactive(
            Path(args.templates_dir), Path(args.include_dir)
        )

    if args.action == "create":
        if args.pattern:
            binary_paths = sorted(Path().glob(args.pattern))
            binary_paths = [p for p in binary_paths if p.is_file()]
            if not binary_paths:
                console.log(
                    f"[yellow]Pattern matched no files: {args.pattern}[/yellow]"
                )
                return
            console.log(f"Pattern matched {len(binary_paths)} files")
        else:
            assert args.binary
            binary_paths = [Path(args.binary)]

        create_project_from_binaries(
            binary_paths=binary_paths,
            project_name=args.project,
            project_dir=args.project_dir,
            template=selected_template,
            analyses_dir=args.analyses_dir,
        )
    elif args.action == "summarize":
        summarize(
            args.project_dir,
            args.analyses_dir,
            template=selected_template,
            run_rename_rules=args.run_rename_rules,
        )
    elif args.action == "cluster":
        config_file = None
        if args.config_file:
            config_file = Path(args.config_file)
            if not config_file.exists():
                console.log(f"[red]Error![/red] Config file not found: {config_file}")
                exit(1)
        clustering_workflow(
            args.analyses_dir,
            args.clustering_dir,
            selected_template,
            prune_functions=args.prune_functions,
            use_precomputed=args.precomputed_distances,
            skip_done=args.skip_done,
            redo_evaluation=args.redo_evaluation,
            jobs=args.jobs,
            stop_after=args.stop_after,
            config_file=config_file,
            m=args.M,
        )


if __name__ == "__main__":
    main()
