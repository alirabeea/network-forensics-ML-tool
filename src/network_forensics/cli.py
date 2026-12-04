"""Offline project command-line interface."""

import argparse
import json
import logging
from pathlib import Path
from zipfile import BadZipFile
import sys

from network_forensics.data.acquire import CAPTURES, acquire
from network_forensics.data.cicids import prepare, save_prepared, write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.evaluation.pcap import evaluate_pcap
from network_forensics.extraction.flows import Limits
from network_forensics.forensics.report import export, restore_analysis
from network_forensics.inference.analysis import analyze


def _reference_options(command):
    command.add_argument("--capture", type=Path, required=True)
    command.add_argument("--dataset", type=Path, required=True)
    command.add_argument("--reference-prefix", default="Monday")
    command.add_argument("--timezone", default="America/Halifax")
    command.add_argument("--timestamp-resolution", choices=["second", "minute"], default="second")
    command.add_argument("--clock-shift-hours", type=int, choices=[0, 12], default=0)
    command.add_argument("--output", type=Path, required=True)


def _analysis_options(command):
    command.add_argument("--capture", type=Path, required=True)
    command.add_argument("--model", type=Path, required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--threshold", type=float)
    command.add_argument("--signatures", action="store_true", help="Also run the configured offline Suricata engine")
    defaults = Limits()
    for name in ("max_bytes", "max_packets", "max_flows"):
        command.add_argument(f"--{name.replace('_', '-')}", type=int, default=getattr(defaults, name))


def parser():
    root = argparse.ArgumentParser(prog="cs565-forensics", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    download = commands.add_parser("acquire", help="Acquire pinned original CIC-IDS2017 materials")
    download.add_argument("--output", default="data/raw", type=Path)
    download.add_argument("--capture", action="append", choices=CAPTURES, default=[])
    download.add_argument("--captures-only", action="store_true")

    prep = commands.add_parser("prepare", help="Validate and prepare original labeled flows")
    prep.add_argument("--dataset", type=Path, required=True)
    prep.add_argument("--output", type=Path, required=True)
    prep.add_argument("--source-url")
    prep.add_argument("--limit", type=int, default=100_000, help="0 uses all eligible rows")
    prep.add_argument("--seed", type=int, default=565)
    prep.add_argument("--exclude-capture", action="append", default=None, help="Repeat for each held-out filename prefix")

    schema = commands.add_parser("verify-schema", help="Compare extraction against original reference flows")
    _reference_options(schema)

    trainer = commands.add_parser("train", help="Fit and tune models and score untouched holdouts")
    trainer.add_argument("--prepared", type=Path, required=True)
    trainer.add_argument("--output", type=Path, required=True)
    trainer.add_argument("--models", type=Path, required=True)
    trainer.add_argument("--compatibility", type=Path, required=True)
    trainer.add_argument("--protocol", choices=["both", "standard", "grouped"], default="both")
    trainer.add_argument("--seed", type=int, default=565)
    trainer.add_argument("--budget", type=int, default=5)
    trainer.add_argument("--jobs", type=int, default=1)
    trainer.add_argument("--max-fpr", type=float, default=0.01)
    trainer.add_argument("--min-recall", type=float, default=0.95)
    trainer.add_argument("--model", action="append", choices=["logistic_regression", "random_forest", "hist_gradient_boosting"])

    capture_trainer = commands.add_parser("train-by-capture", help="Train experimental models on separate CIC recording days")
    for name in ("prepared", "manifest", "compatibility", "output"):
        capture_trainer.add_argument(f"--{name}", type=Path, required=True)

    evaluator = commands.add_parser("evaluate", help="Recompute evaluation metrics and generate figures")
    evaluator.add_argument("--run", type=Path, required=True)
    evaluator.add_argument("--output", type=Path, required=True)

    pcap = commands.add_parser("evaluate-pcap", help="Evaluate held-out raw PCAP with paired original labels")
    _reference_options(pcap)
    pcap.add_argument("--model", type=Path, required=True)

    _analysis_options(commands.add_parser("analyze", help="Extract, classify, and export a raw capture"))
    _analysis_options(commands.add_parser("demo", help="Run the raw capture demonstration from the terminal"))
    exporter = commands.add_parser("export", help="Regenerate exports from a saved analysis")
    exporter.add_argument("--analysis", type=Path, required=True)
    exporter.add_argument("--output", type=Path, required=True)
    return root


def _run(args):
    command = args.command
    if command == "acquire":
        if args.captures_only and not args.capture:
            raise ValueError("Select at least one --capture with --captures-only.")
        acquire(args.output, archive=not args.captures_only, captures=args.capture)
    elif command == "prepare":
        dataset, provenance = prepare(
            args.dataset, limit=args.limit or None, seed=args.seed,
            exclude=args.exclude_capture or ("Monday", "Tuesday"), source_url=args.source_url,
        )
        save_prepared(dataset, provenance, args.output)
        print(f"Prepared {len(dataset):,} labeled rows at {args.output}.")
    elif command == "verify-schema":
        schema, _, _ = compare_reference(
            args.capture, args.dataset, args.reference_prefix, args.timezone,
            resolution=args.timestamp_resolution, clock_shift_hours=args.clock_shift_hours,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        write_json(args.output, schema)
        print(f"{schema['structurally_matched_pairs']:,} paired flows. Schema verified: {schema['verified']}.")
        if not schema["verified"]:
            raise ValueError(f"Reference coverage or feature agreement was below the verification gate. See {args.output}.")
    elif command == "train":
        from network_forensics.models.training import MODEL_NAMES, train
        train(
            args.prepared, args.output, args.models, compatibility=args.compatibility, protocol=args.protocol,
            seed=args.seed, budget=args.budget, jobs=args.jobs, max_fpr=args.max_fpr,
            min_recall=args.min_recall, model_names=args.model or MODEL_NAMES,
        )
    elif command == "train-by-capture":
        from network_forensics.models.capture_training import train_by_capture
        result = train_by_capture(args.prepared, args.manifest, args.compatibility, args.output)
        print(json.dumps({"selected_model": result["selected_model"]}))
    elif command == "evaluate":
        from network_forensics.evaluation.reporting import build_evaluation
        metrics = build_evaluation(args.run, args.output)
        print(metrics.loc[metrics["threshold_rule"].eq("selected"), ["protocol", "model", "f1", "recall", "fpr"]].to_string(index=False))
    elif command == "evaluate-pcap":
        result = evaluate_pcap(
            args.capture, args.dataset, args.model, args.output, member_prefix=args.reference_prefix,
            resolution=args.timestamp_resolution, timezone=args.timezone, clock_shift_hours=args.clock_shift_hours,
        )
        print(json.dumps({key: value for key, value in result.items() if key != "comparison"}, indent=2))
    elif command in ("analyze", "demo"):
        if command == "demo":
            print(f"Analyzing {args.capture.name} with {args.model.stem}", flush=True)
        with args.capture.open("rb") as source:
            result = analyze(
                source, args.capture.name, args.model, threshold=args.threshold, signatures=args.signatures,
                limits=Limits(args.max_bytes, args.max_packets, args.max_flows),
            )
        export(result, args.output)
        print(json.dumps(result.summary, indent=2))
        if command == "demo":
            print(f"Investigation report: {args.output / 'report.html'}")
    elif command == "export":
        export(restore_analysis(args.analysis), args.output)
        print(f"Exports written to {args.output}.")


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parser().parse_args(argv)
    try:
        _run(args)
    except (OSError, ValueError, KeyError, BadZipFile) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
