"""Interface en ligne de commande de la porte de contrôle.

Codes de sortie :
  0  succès ou avertissement
  1  échec : au moins un constat bloquant
  2  erreur : rapport, politique ou exceptions invalides (fail-closed),
     envoi à l'API impossible (upload), SARIF invalides (merge-sarif)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

from . import __version__
from .parsers import PARSERS, ReportError, load_report
from .policy import Decision, PolicyError, evaluate, load_exceptions, load_policy
from .report import github_annotations, to_json, to_markdown
from .sarif import SarifError, merge_files
from .upload import TOKEN_ENV, UploadError, upload

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "config" / "policy.toml"
EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 2


def _report_arg(value: str) -> tuple[str | None, Path]:
    """`chemin` ou `outil=chemin`."""
    tool, sep, path = value.partition("=")
    if sep and tool in PARSERS:
        return tool, Path(path)
    return None, Path(value)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secgate", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--version", action="version", version=f"secgate {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="normaliser des rapports et appliquer la politique")
    ev.add_argument(
        "--report",
        "-r",
        action="append",
        type=_report_arg,
        required=True,
        metavar="[OUTIL=]CHEMIN",
        help="rapport JSON d'un scanner (répétable)",
    )
    ev.add_argument(
        "--source-root",
        type=Path,
        default=Path("."),
        help="racine du dépôt analysé (empreintes SAST plus stables)",
    )
    ev.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ev.add_argument("--exceptions", type=Path, help="fichier d'exceptions ; ignoré s'il n'existe pas")
    ev.add_argument("--output-json", type=Path, help="écrire le résultat normalisé complet")
    ev.add_argument("--summary-md", type=Path, help="ajouter le résumé Markdown à ce fichier")
    ev.add_argument(
        "--github-annotations",
        action="store_true",
        help="émettre des annotations ::error/::warning pour GitHub Actions",
    )
    ev.add_argument("--today", type=dt.date.fromisoformat, help=argparse.SUPPRESS)

    up = sub.add_parser(
        "upload",
        help="envoyer secgate.json à l'API de la plateforme",
        description=f"Le jeton d'envoi est lu dans la variable {TOKEN_ENV}.",
    )
    up.add_argument("report", type=Path, help="fichier produit par evaluate --output-json")
    up.add_argument("--url", required=True, help="adresse de l'API, ex. https://devsecops.example.org")
    up.add_argument("--source-root", type=Path, help="dépôt analysé : complète commit et branche hors CI")

    ms = sub.add_parser("merge-sarif", help="réunir les SARIF d'un même outil en une seule analyse")
    ms.add_argument("inputs", type=Path, nargs="+", metavar="SARIF")
    ms.add_argument("--output", "-o", type=Path, required=True)
    return p


def _context() -> dict[str, str | None]:
    keys = (
        "GITHUB_REPOSITORY",
        "GITHUB_SHA",
        "GITHUB_REF",
        "GITHUB_EVENT_NAME",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
    )
    return {k.removeprefix("GITHUB_").lower(): os.environ.get(k) for k in keys}


def cmd_evaluate(args: argparse.Namespace) -> int:
    today = args.today or dt.date.today()
    policy = load_policy(args.policy)
    exceptions = []
    if args.exceptions and args.exceptions.exists():
        exceptions = load_exceptions(args.exceptions, policy, today)

    findings = []
    for tool, path in args.report:
        findings += load_report(path, tool, args.source_root.resolve())

    ev = evaluate(findings, policy, exceptions, today)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(to_json(ev, _context()), indent=2, ensure_ascii=False))
    markdown = to_markdown(ev)
    if args.summary_md:
        with args.summary_md.open("a", encoding="utf-8") as fh:
            fh.write(markdown)
    if args.github_annotations:
        print("\n".join(github_annotations(ev)))
    print(markdown)
    return EXIT_FAIL if ev.decision is Decision.FAIL else EXIT_OK


def cmd_upload(args: argparse.Namespace) -> int:
    result = upload(args.report, args.url, args.source_root)
    state = "enregistré" if result.get("created") else "déjà reçu"
    line = f"Scan n°{result['scan_id']} {state}."
    if result.get("base_scan_id") is not None:
        line += (
            f" Par rapport au scan n°{result['base_scan_id']} : {result['new_count']} nouveau(x), "
            f"{result['fixed_count']} corrigé(s)."
        )
    print(line)
    return EXIT_OK


def cmd_merge_sarif(args: argparse.Namespace) -> int:
    count = merge_files(args.inputs, args.output)
    print(f"{len(args.inputs)} SARIF réunis dans {args.output} ({count} résultat(s)).")
    return EXIT_OK


COMMANDS = {"evaluate": cmd_evaluate, "upload": cmd_upload, "merge-sarif": cmd_merge_sarif}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (ReportError, PolicyError, UploadError, SarifError) as exc:
        print(f"secgate: erreur : {exc}", file=sys.stderr)
        return EXIT_ERROR
