from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .analyzer import analyze_file
from .report import write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Analyse des fichiers logs pour détecter des comportements suspects.",
    )
    parser.add_argument("--input", required=True, help="Chemin du fichier log à analyser")
    parser.add_argument("--json", help="Chemin de sortie du rapport JSON")
    parser.add_argument("--html", help="Chemin de sortie du rapport HTML")
    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Nombre d'échecs de connexion depuis une même IP avant alerte brute force",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists() or not input_path.is_file():
        print(f"[ERREUR] Fichier introuvable: {input_path}")
        return 1

    result = analyze_file(input_path, failed_login_threshold=args.threshold)
    summary = result["summary"]

    print("\n=== LOG ANALYZER ===")
    print(f"Fichier: {result['file']}")
    print(f"Lignes analysées: {summary['total_lines']}")
    print(f"Événements détectés: {summary['total_findings']}")

    if summary["categories"]:
        print("\nCatégories:")
        for category, count in sorted(summary["categories"].items()):
            print(f"- {category}: {count}")

    if summary["top_ips"]:
        print("\nTop IP suspectes:")
        for item in summary["top_ips"]:
            print(f"- {item['ip']}: {item['count']} événement(s)")

    print("\nRecommandations:")
    for rec in summary["recommendations"]:
        print(f"- {rec}")

    if args.json:
        path = write_json_report(result, args.json)
        print(f"\nRapport JSON écrit: {path}")

    if args.html:
        path = write_html_report(result, args.html)
        print(f"Rapport HTML écrit: {path}")

    if not args.json and not args.html:
        print("\nAucun fichier de rapport demandé. Utilisez --json et/ou --html pour exporter.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
