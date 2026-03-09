from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def write_json_report(result: dict[str, Any], output_path: str | Path) -> Path:
    output = Path(output_path)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return output


def _badge_class(severity: str) -> str:
    return {
        "low": "badge-low",
        "medium": "badge-medium",
        "high": "badge-high",
        "critical": "badge-critical",
    }.get(severity, "badge-low")


def write_html_report(result: dict[str, Any], output_path: str | Path) -> Path:
    output = Path(output_path)
    summary = result["summary"]
    findings = result["findings"]

    cards = []
    for key, value in summary["categories"].items():
        cards.append(f"<div class='card'><h3>{html.escape(key)}</h3><p>{value}</p></div>")

    rows = []
    for item in findings:
        severity = html.escape(item["severity"])
        line_number = "-" if item["line_number"] is None else str(item["line_number"])
        rows.append(
            "<tr>"
            f"<td>{line_number}</td>"
            f"<td>{html.escape(item.get('timestamp') or '-')}</td>"
            f"<td><span class='badge {_badge_class(item['severity'])}'>{severity}</span></td>"
            f"<td>{html.escape(item['category'])}</td>"
            f"<td>{html.escape(item.get('ip') or '-')}</td>"
            f"<td>{html.escape(item.get('user') or '-')}</td>"
            f"<td>{html.escape(item['description'])}</td>"
            f"<td><code>{html.escape(item['raw_line'])}</code></td>"
            "</tr>"
        )

    recommendations = "".join(f"<li>{html.escape(text)}</li>" for text in summary["recommendations"])

    html_doc = f"""<!DOCTYPE html>
<html lang='fr'>
<head>
  <meta charset='UTF-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1.0'>
  <title>Log Analyzer Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}
    h1, h2, h3 {{ margin-top: 0; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 16px; box-shadow: 0 8px 20px rgba(0,0,0,0.25); }}
    table {{ width: 100%; border-collapse: collapse; background: #111827; border-radius: 12px; overflow: hidden; }}
    th, td {{ padding: 12px; border-bottom: 1px solid #1f2937; vertical-align: top; text-align: left; }}
    th {{ background: #1e293b; }}
    code {{ white-space: pre-wrap; word-break: break-word; color: #cbd5e1; }}
    .badge {{ padding: 4px 8px; border-radius: 999px; font-size: 12px; font-weight: bold; display: inline-block; }}
    .badge-low {{ background: #1d4ed8; }}
    .badge-medium {{ background: #b45309; }}
    .badge-high {{ background: #dc2626; }}
    .badge-critical {{ background: #7c3aed; }}
    ul {{ line-height: 1.7; }}
    .muted {{ color: #94a3b8; }}
  </style>
</head>
<body>
  <div class='container'>
    <h1>Rapport Log Analyzer</h1>
    <p class='muted'>Fichier analysé: {html.escape(result.get('file', 'N/A'))}</p>

    <h2>Résumé</h2>
    <div class='grid'>
      <div class='card'><h3>Lignes analysées</h3><p>{summary['total_lines']}</p></div>
      <div class='card'><h3>Événements détectés</h3><p>{summary['total_findings']}</p></div>
      {''.join(cards)}
    </div>

    <div class='card'>
      <h2>Recommandations</h2>
      <ul>{recommendations}</ul>
    </div>

    <h2>Détails</h2>
    <table>
      <thead>
        <tr>
          <th>Ligne</th>
          <th>Horodatage</th>
          <th>Sévérité</th>
          <th>Catégorie</th>
          <th>IP</th>
          <th>Utilisateur</th>
          <th>Description</th>
          <th>Ligne brute</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows) if rows else "<tr><td colspan='8'>Aucune anomalie détectée.</td></tr>"}
      </tbody>
    </table>
  </div>
</body>
</html>
"""
    output.write_text(html_doc, encoding="utf-8")
    return output
