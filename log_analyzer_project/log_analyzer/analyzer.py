from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .patterns import PATTERNS
from .utils import extract_ip, extract_timestamp

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _safe_read_lines(path: Path) -> list[str]:
    for encoding in ("utf-8", "latin-1", "cp1252"):
        try:
            return path.read_text(encoding=encoding).splitlines()
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError("unknown", b"", 0, 1, "Impossible de lire le fichier avec les encodages supportés")


def analyze_lines(lines: list[str], failed_login_threshold: int = 3) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    categories = Counter()
    severities = Counter()
    ip_counter = Counter()
    failed_by_ip = Counter()
    failed_by_user = Counter()
    noisy_errors = Counter()

    for line_number, line in enumerate(lines, start=1):
        timestamp = extract_timestamp(line)
        generic_ip = extract_ip(line)

        lowered = line.lower()
        if "error" in lowered or "failed" in lowered or "fatal" in lowered:
            noisy_errors[line.strip()] += 1

        for pattern in PATTERNS:
            match = pattern.regex.search(line)
            if not match:
                continue

            groups = match.groupdict()
            ip = groups.get("ip") or generic_ip
            user = groups.get("user")

            finding = {
                "line_number": line_number,
                "timestamp": timestamp,
                "severity": pattern.severity,
                "category": pattern.category,
                "pattern": pattern.name,
                "description": pattern.description,
                "ip": ip,
                "user": user,
                "raw_line": line.strip(),
            }
            findings.append(finding)
            categories[pattern.category] += 1
            severities[pattern.severity] += 1

            if ip:
                ip_counter[ip] += 1
            if pattern.name in {"failed_password", "invalid_user"}:
                if ip:
                    failed_by_ip[ip] += 1
                if user:
                    failed_by_user[user] += 1

    for ip, count in failed_by_ip.items():
        if count >= failed_login_threshold:
            findings.append(
                {
                    "line_number": None,
                    "timestamp": None,
                    "severity": "high",
                    "category": "brute_force_suspected",
                    "pattern": "failed_login_threshold",
                    "description": f"{count} échecs de connexion depuis la même IP.",
                    "ip": ip,
                    "user": None,
                    "raw_line": f"Agrégation: {count} échecs depuis {ip}",
                }
            )
            categories["brute_force_suspected"] += 1
            severities["high"] += 1

    repeated_errors: list[dict[str, Any]] = []
    for line_text, count in noisy_errors.items():
        if count >= 5:
            repeated_errors.append({"line": line_text, "count": count})

    repeated_errors.sort(key=lambda x: x["count"], reverse=True)
    findings.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["line_number"] or 10**9), reverse=True)

    top_ips = [{"ip": ip, "count": count} for ip, count in ip_counter.most_common(10)]
    top_users = [{"user": user, "count": count} for user, count in failed_by_user.most_common(10)]

    recommendations = []
    if failed_by_ip:
        recommendations.append("Vérifier les IP avec plusieurs échecs de connexion et envisager un blocage temporaire (fail2ban, firewall, WAF).")
    if categories.get("privilege_escalation"):
        recommendations.append("Contrôler les permissions sudo/su et auditer les comptes concernés par les tentatives d'élévation de privilèges.")
    if categories.get("web_attack"):
        recommendations.append("Inspecter les logs applicatifs et activer des règles de filtrage contre les requêtes malveillantes (WAF, validation d'entrée).")
    if categories.get("malware_indicator"):
        recommendations.append("Isoler immédiatement la machine ou le service concerné et lancer une investigation de compromission.")
    if repeated_errors:
        recommendations.append("Traiter les erreurs répétitives afin d'identifier un service instable ou une configuration cassée.")
    if not recommendations:
        recommendations.append("Aucun signal critique agrégé. Continuer la surveillance et enrichir les règles regex selon votre environnement.")

    summary = {
        "total_lines": len(lines),
        "total_findings": len(findings),
        "categories": dict(categories),
        "severities": dict(severities),
        "top_ips": top_ips,
        "top_users": top_users,
        "repeated_errors": repeated_errors[:10],
        "recommendations": recommendations,
    }

    return {"summary": summary, "findings": findings}


def analyze_file(path: str | Path, failed_login_threshold: int = 3) -> dict[str, Any]:
    file_path = Path(path)
    lines = _safe_read_lines(file_path)
    result = analyze_lines(lines, failed_login_threshold=failed_login_threshold)
    result["file"] = str(file_path)
    return result
