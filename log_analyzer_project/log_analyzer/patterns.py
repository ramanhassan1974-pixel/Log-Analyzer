from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Pattern


@dataclass(frozen=True)
class DetectionPattern:
    name: str
    category: str
    severity: str
    regex: Pattern[str]
    description: str


PATTERNS: list[DetectionPattern] = [
    DetectionPattern(
        name="failed_password",
        category="authentication_failed",
        severity="medium",
        regex=re.compile(r"Failed password for (?:invalid user )?(?P<user>[\w.-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE),
        description="Échec d'authentification SSH détecté.",
    ),
    DetectionPattern(
        name="invalid_user",
        category="invalid_user",
        severity="medium",
        regex=re.compile(r":\s+Invalid user (?P<user>[\w.-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE),
        description="Tentative de connexion avec un utilisateur invalide.",
    ),
    DetectionPattern(
        name="sudo_command",
        category="privileged_command",
        severity="low",
        regex=re.compile(r"sudo: .*COMMAND=(?P<command>.+)$", re.IGNORECASE),
        description="Commande exécutée avec sudo.",
    ),
    DetectionPattern(
        name="sudoers_violation",
        category="privilege_escalation",
        severity="high",
        regex=re.compile(r"user .* is not in the sudoers file", re.IGNORECASE),
        description="Tentative de privilège sudo non autorisée.",
    ),
    DetectionPattern(
        name="su_failed",
        category="privilege_escalation",
        severity="high",
        regex=re.compile(r"su: Authentication failure", re.IGNORECASE),
        description="Échec d'élévation de privilèges avec su.",
    ),
    DetectionPattern(
        name="kernel_error",
        category="system_error",
        severity="medium",
        regex=re.compile(r"kernel:.*(?:segfault|panic|general protection fault)", re.IGNORECASE),
        description="Erreur critique du noyau détectée.",
    ),
    DetectionPattern(
        name="service_failure",
        category="service_failure",
        severity="medium",
        regex=re.compile(r"(?:systemd|service).*?(?:failed|failure|crash|fatal)", re.IGNORECASE),
        description="Échec ou crash d'un service détecté.",
    ),
    DetectionPattern(
        name="web_sql_injection",
        category="web_attack",
        severity="high",
        regex=re.compile(r"(?:UNION\s+SELECT|SELECT\s+\*\s+FROM|\bOR\b\s+1=1|information_schema)", re.IGNORECASE),
        description="Motif ressemblant à une injection SQL détecté.",
    ),
    DetectionPattern(
        name="web_path_traversal",
        category="web_attack",
        severity="high",
        regex=re.compile(r"\.\./|%2e%2e%2f|/etc/passwd", re.IGNORECASE),
        description="Tentative probable de directory traversal détectée.",
    ),
    DetectionPattern(
        name="malware_keyword",
        category="malware_indicator",
        severity="critical",
        regex=re.compile(r"(?:ransomware|reverse shell|meterpreter|c2 beacon|malware detected)", re.IGNORECASE),
        description="Indicateur textuel de malware ou de C2 détecté.",
    ),
]
