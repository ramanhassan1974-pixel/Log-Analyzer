# Log Analyzer

Outil Python permettant d'analyser des fichiers logs afin d'identifier des comportements suspects.

## Stack

- Python
- regex
- analyse fichiers logs

## Fonctionnalités

- Détection d'échecs d'authentification SSH
- Détection de brute force simple par seuil d'échecs depuis une même IP
- Détection de tentatives d'élévation de privilèges (`sudo`, `su`)
- Détection de motifs d'attaque web (SQL injection, directory traversal)
- Détection d'erreurs système et d'indicateurs de malware
- Génération d'un rapport JSON et/ou HTML
- Aucun package externe requis pour exécuter le projet

## Structure du projet

```bash
log_analyzer_project/
├── log_analyzer/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   ├── cli.py
│   ├── patterns.py
│   ├── report.py
│   └── utils.py
├── samples/
│   └── system_sample.log
├── tests/
│   └── test_analyzer.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Installation

```bash
git clone <ton-repo-github>
cd log_analyzer_project
python -m venv .venv
```

### Windows PowerShell

```powershell
.\.venv\Scripts\Activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Linux / macOS

```bash
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Utilisation

### Analyse simple

```bash
python -m log_analyzer --input samples/system_sample.log
```

### Analyse + export JSON

```bash
python -m log_analyzer --input samples/system_sample.log --json report.json
```

### Analyse + export HTML

```bash
python -m log_analyzer --input samples/system_sample.log --html report.html
```

### Analyse complète

```bash
python -m log_analyzer --input samples/system_sample.log --json report.json --html report.html
```

## Exemple de sortie console

```text
=== LOG ANALYZER ===
Fichier: samples/system_sample.log
Lignes analysées: 11
Événements détectés: 11

Catégories:
- authentication_failed: 3
- brute_force_suspected: 1
- invalid_user: 1
- malware_indicator: 1
- privilege_escalation: 1
- privileged_command: 1
- service_failure: 1
- system_error: 1
- web_attack: 2
```

## Ajouter tes propres règles regex

Les règles sont dans `log_analyzer/patterns.py`.

Exemple de règle :

```python
DetectionPattern(
    name="custom_rule",
    category="custom_category",
    severity="medium",
    regex=re.compile(r"ton motif ici", re.IGNORECASE),
    description="Description de ta règle.",
)
```

## Lancer les tests

```bash
python -m unittest discover -s tests -v
```

## Idée portfolio

Sur ton site, tu peux mettre cette description :

**Log Analyzer (Python)**

Outil Python permettant d'analyser des fichiers logs afin d'identifier automatiquement des comportements suspects, comme des échecs de connexion, des tentatives de brute force, des élévations de privilèges ou des attaques web simples.

**Technologies :** Python, regex, analyse de logs, reporting JSON/HTML

## Conseils GitHub

- Ajoute une capture d'écran du rapport HTML dans ton `README`
- Fais un commit propre : `Initial commit - functional log analyzer`
- Ajoute ensuite une version 1.1 avec de nouvelles règles regex
- Évite de mettre des logs réels sensibles dans le dépôt

## Licence

Projet sous licence MIT.
