"""
Service de reverse engineering / analyse de fichiers suspects.

- scan_with_yara : reellement fonctionnel si des regles .yar sont fournies.
- scan_with_clamav : stub (necessite clamd installe et en cours d'execution).
"""
from pathlib import Path

from loguru import logger

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "yara_rules"


def scan_with_yara(file_path: str) -> list[dict]:
    try:
        import yara
    except ImportError:
        logger.warning("yara-python non installe.")
        return []

    if not RULES_DIR.exists() or not any(RULES_DIR.glob("*.yar")):
        logger.info("Aucune regle YARA trouvee dans yara_rules/.")
        return []

    rule_files = {p.stem: str(p) for p in RULES_DIR.glob("*.yar")}
    rules = yara.compile(filepaths=rule_files)
    matches = rules.match(file_path)
    return [{"rule": m.rule, "tags": m.tags} for m in matches]


def scan_with_clamav(file_path: str) -> dict:
    """Stub : necessite un daemon clamd actif (clamd + pyclamd ou socket direct)."""
    raise NotImplementedError("ClamAV non branche : demarre clamd et connecte pyclamd.")


def analyze_file(file_path: str) -> dict:
    yara_matches = scan_with_yara(file_path)
    return {
        "file": file_path,
        "yara_matches": yara_matches,
        "verdict": "suspicious" if yara_matches else "no_match",
    }
