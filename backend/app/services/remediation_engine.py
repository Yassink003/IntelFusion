"""
Moteur de plans de remédiation flexibles — templates YAML + conformité loi 05-20 / 09-08.

Le LLM (Groq/Llama) ne décide PAS des étapes : il reformule et priorise
à partir du plan déterministe généré depuis les templates inspectables.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Literal

import yaml
from loguru import logger
from pydantic import BaseModel, Field

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "data" / "remediation_templates"

IncidentType = Literal["cve_exploitation", "ransomware", "data_leak", "phishing_bec", "ddos"]
Criticality = Literal["low", "medium", "high", "critical"]


class RemediationContext(BaseModel):
    incident_type: IncidentType
    sector: str | None = None
    is_oiv: bool = False
    asset_criticality: Criticality = "medium"
    cve_id: str | None = None
    involve_personal_data: bool = False


class RemediationStep(BaseModel):
    order: int
    text: str
    origin: str  # base | conditional | compliance_loi_05_20 | compliance_loi_09_08
    condition: str | None = None


class RemediationPlan(BaseModel):
    incident_type: str
    context: RemediationContext
    steps: list[RemediationStep]
    priority_actions: list[str] = Field(default_factory=list)
    legal_notes: list[str] = Field(default_factory=list)
    llm_summary: str | None = None
    template_file: str | None = None
    engine: str = "remediation_engine_v1"


def _safe_eval_condition(expr: str, ctx: RemediationContext) -> bool:
    """
    Évalue une condition simple du YAML de façon sûre (AST limité).
    Exemples supportés :
      is_oiv == true
      sector == 'finance'
      asset_criticality == 'critical'
      asset_criticality in ['high', 'critical']
      cve_id != null
      involve_personal_data == true
    """
    env = {
        "is_oiv": ctx.is_oiv,
        "sector": (ctx.sector or "").lower() if ctx.sector else None,
        "asset_criticality": ctx.asset_criticality,
        "cve_id": ctx.cve_id,
        "involve_personal_data": ctx.involve_personal_data,
        "true": True,
        "false": False,
        "null": None,
        "True": True,
        "False": False,
        "None": None,
    }
    expr = (expr or "").strip()
    # Normaliser YAML bool
    expr = expr.replace("== true", "== True").replace("== false", "== False")
    expr = expr.replace("!= null", "!= None").replace("== null", "== None")
    try:
        tree = ast.parse(expr, mode="eval")
        for node in ast.walk(tree):
            if isinstance(node, (
                ast.Expression, ast.BoolOp, ast.UnaryOp, ast.Compare,
                ast.Name, ast.Load, ast.Constant, ast.List, ast.Tuple,
                ast.And, ast.Or, ast.Not, ast.Eq, ast.NotEq, ast.In, ast.NotIn,
                ast.Is, ast.IsNot,
            )):
                continue
            # Python 3.11+ ast.Constant covers str/num/None
            raise ValueError(f"Expression non autorisée: {type(node)}")
        return bool(eval(compile(tree, "<cond>", "eval"), {"__builtins__": {}}, env))  # noqa: S307
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Condition YAML ignorée « {expr} »: {exc}")
        return False


def _load_template(incident_type: str) -> dict[str, Any]:
    path = TEMPLATES_DIR / f"{incident_type}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Template manquant: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def generate_remediation_plan(ctx: RemediationContext, use_llm: bool = True) -> RemediationPlan:
    tpl = _load_template(ctx.incident_type)
    steps: list[RemediationStep] = []
    order = 1

    for text in tpl.get("base_steps") or []:
        steps.append(RemediationStep(order=order, text=text, origin="base"))
        order += 1

    for block in tpl.get("conditional_steps") or []:
        cond = block.get("condition") or ""
        if _safe_eval_condition(cond, ctx):
            steps.append(
                RemediationStep(
                    order=order,
                    text=block.get("step") or "",
                    origin="conditional",
                    condition=cond,
                )
            )
            order += 1

    legal_notes: list[str] = []

    # Couche conformité légale automatique (loi 05-20 / 09-08)
    has_dgssi = any("DGSSI" in s.text or "05-20" in s.text for s in steps)
    if ctx.is_oiv and not has_dgssi:
        steps.append(
            RemediationStep(
                order=order,
                text="Déclarer l'incident à la DGSSI/maCERT sous le délai réglementaire (loi 05-20)",
                origin="compliance_loi_05_20",
            )
        )
        order += 1
        legal_notes.append("OIV — obligation de déclaration DGSSI (loi 05-20).")
    elif ctx.is_oiv:
        legal_notes.append("OIV — étape DGSSI déjà présente via template.")

    has_cndp = any("CNDP" in s.text or "09-08" in s.text for s in steps)
    if ctx.involve_personal_data and not has_cndp:
        steps.append(
            RemediationStep(
                order=order,
                text="Notification CNDP (loi 09-08) — documenter le périmètre des personnes concernées",
                origin="compliance_loi_09_08",
            )
        )
        order += 1
        legal_notes.append("Données personnelles — notification CNDP (loi 09-08).")
    elif ctx.involve_personal_data:
        legal_notes.append("Données personnelles — étape CNDP déjà présente via template.")

    # Re-number
    for i, s in enumerate(steps, 1):
        s.order = i

    # Priorité horaire : 3 premières actions (base + conditional critiques)
    priority = [s.text for s in steps[:3]]

    llm_summary = None
    if use_llm:
        try:
            from app.services import groq_client
            if groq_client.is_configured():
                prompt = (
                    f"Contexte incident Maroc:\n"
                    f"- Type: {ctx.incident_type}\n"
                    f"- Secteur: {ctx.sector}\n"
                    f"- OIV (loi 05-20): {ctx.is_oiv}\n"
                    f"- Criticité asset: {ctx.asset_criticality}\n"
                    f"- CVE: {ctx.cve_id or 'n/a'}\n"
                    f"- Données personnelles: {ctx.involve_personal_data}\n\n"
                    f"Étapes déterministes du plan:\n"
                    + "\n".join(f"{s.order}. {s.text}" for s in steps)
                    + "\n\nRédige en français (max 180 mots) :\n"
                    "1) une synthèse claire pour une PME non-experte\n"
                    "2) les 3 actions à faire DANS L'HEURE (numérotées)\n"
                    "Ne modifie pas le fond des étapes ; reformule et priorise seulement."
                )
                llm_summary = groq_client.chat_completion(
                    "Tu es un conseiller SOC Maroc. Tu expliques un plan de remédiation "
                    "déjà calculé — tu ne inventes pas d'étapes hors liste.",
                    prompt,
                    temperature=0.3,
                )
                if llm_summary and llm_summary.startswith("[GROQ"):
                    llm_summary = None
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"LLM summary skip: {exc}")
            llm_summary = None

    if not llm_summary:
        llm_summary = (
            f"Plan {ctx.incident_type} — {len(steps)} étapes. "
            f"Dans l'heure : (1) {priority[0] if priority else '—'} ; "
            f"(2) {priority[1] if len(priority) > 1 else '—'} ; "
            f"(3) {priority[2] if len(priority) > 2 else '—'}."
        )

    return RemediationPlan(
        incident_type=ctx.incident_type,
        context=ctx,
        steps=steps,
        priority_actions=priority,
        legal_notes=legal_notes,
        llm_summary=llm_summary,
        template_file=f"{ctx.incident_type}.yaml",
    )


def list_templates() -> list[str]:
    return sorted(p.stem for p in TEMPLATES_DIR.glob("*.yaml"))
