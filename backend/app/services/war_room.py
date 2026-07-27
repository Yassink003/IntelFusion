"""
War Room Narrative — construction d'une timeline d'incident et rapports board.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models.expert import Expert
from app.models.ops import IncidentTicket
from app.models.threat import ThreatEvent
from app.services import groq_client
from app.services.enrichment import correlate_ioc

NARRATOR_SYSTEM = """Tu es le narrateur SOC de la War Room VIGIL.
Tu parles comme un brief live d'incident (phrases courtes, horodatées, tense).
Pas de jargon inutile. Français. Maximum 90 mots."""

BOARD_SYSTEM = """Tu rédiges un rapport exécutif (board) d'incident cybersécurité.
Structure Markdown stricte :
# Rapport board — [titre]
## Situation
## Impact business
## Actions en cours
## Décisions demandées
## Prochaines 24h
Ton factuel, 220 mots max, français."""


def _clock(base: datetime, minutes: int) -> str:
    return (base + timedelta(minutes=minutes)).strftime("%H:%M")


def build_scenario(db: Session, seed_ioc: str | None = None) -> dict[str, Any]:
    """Assemble une timeline à partir des données live + enrichissement."""
    now = datetime.utcnow()
    ioc = seed_ioc or "185.220.101.47"
    enrichment = correlate_ioc(ioc)

    threat = (
        db.query(ThreatEvent)
        .filter(ThreatEvent.severity.in_(["critical", "high"]))
        .order_by(ThreatEvent.collected_at.desc())
        .first()
    )
    expert = (
        db.query(Expert)
        .filter(Expert.is_active.is_(True), Expert.status != "offline")
        .order_by(Expert.status.asc())
        .first()
    )
    ticket = (
        db.query(IncidentTicket)
        .filter(IncidentTicket.status != "resolved")
        .order_by(IncidentTicket.created_at.desc())
        .first()
    )

    cve = threat.cve_id if threat else "CVE-2026-44102"
    asset = (threat.asset if threat and threat.asset else "poste-finance-12")
    expert_name = expert.name if expert else "Sofia Moreau"
    expert_logo = getattr(expert, "logo_key", "siren") if expert else "siren"
    expert_color = expert.avatar_color if expert else "#5b8def"
    severity = enrichment.get("severity") or (threat.severity if threat else "critical")
    risk = enrichment.get("risk_score", 82)

    events = [
        {
            "id": "e1",
            "t_offset_sec": 0,
            "clock": _clock(now, -42),
            "phase": "detect",
            "icon": "radar",
            "title": "Détection IOC",
            "detail": f"Indicateur {ioc} ({enrichment.get('type')}) signalé sur le périmètre.",
            "meta": {"ioc": ioc, "type": enrichment.get("type")},
        },
        {
            "id": "e2",
            "t_offset_sec": 2.2,
            "clock": _clock(now, -38),
            "phase": "enrich",
            "icon": "hex",
            "title": "Corrélation multi-sources",
            "detail": (
                f"VT / OTX / MISP → score {risk}/100 · sévérité {severity} · "
                f"{enrichment.get('malicious_sources', 0)} source(s) malveillante(s)."
            ),
            "meta": {"risk_score": risk, "severity": severity, "stix": enrichment.get("stix")},
        },
        {
            "id": "e3",
            "t_offset_sec": 4.4,
            "clock": _clock(now, -31),
            "phase": "asset",
            "icon": "server",
            "title": "Asset impacté",
            "detail": f"Propagation estimée vers « {asset} » — segment finance / identité.",
            "meta": {"asset": asset, "cve": cve},
        },
        {
            "id": "e4",
            "t_offset_sec": 6.6,
            "clock": _clock(now, -22),
            "phase": "threat",
            "icon": "alert",
            "title": "Menace liée",
            "detail": (
                f"{cve} — {(threat.title if threat else 'RCE reverse-proxy')} "
                f"[{(threat.source if threat else 'NVD')}]"
            ),
            "meta": {"cve": cve, "source": threat.source if threat else "NVD"},
        },
        {
            "id": "e5",
            "t_offset_sec": 8.8,
            "clock": _clock(now, -12),
            "phase": "expert",
            "icon": "expert",
            "title": "Escalade expert",
            "detail": f"Handoff vers {expert_name} (DFIR / containment).",
            "meta": {
                "expert": expert_name,
                "logo_key": expert_logo,
                "avatar_color": expert_color,
                "expert_id": expert.id if expert else None,
            },
        },
        {
            "id": "e6",
            "t_offset_sec": 11.0,
            "clock": _clock(now, -4),
            "phase": "ticket",
            "icon": "ticket",
            "title": "Ticket SLA P1",
            "detail": (
                f"{(ticket.title if ticket else 'Incident War Room — containment')} · "
                f"priorité {(ticket.priority if ticket else 'P1')} · SLA 4h."
            ),
            "meta": {
                "ticket_id": ticket.id if ticket else None,
                "priority": ticket.priority if ticket else "P1",
                "status": ticket.status if ticket else "assigned",
            },
        },
        {
            "id": "e7",
            "t_offset_sec": 13.2,
            "clock": _clock(now, 0),
            "phase": "contain",
            "icon": "shield",
            "title": "Containment en cours",
            "detail": "Isolation réseau, reset sessions, surveillance EDR active.",
            "meta": {"actions": ["isolate", "revoke_sessions", "edr_watch"]},
        },
    ]

    return {
        "id": f"wr-{now.strftime('%Y%m%d%H%M%S')}",
        "title": "War Room — Intrusion finance",
        "subtitle": "Narrative live · IOC → asset → expert → ticket",
        "severity": severity,
        "risk_score": risk,
        "ioc": ioc,
        "asset": asset,
        "cve": cve,
        "expert": expert_name,
        "started_at": now.isoformat() + "Z",
        "events": events,
        "status": "active",
    }


def narrate_step(scenario: dict, event_id: str) -> dict:
    """Génère une phrase de brief live pour un événement de la timeline."""
    event = next((e for e in scenario.get("events", []) if e["id"] == event_id), None)
    if not event:
        return {"line": "Événement inconnu.", "event_id": event_id}

    prompt = (
        f"Incident: {scenario.get('title')}\n"
        f"Sévérité: {scenario.get('severity')} · score {scenario.get('risk_score')}\n"
        f"Horloge: {event['clock']}\n"
        f"Phase: {event['phase']} — {event['title']}\n"
        f"Détail: {event['detail']}\n"
        f"Contexte: IOC={scenario.get('ioc')} asset={scenario.get('asset')} CVE={scenario.get('cve')}\n"
        "Rédige UNE seule réplique de narrateur War Room (1-3 phrases)."
    )
    line = groq_client.chat_completion(NARRATOR_SYSTEM, prompt)
    if not groq_client.is_configured() or line.startswith("[GROQ"):
        line = (
            f"{event['clock']} — {event['title']}. {event['detail']} "
            f"Statut War Room : {scenario.get('severity', 'critical').upper()}."
        )
    return {"event_id": event_id, "clock": event["clock"], "line": line, "phase": event["phase"]}


def generate_board_report(scenario: dict, narrative_lines: list[str] | None = None) -> dict:
    """Rapport exécutif Markdown pour le board."""
    lines = narrative_lines or []
    context = (
        f"Titre: {scenario.get('title')}\n"
        f"IOC: {scenario.get('ioc')}\n"
        f"Asset: {scenario.get('asset')}\n"
        f"CVE: {scenario.get('cve')}\n"
        f"Expert: {scenario.get('expert')}\n"
        f"Sévérité: {scenario.get('severity')} · score {scenario.get('risk_score')}\n"
        f"Timeline:\n"
        + "\n".join(f"- {e['clock']} {e['title']}: {e['detail']}" for e in scenario.get("events", []))
        + ("\nNarration:\n" + "\n".join(f"- {l}" for l in lines) if lines else "")
    )
    md = groq_client.chat_completion(BOARD_SYSTEM, context)
    if not groq_client.is_configured() or md.startswith("[GROQ"):
        md = _fallback_board_md(scenario)
    return {
        "title": scenario.get("title"),
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "markdown": md,
        "severity": scenario.get("severity"),
        "risk_score": scenario.get("risk_score"),
    }


def _fallback_board_md(scenario: dict) -> str:
    return f"""# Rapport board — {scenario.get('title')}

## Situation
Incident **{scenario.get('severity')}** détecté sur l'IOC `{scenario.get('ioc')}`,
corrélé multi-sources (score {scenario.get('risk_score')}/100). Lien probable avec `{scenario.get('cve')}`.

## Impact business
Asset exposé : **{scenario.get('asset')}** (périmètre finance / identité). Risque d'exfiltration
et d'interruption des opérations métier.

## Actions en cours
- Isolation réseau et surveillance EDR
- Escalade expert **{scenario.get('expert')}**
- Ticket SLA P1 ouvert dans VIGIL

## Décisions demandées
1. Valider le containment élargi (segment finance)
2. Autoriser communication utilisateurs si phishing associé
3. Trancher sur notification régulateur / cyber-assurance

## Prochaines 24h
Containment complet, forensics mémoire, reset credentials privilégiés, rapport post-incident.
"""
