"""
Correlation & Knowledge Graph Engine + Search / Cases / Reports agrégés.
"""
from __future__ import annotations

import json
from collections import defaultdict

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.cfi import FraudCampaign, FraudReport
from app.models.threat import ThreatEvent
from app.services.cfi_pipeline import report_to_dict

router = APIRouter(prefix="/knowledge", tags=["knowledge-graph"])


def _loads(raw, default=None):
    if not raw:
        return default if default is not None else []
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default if default is not None else []


@router.get("/graph")
def knowledge_graph(db: Session = Depends(get_db), limit_threats: int = 25, limit_reports: int = 40):
    """
    Graphe de connaissance : nœuds (threat, fraud, campaign, ioc, domain)
    et arêtes (mentions / belongs_to / shares_ioc / related_cve).
    """
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add_node(nid: str, label: str, ntype: str, meta: dict | None = None):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label[:80], "type": ntype, "meta": meta or {}}

    # Threats (CTI)
    threats = (
        db.query(ThreatEvent)
        .order_by(ThreatEvent.collected_at.desc())
        .limit(limit_threats)
        .all()
    )
    for t in threats:
        tid = f"threat:{t.id}"
        add_node(tid, t.cve_id or t.title[:40], "threat", {
            "severity": t.severity,
            "source": t.source,
        })
        if t.cve_id:
            cid = f"cve:{t.cve_id}"
            add_node(cid, t.cve_id, "cve", {"severity": t.severity})
            edges.append({"source": tid, "target": cid, "relation": "identified_as"})
        if t.source:
            sid = f"source:{t.source}"
            add_node(sid, t.source, "feed")
            edges.append({"source": tid, "target": sid, "relation": "from_feed"})

    # Fraud reports + campaigns
    reports = (
        db.query(FraudReport)
        .order_by(FraudReport.created_at.desc())
        .limit(limit_reports)
        .all()
    )
    ioc_to_reports: dict[str, list[str]] = defaultdict(list)

    for r in reports:
        rid = f"fraud:{r.id}"
        add_node(rid, (r.fraud_type or "fraud")[:40], "fraud", {
            "severity": r.severity,
            "risk_score": r.risk_score,
            "channel": r.channel,
        })
        if r.campaign_id:
            camp_id = f"campaign:{r.campaign_id}"
            camp = db.query(FraudCampaign).filter(FraudCampaign.id == r.campaign_id).first()
            add_node(camp_id, camp.name if camp else r.campaign_id[:8], "campaign", {
                "fraud_type": camp.fraud_type if camp else None,
                "report_count": camp.report_count if camp else None,
            })
            edges.append({"source": rid, "target": camp_id, "relation": "belongs_to"})

        for ioc in _loads(r.extracted_iocs):
            if not isinstance(ioc, dict):
                continue
            val = (ioc.get("value") or "").strip()
            if not val:
                continue
            iid = f"ioc:{val.lower()}"
            add_node(iid, val[:50], ioc.get("type") or "ioc")
            edges.append({"source": rid, "target": iid, "relation": "mentions"})
            ioc_to_reports[val.lower()].append(rid)

        for url in _loads(r.extracted_urls):
            iid = f"ioc:{url.lower()}"
            add_node(iid, url[:50], "url")
            edges.append({"source": rid, "target": iid, "relation": "mentions"})
            ioc_to_reports[url.lower()].append(rid)

    # Shared IOC edges between fraud reports
    for val, rids in ioc_to_reports.items():
        uniq = list(dict.fromkeys(rids))
        if len(uniq) < 2:
            continue
        for i in range(len(uniq) - 1):
            edges.append({
                "source": uniq[i],
                "target": uniq[i + 1],
                "relation": "shares_ioc",
                "ioc": val[:80],
            })

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "threats": len(threats),
            "frauds": len(reports),
        },
    }


@router.get("/search")
def unified_search(q: str = Query(..., min_length=2), db: Session = Depends(get_db)):
    like = f"%{q}%"
    threats = (
        db.query(ThreatEvent)
        .filter(
            (ThreatEvent.title.ilike(like))
            | (ThreatEvent.description.ilike(like))
            | (ThreatEvent.cve_id.ilike(like))
        )
        .limit(15)
        .all()
    )
    frauds = (
        db.query(FraudReport)
        .filter(
            (FraudReport.raw_content.ilike(like))
            | (FraudReport.fraud_type.ilike(like))
            | (FraudReport.extracted_iocs.ilike(like))
            | (FraudReport.investigation_report.ilike(like))
        )
        .limit(15)
        .all()
    )
    campaigns = (
        db.query(FraudCampaign)
        .filter(
            (FraudCampaign.name.ilike(like))
            | (FraudCampaign.summary.ilike(like))
            | (FraudCampaign.shared_iocs.ilike(like))
        )
        .limit(10)
        .all()
    )
    return {
        "query": q,
        "threats": [
            {
                "id": t.id,
                "title": t.title,
                "cve_id": t.cve_id,
                "severity": t.severity,
                "source": t.source,
                "kind": "threat",
            }
            for t in threats
        ],
        "frauds": [
            {
                "id": r.id,
                "fraud_type": r.fraud_type,
                "severity": r.severity,
                "risk_score": r.risk_score,
                "snippet": (r.raw_content or "")[:140],
                "kind": "fraud",
            }
            for r in frauds
        ],
        "campaigns": [
            {
                "id": c.id,
                "name": c.name,
                "fraud_type": c.fraud_type,
                "report_count": c.report_count,
                "kind": "campaign",
            }
            for c in campaigns
        ],
    }


@router.get("/cases")
def list_cases(limit: int = 50, db: Session = Depends(get_db)):
    """Cases = signalements fraude traités comme dossiers d'investigation."""
    rows = db.query(FraudReport).order_by(FraudReport.created_at.desc()).limit(limit).all()
    return [
        {
            **report_to_dict(r),
            "case_id": f"CASE-{r.id[:8].upper()}",
            "title": r.fraud_type or "Fraud case",
        }
        for r in rows
    ]


@router.get("/reports")
def list_reports(limit: int = 40, db: Session = Depends(get_db)):
    """Rapports d'investigation générés (fraude) + résumé campagnes."""
    fraud_reports = (
        db.query(FraudReport)
        .filter(FraudReport.investigation_report.isnot(None))
        .order_by(FraudReport.updated_at.desc())
        .limit(limit)
        .all()
    )
    campaigns = (
        db.query(FraudCampaign)
        .filter(FraudCampaign.cti_report.isnot(None))
        .order_by(FraudCampaign.last_seen.desc())
        .limit(20)
        .all()
    )
    items = []
    for r in fraud_reports:
        items.append({
            "id": r.id,
            "kind": "fraud_investigation",
            "title": f"Rapport CFI — {r.fraud_type or 'fraude'}",
            "severity": r.severity,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "markdown": r.investigation_report,
        })
    for c in campaigns:
        items.append({
            "id": c.id,
            "kind": "campaign_cti",
            "title": f"Rapport campagne — {c.name}",
            "severity": "high",
            "created_at": c.last_seen.isoformat() if c.last_seen else None,
            "markdown": c.cti_report,
        })
    items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return items[:limit]


@router.get("/architecture")
def architecture():
    return {
        "platform": "AI Cyber Intelligence Platform",
        "brand": "IntelFusion",
        "layers": [
            {"id": "dashboard", "name": "Dashboard"},
            {
                "id": "intelligence",
                "name": "Intelligence",
                "children": ["Threat Intelligence", "Fraud Intelligence"],
            },
            {"id": "graph", "name": "Correlation & Knowledge Graph Engine"},
            {"id": "analyst", "name": "AI Cyber Analyst (Chatbot)"},
            {
                "id": "workspace",
                "name": "Workspace",
                "children": ["Reports", "Search", "Cases"],
            },
        ],
    }
