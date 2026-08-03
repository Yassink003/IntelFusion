"""
Exports multi-formats d'un rapport CFI : PDF, JSON, CSV, Markdown, HTML, STIX 2.1.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from fastapi.responses import Response

from app.services.cfi_pipeline import report_to_dict


EXPORT_FORMATS = ("pdf", "json", "csv", "markdown", "html", "stix", "debug")
LOGO_PATH = Path(__file__).resolve().parent.parent / "static" / "intelfusion-logo.png"


def _features(data: dict) -> dict:
    return data.get("features") or (data.get("pipeline") or {}).get("features") or {}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _logo_data_uri() -> str:
    if not LOGO_PATH.exists():
        return ""
    raw = LOGO_PATH.read_bytes()
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:image/png;base64,{b64}"

def export_json(data: dict) -> bytes:
    payload = {
        "meta": {
            "product": "IntelFusion",
            "report_type": "Cyber Fraud Intelligence — Investigation Report",
            "tlp": "AMBER",
            "generated_at": _now(),
            "format": "json",
        },
        "report": data,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def export_debug_json(data: dict) -> bytes:
    """
    Export JSON de debug scientifique (soutenance) :
    facteurs bruts, preuves, poids, formules, intégrité score.
    """
    feat = _features(data)
    score = feat.get("score_detail") or {}
    debug = feat.get("debug_scoring") or {}
    factors = debug.get("factors") or score.get("factors") or []
    baseline = float(
        debug.get("baseline") if debug.get("baseline") is not None else score.get("baseline") or 25
    )
    factors_sum = round(sum(float(f.get("points") or 0) for f in factors), 1)
    total = float(debug.get("total") if debug.get("total") is not None else score.get("total") or 0)
    payload = {
        "meta": {
            "product": "IntelFusion",
            "format": "debug",
            "purpose": "traçabilité scientifique — facteurs / preuves / formules",
            "generated_at": _now(),
            "report_id": data.get("id"),
            "tlp": "AMBER",
        },
        "scoring": {
            "formula": (feat.get("scoring_methodology") or score.get("methodology") or {}).get("formula"),
            "baseline": baseline,
            "factors_sum": factors_sum,
            "baseline_plus_sum": round(baseline + factors_sum, 1),
            "total_displayed": total,
            "max": debug.get("max") or score.get("max") or 100,
            "integrity_ok": abs((baseline + factors_sum) - total) < 0.05,
            "engine": score.get("engine"),
            "level": score.get("level"),
            "severity": score.get("severity"),
        },
        "factors": [
            {
                "key": f.get("key") or f.get("name"),
                "points": f.get("points"),
                "weight_max": f.get("weight_max"),
                "reason": f.get("reason"),
                "methodology": f.get("methodology"),
                "evidence_excerpt": f.get("evidence_excerpt"),
                "detection_source": f.get("detection_source") or f.get("evidence_ref"),
                "has_proof": (
                    bool(str(f.get("evidence_excerpt") or "").strip())
                    if float(f.get("points") or 0) > 0
                    else True
                ),
            }
            for f in factors
        ],
        "informational_notes": debug.get("informational_notes") or score.get("informational_notes") or [],
        "methodology": feat.get("scoring_methodology") or score.get("methodology"),
        "confidence": feat.get("confidence"),
        "auth_assessment": feat.get("auth_assessment"),
        "campaign_stats": {
            "confidence_percent": (feat.get("campaign_stats") or {}).get("confidence_percent"),
            "confidence_display": (feat.get("campaign_stats") or {}).get("confidence_display"),
            "confidence_formula": (feat.get("campaign_stats") or {}).get("confidence_formula"),
            "matched_reports": (feat.get("campaign_stats") or {}).get("matched_reports"),
        },
        "impersonation": (feat.get("evidence_engine") or {}).get("impersonation"),
        "extraction": (feat.get("evidence_engine") or {}).get("extraction"),
        "expert_analysis": feat.get("expert_analysis"),
        "rules_validation": {
            "every_positive_factor_has_proof": all(
                bool(str(f.get("evidence_excerpt") or "").strip())
                for f in factors
                if float(f.get("points") or 0) > 0
            ),
            "no_invented_default_confidence": (
                (feat.get("confidence") or {}).get("percent") is None
                or bool((feat.get("confidence") or {}).get("formula"))
            ),
            "score_normalized_100": float(debug.get("max") or score.get("max") or 100) == 100.0,
        },
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def export_markdown(data: dict) -> bytes:
    feat = _features(data)
    md = data.get("investigation_report") or "# Rapport CFI\n\n_Rapport non généré._\n"
    exec_card = feat.get("executive_card") or {}
    auth = feat.get("auth_assessment") or {}
    ti = feat.get("threat_intelligence") or {}
    camp = feat.get("campaign_stats") or {}
    ttps = feat.get("ttps") or {}

    auth_lines = "\n".join(
        f"| {r.get('element')} | {r.get('result')} | "
        f"{r.get('confidence_display') or (str(r.get('confidence')) + '%' if r.get('confidence') is not None else 'indéterminée')} | "
        f"{(r.get('explanation') or '')[:180]} |"
        for r in (auth.get("rows") or [])
    )
    ttp_lines = "\n".join(
        f"- `{p.get('technique_id')}` {p.get('technique')} ({p.get('tactic')}) — {p.get('procedure')}"
        for p in (ttps.get("procedures") or [])
    )
    extra = f"""

## Executive Card
- **{exec_card.get('headline')}** · Verdict `{exec_card.get('verdict')}` · Score {exec_card.get('risk_score')}/100
- Confiance {exec_card.get('confidence_percent') if exec_card.get('confidence_percent') is not None else 'indéterminée'} · Impact {exec_card.get('impact')}
- {exec_card.get('executive_summary')}

## Évaluation technique
| Élément | Résultat | Confiance | Explication |
| --- | --- | --- | --- |
{auth_lines or '| — | — | — | — |'}

## Threat Intelligence
Sources: {', '.join(ti.get('sources') or [])}
OpenPhish listed: {ti.get('openphish', {}).get('listed')} · IOC: {ti.get('ioc_count')}

## TTPs
{ttp_lines or '_N/A_'}

## Statistiques de campagne
- Campagne: {camp.get('campaign_name') or 'isolée'}
- Matches: {camp.get('matched_reports')} · IOC partagés: {camp.get('shared_iocs_count')}
- Confiance: {camp.get('confidence_display') or 'indéterminée'}

---
"""
    header = (
        f"---\n"
        f"title: IntelFusion CFI Report\n"
        f"id: {data.get('id')}\n"
        f"severity: {data.get('severity')}\n"
        f"score: {data.get('risk_score')}\n"
        f"tlp: AMBER\n"
        f"generated: {_now()}\n"
        f"---\n\n"
    )
    return (header + extra + md).encode("utf-8")


def export_csv(data: dict) -> bytes:
    feat = _features(data)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "key", "value"])
    w.writerow(["meta", "report_id", data.get("id")])
    w.writerow(["meta", "fraud_type", data.get("fraud_type")])
    w.writerow(["meta", "channel", data.get("channel")])
    w.writerow(["meta", "severity", data.get("severity")])
    w.writerow(["meta", "risk_score", data.get("risk_score")])
    w.writerow(["meta", "status", data.get("status")])
    w.writerow(["meta", "created_at", data.get("created_at")])
    why = feat.get("why_fraudulent") or {}
    w.writerow(["why", "verdict", why.get("verdict")])
    w.writerow(["why", "answer", why.get("answer")])
    conf = feat.get("confidence") or {}
    w.writerow(["confidence", "percent", conf.get("percent")])
    impact = feat.get("potential_impact") or {}
    w.writerow(["impact", "overall", impact.get("overall")])
    w.writerow(["impact", "summary", impact.get("summary")])
    for e in feat.get("evidence") or []:
        w.writerow(["evidence", e.get("id"), f"[{e.get('strength')}] {e.get('statement')}"])
    for ioc in feat.get("iocs_enriched") or data.get("extracted_iocs") or []:
        if isinstance(ioc, dict):
            w.writerow(["ioc", ioc.get("type"), ioc.get("value")])
        else:
            w.writerow(["ioc", "raw", ioc])
    for a in ((feat.get("soc_actions") or {}).get("immediate") or []):
        w.writerow(["soc_action", a.get("id"), f"{a.get('priority')} | {a.get('action')}"])
    for tech in ((feat.get("attack") or {}).get("techniques") or []):
        w.writerow(["attack", tech.get("id"), f"{tech.get('name')} ({tech.get('tactic')})"])
    for r in ((feat.get("auth_assessment") or {}).get("rows") or []):
        w.writerow(["auth_assessment", r.get("element"), f"{r.get('result')} | {r.get('confidence')}%"])
    for p in ((feat.get("ttps") or {}).get("procedures") or []):
        w.writerow(["ttp", p.get("technique_id"), f"{p.get('technique')} | {p.get('procedure')}"])
    camp = feat.get("campaign_stats") or {}
    w.writerow(["campaign", "name", camp.get("campaign_name")])
    w.writerow(["campaign", "matched_reports", camp.get("matched_reports")])
    w.writerow(["campaign", "shared_iocs", camp.get("shared_iocs_count")])
    return buf.getvalue().encode("utf-8-sig")


def export_html(data: dict) -> bytes:
    feat = _features(data)
    why = feat.get("why_fraudulent") or {}
    score = feat.get("score_detail") or {}
    impact = feat.get("potential_impact") or {}
    soc = feat.get("soc_actions") or {}
    conf = feat.get("confidence") or {}
    md = escape(data.get("investigation_report") or "")
    evidence_html = "".join(
        f"<li><strong>{escape(str(e.get('id')))}</strong> "
        f"[{escape(str(e.get('strength')))}] {escape(str(e.get('statement')))}</li>"
        for e in (feat.get("evidence") or [])
    )
    ioc_html = "".join(
        f"<tr><td>{escape(str(i.get('type')))}</td><td><code>{escape(str(i.get('value')))}</code></td>"
        f"<td>{escape(str(i.get('risk')))}</td></tr>"
        for i in (feat.get("iocs_enriched") or [])
        if isinstance(i, dict)
    )
    soc_html = "".join(
        f"<li><span class='prio'>{escape(str(a.get('priority')))}</span> "
        f"<strong>{escape(str(a.get('id')))}</strong> — {escape(str(a.get('action')))} "
        f"<em>({escape(str(a.get('owner')))})</em></li>"
        for a in (soc.get("immediate") or []) + (soc.get("containment") or [])
    )
    logo_uri = _logo_data_uri()
    logo_html = (
        f'<img class="brand-logo" src="{logo_uri}" alt="IntelFusion"/>'
        if logo_uri
        else '<div class="brand-fallback">INTELFUSION</div>'
    )
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8"/>
<title>IntelFusion CFI Report — {escape(str(data.get('id', '')[:8]))}</title>
<style>
  :root {{ --ink:#1a1d26; --muted:#5c6370; --accent:#3d9eff; --line:#e5e7eb; --bg:#f4f7fb; --navy:#061321; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; color: var(--ink); background: var(--bg); margin: 0; }}
  .sheet {{ max-width: 920px; margin: 32px auto; background: #fff; box-shadow: 0 8px 40px rgba(6,19,33,.1); }}
  .banner {{ background: linear-gradient(120deg,#061321,#0a1e33 55%,#0c2a45); color:#eef5fc; padding: 22px 36px; display:flex; align-items:center; justify-content:space-between; gap:20px; }}
  .brand-logo {{ height: 72px; width: auto; display:block; }}
  .brand-fallback {{ font-weight:700; letter-spacing:.12em; font-size:18px; }}
  .banner-meta h1 {{ margin: 0 0 6px; font-size: 18px; letter-spacing: .02em; font-weight:600; }}
  .meta {{ font-size: 12px; opacity: .85; font-family: Consolas, monospace; }}
  .tlp {{ display:inline-block; background:#f59e0b; color:#061321; font-weight:700; padding:2px 8px; border-radius:3px; font-size:11px; margin-bottom:8px; }}
  .body {{ padding: 28px 36px 40px; }}
  h2 {{ font-size: 13px; text-transform: uppercase; letter-spacing: .08em; color: var(--accent); border-bottom: 2px solid var(--line); padding-bottom: 6px; margin-top: 28px; }}
  .grid {{ display:grid; grid-columns: repeat(4,1fr); grid-template-columns: repeat(4,1fr); gap:12px; margin: 16px 0; }}
  .kpi {{ border:1px solid var(--line); padding:12px; border-radius:8px; }}
  .kpi b {{ display:block; font-size:20px; }}
  .kpi span {{ font-size:11px; color:var(--muted); text-transform:uppercase; }}
  .why {{ background:#eff6ff; border-left:4px solid var(--accent); padding:14px 16px; margin: 12px 0; }}
  table {{ width:100%; border-collapse: collapse; font-size: 13px; }}
  td, th {{ border:1px solid var(--line); padding:8px; text-align:left; }}
  th {{ background:#f3f4f6; }}
  .prio {{ background:#061321; color:#fff; font-size:10px; padding:2px 6px; border-radius:3px; margin-right:6px; }}
  pre.md {{ white-space: pre-wrap; font-family: Georgia, serif; font-size: 13.5px; line-height: 1.55; color:#374151; background:#fafafa; padding:16px; border:1px solid var(--line); }}
  footer {{ font-size:11px; color:var(--muted); padding: 12px 36px 24px; border-top:1px solid var(--line); }}
</style>
</head>
<body>
<div class="sheet">
  <div class="banner">
    {logo_html}
    <div class="banner-meta" style="text-align:right">
      <div class="tlp">TLP:AMBER</div>
      <h1>Cyber Fraud Intelligence Report</h1>
      <div class="meta">Report ID {escape(str(data.get('id')))} · Generated {_now()}</div>
    </div>
  </div>
  <div class="body">
    <div class="grid">
      <div class="kpi"><span>Severity</span><b>{escape(str(data.get('severity')))}</b></div>
      <div class="kpi"><span>Risk score</span><b>{escape(str(data.get('risk_score')))}</b></div>
      <div class="kpi"><span>Confidence</span><b>{escape(str(conf.get('percent')))}%</b></div>
      <div class="kpi"><span>Impact</span><b>{escape(str(impact.get('overall')))}</b></div>
    </div>
    <h2>Pourquoi frauduleux ?</h2>
    <div class="why"><strong>{escape(str(why.get('verdict') or ''))}</strong> — {escape(str(why.get('answer') or ''))}</div>
    <h2>Classification</h2>
    <p>{escape(str((feat.get('classification') or {}).get('label') or data.get('fraud_type')))} · canal {escape(str(data.get('channel')))}</p>
    <h2>Preuves</h2>
    <ul>{evidence_html or '<li>Aucune</li>'}</ul>
    <h2>IOC enrichis</h2>
    <table><thead><tr><th>Type</th><th>Valeur</th><th>Risque</th></tr></thead><tbody>{ioc_html}</tbody></table>
    <h2>Impact potentiel</h2>
    <p>{escape(str(impact.get('summary') or ''))}</p>
    <h2>Actions SOC</h2>
    <p>SLA: {escape(str(soc.get('sla') or ''))}</p>
    <ul>{soc_html}</ul>
    <h2>Score détaillé</h2>
    <p>Total {escape(str(score.get('total')))}/100</p>
    <h2>Rapport narratif</h2>
    <pre class="md">{md}</pre>
  </div>
  <footer>IntelFusion CTI/CFI · Document généré automatiquement · Ne pas diffuser hors périmètre TLP:AMBER</footer>
</div>
</body>
</html>"""
    return html.encode("utf-8")


def export_stix(data: dict) -> bytes:
    """Bundle STIX 2.1 (indicators + campaign + relationships)."""
    feat = _features(data)
    now = _now()
    bundle_id = f"bundle--{uuid.uuid4()}"
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'intelfusion.local')}"
    report_uuid = data.get("id") or str(uuid.uuid4())
    indicator_ids = []
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "IntelFusion CTI",
            "identity_class": "organization",
            "sectors": ["technology"],
        }
    ]

    for ioc in feat.get("iocs_enriched") or data.get("extracted_iocs") or []:
        if not isinstance(ioc, dict):
            continue
        val = ioc.get("value") or ""
        typ = ioc.get("type") or "unknown"
        if not val:
            continue
        if typ == "url":
            pattern = f"[url:value = '{val}']"
        elif typ == "domain":
            pattern = f"[domain-name:value = '{val}']"
        elif typ in ("ipv4", "ip"):
            pattern = f"[ipv4-addr:value = '{val}']"
        elif typ == "phone":
            pattern = f"[phone-number:value = '{val}']"
        else:
            pattern = f"[x-intelfusion-ioc:value = '{val}']"
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, val.lower())}"
        indicator_ids.append(ind_id)
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"CFI IOC — {typ}",
            "description": f"Extrait du signalement {report_uuid}",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "created_by_ref": identity_id,
            "labels": [data.get("fraud_type") or "fraud", "cfi", "morocco"],
            "confidence": int((feat.get("confidence") or {}).get("percent") or 50),
        })

    campaign_id = None
    corr = feat.get("correlation") or {}
    if corr.get("campaign_id") or corr.get("campaign_name"):
        campaign_id = f"campaign--{uuid.uuid5(uuid.NAMESPACE_DNS, str(corr.get('campaign_id') or corr.get('campaign_name')))}"
        objects.append({
            "type": "campaign",
            "spec_version": "2.1",
            "id": campaign_id,
            "created": now,
            "modified": now,
            "name": corr.get("campaign_name") or "CFI Campaign",
            "description": corr.get("summary") or "Campagne de fraude corrélée IntelFusion",
            "created_by_ref": identity_id,
        })
        for ind_id in indicator_ids:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": campaign_id,
            })

    # Intrusion set / attack pattern refs as note
    attack = feat.get("attack") or {}
    for tech in attack.get("techniques") or []:
        ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_OID, tech.get('id', 'T1566'))}"
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "name": tech.get("name") or tech.get("id"),
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": tech.get("id"),
                "url": f"https://attack.mitre.org/techniques/{str(tech.get('id','')).replace('.','/')}",
            }],
        })
        if indicator_ids:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": indicator_ids[0],
                "target_ref": ap_id,
            })

    report_obj_id = f"report--{uuid.uuid5(uuid.NAMESPACE_DNS, report_uuid)}"
    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": report_obj_id,
        "created": now,
        "modified": now,
        "name": f"IntelFusion CFI — {data.get('fraud_type') or 'fraud'}",
        "description": (feat.get("why_fraudulent") or {}).get("answer") or data.get("investigation_report") or "",
        "published": now,
        "report_types": ["threat-report"],
        "object_refs": [o["id"] for o in objects if o["type"] != "identity"][:50] + [identity_id],
        "created_by_ref": identity_id,
        "labels": ["cfi", "intelfusion", str(data.get("severity") or "unknown")],
        "confidence": int((feat.get("confidence") or {}).get("percent") or 50),
    })

    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
    return json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")


def export_pdf(data: dict) -> bytes:
    """PDF CTI soigné (logos, executive card, TI, TTP, graphes, carte, KG)."""
    try:
        from app.services.cfi_pdf_report import build_cfi_pdf
    except ImportError as exc:
        raise RuntimeError(
            "reportlab non installé — pip install reportlab (ou rebuild Docker: docker compose build backend)"
        ) from exc
    return build_cfi_pdf(data)


def export_report(data: dict, fmt: str) -> tuple[bytes, str, str]:
    """Retourne (content, media_type, filename)."""
    fmt = (fmt or "").lower().strip()
    rid = str(data.get("id") or "report")[:8]
    stamp = datetime.utcnow().strftime("%Y%m%d")
    base = f"IntelFusion_CFI_{rid}_{stamp}"

    if fmt == "json":
        return export_json(data), "application/json", f"{base}.json"
    if fmt == "debug":
        return export_debug_json(data), "application/json", f"{base}.debug.json"
    if fmt == "csv":
        return export_csv(data), "text/csv", f"{base}.csv"
    if fmt in ("markdown", "md"):
        return export_markdown(data), "text/markdown", f"{base}.md"
    if fmt == "html":
        return export_html(data), "text/html", f"{base}.html"
    if fmt in ("stix", "stix2", "stix21"):
        return export_stix(data), "application/stix+json", f"{base}.stix.json"
    if fmt == "pdf":
        return export_pdf(data), "application/pdf", f"{base}.pdf"
    raise ValueError(f"Format non supporté: {fmt}. Utiliser: {', '.join(EXPORT_FORMATS)}")


def as_download_response(content: bytes, media_type: str, filename: str) -> Response:
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-IntelFusion-Export": filename,
        },
    )
