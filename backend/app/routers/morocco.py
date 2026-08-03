"""API Maroc National Threat Intelligence."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.services import morocco_intel
from app.services.remediation_engine import (
    RemediationContext,
    generate_remediation_plan,
    list_templates,
)

router = APIRouter(prefix="/morocco", tags=["morocco-nt"])


class RemediationRequest(BaseModel):
    incident_type: str = "cve_exploitation"
    sector: str | None = "finance"
    is_oiv: bool = False
    asset_criticality: str = "medium"
    cve_id: str | None = None
    involve_personal_data: bool = False
    use_llm: bool = True


@router.get("/sources")
def get_sources():
    """Registre des sources légales + formule de scoring (inspectable)."""
    return morocco_intel.sources_registry()


@router.post("/collect")
def force_collect():
    items = morocco_intel.collect_all(force=True)
    return {
        "collected": len(items),
        "top": [i.model_dump(mode="json") for i in items[:10]],
    }


@router.get("/threats")
def get_threats(
    sector: str | None = Query(None, description="finance, telecom, sante, ..."),
    min_severity: str | None = Query(None, description="low|medium|high|critical"),
    source: str | None = Query(None, description="dgssi|abuseipdb|otx|nvd|shodan"),
    min_relevance: float = Query(0.0, ge=0, le=100),
    limit: int = Query(50, ge=1, le=200),
):
    items = morocco_intel.list_threats(
        sector=sector,
        min_severity=min_severity,
        source=source,
        min_relevance=min_relevance,
    )
    return {
        "count": len(items),
        "items": [i.model_dump(mode="json") for i in items[:limit]],
        "filters": {
            "sector": sector,
            "min_severity": min_severity,
            "source": source,
            "min_relevance": min_relevance,
        },
    }


@router.get("/threats/{threat_id}")
def get_threat(threat_id: str):
    item = morocco_intel.get_threat(threat_id)
    if not item:
        raise HTTPException(404, "Threat not found")
    return item.model_dump(mode="json")


@router.get("/threats/{threat_id}/correlation")
def get_correlation(threat_id: str):
    result = morocco_intel.correlate_threat(threat_id)
    if result.get("error") == "not_found":
        raise HTTPException(404, "Threat not found")
    return result


@router.get("/remediation/templates")
def remediation_templates():
    return {"templates": list_templates()}


@router.post("/remediation")
def create_remediation(payload: RemediationRequest):
    try:
        ctx = RemediationContext(
            incident_type=payload.incident_type,  # type: ignore[arg-type]
            sector=payload.sector,
            is_oiv=payload.is_oiv,
            asset_criticality=payload.asset_criticality,  # type: ignore[arg-type]
            cve_id=payload.cve_id,
            involve_personal_data=payload.involve_personal_data,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, str(exc)) from exc
    plan = generate_remediation_plan(ctx, use_llm=payload.use_llm)
    return plan.model_dump(mode="json")


@router.post("/remediation/export.pdf")
def export_remediation_pdf(payload: RemediationRequest):
    """Export PDF simple du plan (reportlab)."""
    ctx = RemediationContext(
        incident_type=payload.incident_type,  # type: ignore[arg-type]
        sector=payload.sector,
        is_oiv=payload.is_oiv,
        asset_criticality=payload.asset_criticality,  # type: ignore[arg-type]
        cve_id=payload.cve_id,
        involve_personal_data=payload.involve_personal_data,
    )
    plan = generate_remediation_plan(ctx, use_llm=payload.use_llm)
    try:
        from io import BytesIO

        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.pdfgen import canvas

        buf = BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        w, h = A4
        y = h - 25 * mm
        c.setFont("Helvetica-Bold", 14)
        c.drawString(20 * mm, y, "IntelFusion — Plan de remediation Maroc")
        y -= 10 * mm
        c.setFont("Helvetica", 9)
        c.drawString(20 * mm, y, f"Type: {plan.incident_type} | Secteur: {ctx.sector} | OIV: {ctx.is_oiv}")
        y -= 8 * mm
        c.setFont("Helvetica-Oblique", 8)
        for line in (plan.llm_summary or "").split("\n"):
            if y < 30 * mm:
                c.showPage()
                y = h - 20 * mm
            c.drawString(20 * mm, y, line[:110])
            y -= 4.5 * mm
        y -= 4 * mm
        c.setFont("Helvetica-Bold", 10)
        c.drawString(20 * mm, y, "Etapes")
        y -= 6 * mm
        c.setFont("Helvetica", 9)
        for s in plan.steps:
            if y < 25 * mm:
                c.showPage()
                y = h - 20 * mm
            c.drawString(20 * mm, y, f"{s.order}. [{s.origin}] {s.text[:95]}")
            y -= 5 * mm
        c.showPage()
        c.save()
        return Response(
            buf.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=remediation_maroc.pdf"},
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"PDF error: {exc}") from exc
