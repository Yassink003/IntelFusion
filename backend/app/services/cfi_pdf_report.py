"""
Générateur PDF CTI — IntelFusion CFI Investigation Report (v2).

Stack: ReportLab.
Règle: le rendu n'invente aucune valeur — il affiche uniquement
les structures produites par le moteur Evidence-Based / cfi_pipeline.
Aucun graphique (bar chart, carte, knowledge graph dessinés).
"""
from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    Flowable,
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

LOGO_PATH = Path(__file__).resolve().parent.parent / "static" / "intelfusion-logo.png"

INK = colors.HexColor("#1a1d26")
MUTED = colors.HexColor("#5c6370")
ACCENT = colors.HexColor("#3d9eff")
ACCENT_SOFT = colors.HexColor("#eff6ff")
ORANGE = colors.HexColor("#ea580c")
NAVY = colors.HexColor("#061321")
LINE = colors.HexColor("#e7e5e4")
PAPER = colors.HexColor("#fafaf9")
WHITE = colors.white
FAIL_RED = colors.HexColor("#b91c1c")
OK_GREEN = colors.HexColor("#15803d")

SEV_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
}


def _features(data: dict) -> dict:
    return data.get("features") or (data.get("pipeline") or {}).get("features") or {}


def _p(text: Any, style) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "—")), style)


def _p_html(html: str, style) -> Paragraph:
    return Paragraph(html, style)


class SeverityBadge(Flowable):
    def __init__(self, severity: str, width=42 * mm, height=8 * mm):
        super().__init__()
        self.severity = (severity or "medium").lower()
        self.width = width
        self.height = height

    def draw(self):
        c = SEV_COLORS.get(self.severity, MUTED)
        self.canv.setFillColor(c)
        self.canv.roundRect(0, 0, self.width, self.height, 3, fill=1, stroke=0)
        self.canv.setFillColor(WHITE)
        self.canv.setFont("Helvetica-Bold", 8)
        self.canv.drawCentredString(self.width / 2, 2.2, self.severity.upper())


class CoverPage(Flowable):
    """Page de garde — logo centré dans le tiers supérieur."""

    def __init__(self, width, height, meta: dict):
        super().__init__()
        self.width = width
        self.height = height
        self.meta = meta

    def wrap(self, availWidth, availHeight):
        self.width = availWidth
        self.height = availHeight
        return self.width, self.height

    def draw(self):
        canv = self.canv
        w, h = self.width, self.height

        # Bandeaux charte
        canv.setFillColor(NAVY)
        canv.rect(0, h - 8 * mm, w, 8 * mm, fill=1, stroke=0)
        canv.setFillColor(ORANGE)
        canv.rect(0, h - 10 * mm, w, 2 * mm, fill=1, stroke=0)
        canv.setFillColor(NAVY)
        canv.rect(0, 0, w, 10 * mm, fill=1, stroke=0)
        canv.setFillColor(ACCENT)
        canv.rect(0, 10 * mm, w, 1.5 * mm, fill=1, stroke=0)

        # Logo centré — tiers supérieur
        logo_y_center = h * (2 / 3)
        logo_drawn = False
        if LOGO_PATH.exists():
            try:
                img = ImageReader(str(LOGO_PATH))
                lw, lh = 55 * mm, 48 * mm
                canv.drawImage(
                    img,
                    (w - lw) / 2,
                    logo_y_center - lh / 2,
                    width=lw,
                    height=lh,
                    preserveAspectRatio=True,
                    mask="auto",
                )
                logo_drawn = True
            except Exception:
                logo_drawn = False
        if not logo_drawn:
            canv.setFillColor(NAVY)
            canv.setFont("Helvetica-Bold", 28)
            canv.drawCentredString(w / 2, logo_y_center, "IntelFusion")

        y = logo_y_center - 38 * mm
        canv.setFillColor(NAVY)
        canv.setFont("Helvetica-Bold", 16)
        canv.drawCentredString(w / 2, y, self.meta.get("title") or "CFI Investigation Report")
        y -= 8 * mm
        canv.setFillColor(MUTED)
        canv.setFont("Helvetica", 9)
        canv.drawCentredString(
            w / 2, y,
            self.meta.get("subtitle")
            or "Cyber Fraud Intelligence — Rapport d'investigation automatisé",
        )
        y -= 14 * mm
        canv.setFillColor(ORANGE)
        canv.roundRect(w / 2 - 22 * mm, y - 2 * mm, 44 * mm, 8 * mm, 2, fill=1, stroke=0)
        canv.setFillColor(NAVY)
        canv.setFont("Helvetica-Bold", 9)
        canv.drawCentredString(w / 2, y, f"TLP:{self.meta.get('tlp') or 'AMBER'}")

        y -= 14 * mm
        canv.setFillColor(INK)
        canv.setFont("Helvetica", 9)
        for line in [
            f"Date de génération : {self.meta.get('generated_at') or '—'}",
            f"Identifiant rapport : {self.meta.get('report_id') or '—'}",
            f"Marché cible : {self.meta.get('market') or 'Maroc'}",
            f"Producteur : {self.meta.get('producer') or 'IntelFusion CTI / CFI'}",
        ]:
            canv.drawCentredString(w / 2, y, line)
            y -= 6 * mm

        canv.setFillColor(MUTED)
        canv.setFont("Helvetica-Oblique", 7.5)
        canv.drawCentredString(
            w / 2, 16 * mm,
            "Document d'identification — aucun contenu analytique sur cette page.",
        )


def _styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="HDoc", fontName="Helvetica-Bold", fontSize=14, textColor=NAVY, spaceAfter=4, alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="SubDoc", fontName="Helvetica", fontSize=9, textColor=MUTED, spaceAfter=8))
    styles.add(ParagraphStyle(name="Sec", fontName="Helvetica-Bold", fontSize=10, textColor=ACCENT, spaceBefore=11, spaceAfter=5))
    styles.add(ParagraphStyle(name="BodyJ", fontName="Helvetica", fontSize=8.5, leading=11.5, alignment=TA_JUSTIFY, textColor=INK))
    styles.add(ParagraphStyle(name="Small", fontName="Helvetica", fontSize=7.2, textColor=MUTED, leading=9.5))
    styles.add(ParagraphStyle(name="Cell", fontName="Helvetica", fontSize=7.0, leading=9.2, textColor=INK))
    styles.add(ParagraphStyle(name="CellBold", fontName="Helvetica-Bold", fontSize=7.0, leading=9.2, textColor=INK))
    styles.add(ParagraphStyle(name="CardTitle", fontName="Helvetica-Bold", fontSize=10, textColor=NAVY, spaceAfter=3))
    styles.add(ParagraphStyle(name="Legend", fontName="Helvetica-Oblique", fontSize=6.5, textColor=MUTED, spaceBefore=2, spaceAfter=4))
    styles.add(ParagraphStyle(name="CenterMuted", fontName="Helvetica", fontSize=8, textColor=MUTED, alignment=TA_CENTER))
    return styles


def _table_style(col_align_right: tuple[int, ...] = ()):
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("GRID", (0, 0), (-1, -1), 0.3, LINE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PAPER]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ALIGN", (0, 0), (-1, 0), "LEFT"),
    ]
    for col in col_align_right:
        style_cmds.append(("ALIGN", (col, 1), (col, -1), "RIGHT"))
    return TableStyle(style_cmds)


def _logo_footer_mark(canv, x, y):
    if LOGO_PATH.exists():
        try:
            img = ImageReader(str(LOGO_PATH))
            canv.drawImage(img, x - 4 * mm, y - 3.5 * mm, width=8 * mm, height=7 * mm, preserveAspectRatio=True, mask="auto")
            return
        except Exception:
            pass
    canv.setFillColor(ACCENT)
    canv.circle(x, y, 3.5, fill=1, stroke=0)


def build_cfi_pdf(data: dict) -> bytes:
    feat = _features(data)
    styles = _styles()
    why = feat.get("why_fraudulent") or {}
    score = feat.get("score_detail") or {}
    conf = feat.get("confidence") or {}
    impact = feat.get("potential_impact") or {}
    soc = feat.get("soc_actions") or {}
    attack = feat.get("attack") or {}
    ttps = feat.get("ttps") or {}
    exec_card = feat.get("executive_card") or {}
    auth = feat.get("auth_assessment") or {}
    ti = feat.get("threat_intelligence") or {}
    camp = feat.get("campaign_stats") or {}
    timeline = feat.get("timeline") or []
    meth = feat.get("scoring_methodology") or score.get("methodology") or {}
    expert = feat.get("expert_analysis") or {}
    geo = feat.get("geo_narrative") or {}
    kg_rel = feat.get("kg_relations") or []
    factors = score.get("factors") or []
    notes = score.get("informational_notes") or []

    page_w = A4[0] - 36 * mm
    page_h = A4[1] - 30 * mm
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=14 * mm,
        bottomMargin=16 * mm,
        title=f"IntelFusion CFI — {str(data.get('id') or '')[:8]}",
        author="IntelFusion CTI Team",
    )
    story: list[Any] = []

    # ── A. Page de garde ──
    cover_meta = {
        "title": "CFI Investigation Report",
        "subtitle": "Cyber Fraud Intelligence — Rapport d'investigation automatisé",
        "tlp": exec_card.get("tlp") or "AMBER",
        "generated_at": (exec_card.get("generated_at") or data.get("created_at") or "")[:19],
        "report_id": str(exec_card.get("report_id") or data.get("id") or ""),
        "market": exec_card.get("market") or "Maroc",
        "producer": exec_card.get("producer") or "IntelFusion CTI / CFI",
    }
    story.append(CoverPage(page_w, page_h, cover_meta))
    story.append(PageBreak())

    # ── Contenu analytique ──
    story.append(Paragraph("CFI Investigation Report", styles["HDoc"]))
    story.append(Paragraph(
        "Cyber Fraud Intelligence · Pipeline Evidence-Based · Market: Morocco · Score normalisé /100",
        styles["SubDoc"],
    ))

    # Executive Card
    story.append(Paragraph("▸ Executive Card", styles["Sec"]))
    sev = exec_card.get("severity") or data.get("severity") or "medium"
    conf_disp = conf.get("display") or (
        f"{conf.get('percent')}%" if conf.get("percent") is not None else "indéterminée"
    )
    score_val = exec_card.get("risk_score") if exec_card.get("risk_score") is not None else data.get("risk_score")
    score_max = int(score.get("max") or 100)
    exec_meta = (
        f"<b>Verdict:</b> {escape(str(exec_card.get('verdict') or why.get('verdict') or '—'))} &nbsp;&nbsp; "
        f"<b>Score:</b> {escape(str(score_val))}/{score_max} &nbsp;&nbsp; "
        f"<b>Confiance:</b> {escape(str(conf_disp))} &nbsp;&nbsp; "
        f"<b>Impact:</b> {escape(str(exec_card.get('impact') or impact.get('overall') or '—'))}<br/>"
        f"{escape(str(exec_card.get('executive_summary') or why.get('answer') or '')[:420])}"
    )
    card_inner = Table([
        [
            Paragraph(f"<b>{escape(str(exec_card.get('headline') or data.get('fraud_type') or 'Investigation'))}</b>", styles["CardTitle"]),
            SeverityBadge(sev),
        ],
        [Paragraph(exec_meta, styles["BodyJ"]), ""],
    ], colWidths=[128 * mm, 42 * mm])
    card_inner.setStyle(TableStyle([
        ("SPAN", (0, 1), (1, 1)),
        ("BACKGROUND", (0, 0), (-1, -1), ACCENT_SOFT),
        ("BOX", (0, 0), (-1, -1), 1, ACCENT),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),
    ]))
    story.append(card_inner)

    # Méthodologie de notation
    story.append(Paragraph("▸ Méthodologie de notation", styles["Sec"]))
    story.append(Paragraph(
        f"<b>Formule:</b> {escape(str(meth.get('formula') or 'score = clamp(0, 100, BASELINE + Σ points(facteur_i))'))}<br/>"
        f"<b>Baseline:</b> {escape(str(meth.get('baseline', score.get('baseline', 25))))} · "
        f"<b>Échelle:</b> 0–{escape(str(meth.get('scale_max', 100)))}<br/>"
        f"<b>Moteur:</b> {escape(str(score.get('engine') or 'evidence_based_v2'))} — "
        "le rendu PDF n'effectue aucun recalcul.",
        styles["BodyJ"],
    ))
    level_rows = [["Seuil min", "Seuil max", "Label", "Sévérité"]]
    for lv in (meth.get("levels") or []):
        level_rows.append([
            str(lv.get("min")),
            str(lv.get("max")),
            str(lv.get("label")),
            str(lv.get("severity")),
        ])
    if len(level_rows) > 1:
        t_lv = Table(level_rows, colWidths=[30 * mm, 30 * mm, 55 * mm, 55 * mm])
        t_lv.setStyle(_table_style(col_align_right=(0, 1)))
        story.append(t_lv)
        story.append(Paragraph(
            "Légende seuils: 0–20 Bénin · 20–40 Low Risk · 40–60 Suspicious · 60–80 Likely Fraud · 80–100 Critique.",
            styles["Legend"],
        ))
    weight_rows = [["Facteur (catalogue)", "Poids max"]]
    for k, v in sorted((meth.get("weights") or {}).items(), key=lambda x: -abs(x[1])):
        weight_rows.append([_p(k, styles["Cell"]), _p(f"{v:+g}", styles["Cell"])])
    if len(weight_rows) > 1:
        story.append(Paragraph("Catalogue exhaustif des poids:", styles["Small"]))
        t_w = Table(weight_rows[:18], colWidths=[120 * mm, 50 * mm])
        t_w.setStyle(_table_style(col_align_right=(1,)))
        story.append(t_w)
        if len(weight_rows) > 18:
            story.append(Paragraph(f"… et {len(weight_rows) - 18} autres (voir export debug JSON).", styles["Legend"]))
    for rule in (meth.get("rules") or [])[:4]:
        story.append(Paragraph(f"• {escape(str(rule))}", styles["Small"]))

    # Auth assessment avec Explication
    story.append(Paragraph("▸ Évaluation technique (auth & corrélation)", styles["Sec"]))
    auth_rows = [[
        _p("Élément", styles["CellBold"]),
        _p("Résultat", styles["CellBold"]),
        _p("Confiance", styles["CellBold"]),
        _p("Explication", styles["CellBold"]),
    ]]
    for r in (auth.get("rows") or []):
        auth_rows.append([
            _p(r.get("element"), styles["Cell"]),
            _p(r.get("result"), styles["Cell"]),
            _p(r.get("confidence_display") or (
                f"{r.get('confidence')}%" if r.get("confidence") is not None else "indéterminée"
            ), styles["Cell"]),
            _p(r.get("explanation") or "—", styles["Cell"]),
        ])
    t_auth = Table(auth_rows, colWidths=[38 * mm, 28 * mm, 22 * mm, 82 * mm])
    t_auth.setStyle(_table_style())
    for i, r in enumerate(auth.get("rows") or [], start=1):
        val = str(r.get("result") or "").upper()
        if "FAIL" in val or val == "OUI" or "ABSENT" in val or "INCOMPLET" in val:
            t_auth.setStyle(TableStyle([("TEXTCOLOR", (1, i), (1, i), FAIL_RED)]))
        elif "PASS" in val or val == "NON" and "marque" in str(r.get("element") or "").lower():
            if "PASS" in val:
                t_auth.setStyle(TableStyle([("TEXTCOLOR", (1, i), (1, i), OK_GREEN)]))
    story.append(t_auth)
    story.append(Paragraph(
        auth.get("legend")
        or "Légende: rouge = échec/usurpation · vert = conforme · confiance = % calculé ou « indéterminée ».",
        styles["Legend"],
    ))

    # Facteurs de score (table, pas de graphique)
    story.append(Paragraph("▸ Facteurs de score (preuves)", styles["Sec"]))
    integrity = score.get("integrity") or {}
    story.append(Paragraph(
        f"Baseline {escape(str(score.get('baseline', 25)))} + Σ facteurs = "
        f"{escape(str(integrity.get('baseline_plus_sum') or score.get('total')))} "
        f"(affiché: {escape(str(score.get('total')))}/{score_max}). "
        f"Intégrité somme≡total: {escape(str(integrity.get('matches_total', 'n/a')))}.",
        styles["BodyJ"],
    ))
    f_rows = [[
        _p("Facteur", styles["CellBold"]),
        _p("Preuve extraite", styles["CellBold"]),
        _p("Poids", styles["CellBold"]),
        _p("Justification méthodologique", styles["CellBold"]),
        _p("Source", styles["CellBold"]),
    ]]
    for f in factors:
        f_rows.append([
            _p(f.get("key") or f.get("name"), styles["Cell"]),
            _p(f.get("evidence_excerpt") or "—", styles["Cell"]),
            _p(f"{float(f.get('points') or 0):+g}", styles["Cell"]),
            _p(f.get("methodology") or f.get("reason") or "—", styles["Cell"]),
            _p(f.get("detection_source") or f.get("evidence_ref") or "—", styles["Cell"]),
        ])
    if len(f_rows) == 1:
        f_rows.append([_p("—", styles["Cell"])] * 5)
    t_f = Table(f_rows, colWidths=[28 * mm, 40 * mm, 16 * mm, 52 * mm, 34 * mm])
    t_f.setStyle(_table_style(col_align_right=(2,)))
    story.append(t_f)
    for n in notes:
        story.append(Paragraph(f"Note: {escape(str(n.get('reason') or ''))}", styles["Small"]))

    # Analyse experte
    story.append(Paragraph("▸ Analyse experte", styles["Sec"]))
    story.append(Paragraph(escape(str(expert.get("text") or why.get("answer") or "")), styles["BodyJ"]))
    if expert.get("attribution_hypothesis"):
        story.append(Paragraph(
            f"Hypothèse d'attribution: <b>{escape(str(expert.get('attribution_hypothesis')))}</b> "
            f"(confiance {escape(str(expert.get('attribution_confidence') or '—'))}).",
            styles["Small"],
        ))

    # Geo narrative (pas de carte)
    story.append(Paragraph("▸ Geo / Infrastructure Intelligence", styles["Sec"]))
    story.append(Paragraph(escape(str(geo.get("narrative") or "Aucune donnée géo/infra disponible.")), styles["BodyJ"]))

    # Knowledge Graph → table
    story.append(Paragraph("▸ Relations (Knowledge Graph — tableau)", styles["Sec"]))
    kg_rows = [[
        _p("Entité A", styles["CellBold"]),
        _p("Relation", styles["CellBold"]),
        _p("Entité B", styles["CellBold"]),
        _p("Preuve", styles["CellBold"]),
    ]]
    for rel in kg_rel[:20]:
        kg_rows.append([
            _p(rel.get("entity_a"), styles["Cell"]),
            _p(rel.get("relation"), styles["Cell"]),
            _p(rel.get("entity_b"), styles["Cell"]),
            _p(rel.get("evidence"), styles["Cell"]),
        ])
    if len(kg_rows) == 1:
        kg_rows.append([_p("—", styles["Cell"])] * 4)
    t_kg = Table(kg_rows, colWidths=[45 * mm, 35 * mm, 45 * mm, 45 * mm])
    t_kg.setStyle(_table_style())
    story.append(t_kg)

    # Timeline texte
    story.append(Paragraph("▸ Timeline d'investigation", styles["Sec"]))
    for ev in (timeline or [])[:10]:
        story.append(Paragraph(
            f"• <b>{escape(str(ev.get('phase') or ev.get('title') or ''))}</b> — "
            f"{escape(str(ev.get('detail') or ev.get('description') or '')[:160])}",
            styles["Small"],
        ))

    # Threat Intelligence
    story.append(Paragraph("▸ Threat Intelligence", styles["Sec"]))
    sources = ", ".join(ti.get("sources") or ["IntelFusion"])
    story.append(Paragraph(f"<b>Sources:</b> {escape(sources)}", styles["BodyJ"]))
    vt = ti.get("virustotal_summary") or {}
    op = ti.get("openphish") or {}
    story.append(Paragraph(
        f"OpenPhish listed: <b>{'YES' if op.get('listed') else 'NO'}</b> · "
        f"VT artefacts: <b>{vt.get('artifacts', 0)}</b> "
        f"(malicious {vt.get('malicious', 0)}, avg score {vt.get('avg_score', '—')}) · "
        f"IOC enrichis: <b>{ti.get('ioc_count', 0)}</b>",
        styles["BodyJ"],
    ))
    if vt.get("explanation"):
        story.append(Paragraph(f"<i>{escape(str(vt.get('explanation')))}</i>", styles["Small"]))
    if ti.get("high_risk_iocs"):
        ioc_rows = [["Type", "Valeur", "Risque"]]
        for ioc in ti["high_risk_iocs"][:8]:
            ioc_rows.append([
                _p(ioc.get("type"), styles["Cell"]),
                _p(str(ioc.get("value") or ""), styles["Cell"]),
                _p(ioc.get("risk"), styles["Cell"]),
            ])
        t_ioc = Table(ioc_rows, colWidths=[25 * mm, 115 * mm, 30 * mm])
        t_ioc.setStyle(_table_style())
        story.append(Spacer(1, 3))
        story.append(t_ioc)

    # TTPs
    story.append(Paragraph("▸ TTPs (Tactics, Techniques & Procedures)", styles["Sec"]))
    story.append(Paragraph(
        f"Framework: {escape(str(ttps.get('framework') or attack.get('framework') or 'MITRE ATT&CK'))} · "
        f"Kill Chain: <b>{escape(str(ttps.get('kill_chain_stage') or ''))}</b>",
        styles["BodyJ"],
    ))
    ttp_rows = [[
        _p("ID", styles["CellBold"]),
        _p("Technique", styles["CellBold"]),
        _p("Tactic", styles["CellBold"]),
        _p("Procedure", styles["CellBold"]),
    ]]
    for p in (ttps.get("procedures") or [])[:8]:
        ttp_rows.append([
            _p(p.get("technique_id"), styles["Cell"]),
            _p(p.get("technique"), styles["Cell"]),
            _p(p.get("tactic"), styles["Cell"]),
            _p(p.get("procedure"), styles["Cell"]),
        ])
    if len(ttp_rows) > 1:
        t_ttp = Table(ttp_rows, colWidths=[22 * mm, 40 * mm, 32 * mm, 76 * mm])
        t_ttp.setStyle(_table_style())
        story.append(t_ttp)

    # Campaign — confiance unifiée
    story.append(Paragraph("▸ Statistiques de campagne", styles["Sec"]))
    camp_conf_disp = camp.get("confidence_display")
    if not camp_conf_disp:
        if camp.get("confidence_percent") is not None:
            camp_conf_disp = f"{camp.get('confidence_percent')}%"
        elif camp.get("confidence") is not None:
            camp_conf_disp = f"{int(float(camp.get('confidence')) * 100)}%"
        else:
            camp_conf_disp = "indéterminée"
    camp_data = [
        ["Campagne", str(camp.get("campaign_name") or "Non corrélée / isolée")],
        ["Statut", str(camp.get("status") or "—")],
        ["Signalements liés", str(camp.get("matched_reports", 0))],
        ["IOC partagés", str(camp.get("shared_iocs_count", 0))],
        ["Confiance corrélation", camp_conf_disp],
        ["Formule confiance", str(camp.get("confidence_formula") or "— (indéterminée si 0 match)")],
        ["Focus géo", str(camp.get("geo_focus") or "Maroc")],
        ["Canaux", ", ".join(camp.get("channels_observed") or [data.get("channel") or "—"])],
        ["Type fraude", str(camp.get("fraud_type") or data.get("fraud_type") or "—")],
    ]
    t_camp = Table(camp_data, colWidths=[50 * mm, 120 * mm])
    t_camp.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TEXTCOLOR", (0, 0), (0, -1), MUTED),
        ("BACKGROUND", (0, 0), (-1, -1), PAPER),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t_camp)

    # Pourquoi
    story.append(Paragraph("▸ Pourquoi frauduleux / suspect ?", styles["Sec"]))
    story.append(Paragraph(escape(str(why.get("answer") or "")), styles["BodyJ"]))
    for kf in (why.get("key_reasons") or exec_card.get("key_findings") or [])[:12]:
        story.append(Paragraph(f"◆ {escape(str(kf))}", styles["Small"]))

    # SOC
    story.append(Paragraph("▸ Actions SOC (prioritaires)", styles["Sec"]))
    story.append(Paragraph(f"SLA: <b>{escape(str(soc.get('sla') or ''))}</b>", styles["BodyJ"]))
    for a in (soc.get("immediate") or [])[:5]:
        story.append(Paragraph(
            f"● <b>{escape(str(a.get('id')))}</b> [{escape(str(a.get('priority')))}] "
            f"{escape(str(a.get('action')))} — <i>{escape(str(a.get('owner')))}</i>",
            styles["Small"],
        ))

    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=0.6, color=LINE))
    story.append(Paragraph(
        "IntelFusion CTI · Document automatisé · TLP:AMBER — diffusion restreinte. "
        "Valider les IoCs avant blocage production. Export debug JSON disponible pour traçabilité scientifique.",
        styles["Small"],
    ))

    def _on_page(canv, doc_):
        canv.saveState()
        # Page 1 = cover : bandeaux déjà dessinés dans CoverPage
        if doc_.page > 1:
            _logo_footer_mark(canv, 18 * mm, 10 * mm)
            canv.setFont("Helvetica", 7)
            canv.setFillColor(MUTED)
            canv.drawString(24 * mm, 9 * mm, "IntelFusion CTI · CFI Investigation Report · TLP:AMBER")
            canv.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {doc_.page}")
            canv.setFillColor(NAVY)
            canv.rect(0, A4[1] - 6, A4[0], 6, fill=1, stroke=0)
            canv.setFillColor(ACCENT)
            canv.rect(0, A4[1] - 6, A4[0], 1.5, fill=1, stroke=0)
        canv.restoreState()

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
    return buf.getvalue()
