"""
Maroc National Threat Intelligence — collecte, déduplication, scoring.

Sources légales uniquement (voir app/data/morocco_sources.py).
Posture proactive : collect_all() appelé périodiquement via APScheduler.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from loguru import logger
from pydantic import BaseModel, Field

from app.core.config import settings
from app.data.morocco_sources import MOROCCO_SOURCES, MOROCCO_TECH_STACK, OIV_SECTORS

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
CACHE_PATH = Path(__file__).resolve().parents[2] / "data" / "morocco_threats_cache.json"
CACHE_TTL_SECONDS = 45 * 60  # 45 min

# ── Schéma commun ────────────────────────────────────────────────────────────


class MoroccoThreatItem(BaseModel):
    id: str = ""
    source: str  # dgssi | abuseipdb | otx | nvd | shodan | cisa_kev
    title: str
    cve_ids: list[str] = Field(default_factory=list)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    sector_tags: list[str] = Field(default_factory=list)
    published_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_ref: str = ""
    relevance_score: float = 0.0
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    summary: str = ""
    in_kev: bool = False
    score_breakdown: dict[str, float] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            key = f"{self.source}|{sorted(self.cve_ids)}|{self.title[:80]}|{self.raw_ref}"
            self.id = hashlib.sha256(key.encode()).hexdigest()[:16]


# ── Store thread-safe ────────────────────────────────────────────────────────

_lock = threading.Lock()
_store: dict[str, MoroccoThreatItem] = {}
_last_collect_at: datetime | None = None
_kev_set: set[str] = set()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(raw: str | None) -> datetime:
    if not raw:
        return _utcnow()
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return _utcnow()


# ── Score de pertinence Maroc (formule documentée) ───────────────────────────
#
# relevance_score ∈ [0, 100] =
#   W_BASE[source]          # confiance source (DGSSI > NVD générique)
# + W_STACK * stack_match   # vendor/produit ∈ MOROCCO_TECH_STACK (0|1)
# + W_OIV   * oiv_overlap   # secteur ∩ OIV loi 05-20 (0|1)
# + W_FRESH * freshness     # décroissance temporelle [0..1]
# + W_KEV   * in_kev        # exploitation active CISA KEV (0|1)
# + W_SEV   * severity_w    # poids sévérité CVSS-like
#
# Puis clamp [0, 100].
#
WEIGHTS = {
    "base_dgssi": 35.0,
    "base_cisa_kev": 30.0,
    "base_abuseipdb": 18.0,
    "base_otx": 15.0,
    "base_nvd": 12.0,
    "base_shodan": 10.0,
    "base_default": 8.0,
    "stack_match": 28.0,
    "oiv_sector": 15.0,
    "freshness": 12.0,
    "kev_bonus": 20.0,
    "severity": 10.0,
}

SEVERITY_WEIGHT = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}


def _match_tech_stack(text: str) -> tuple[list[str], list[str], list[str]]:
    """Retourne (vendors, products, sectors) matchés dans MOROCCO_TECH_STACK."""
    low = (text or "").lower()
    vendors, products, sectors = [], [], []
    for entry in MOROCCO_TECH_STACK:
        v = entry["vendor"]
        if v.lower() in low:
            vendors.append(v)
            sectors.extend(entry.get("sectors") or [])
        for p in entry.get("products") or []:
            if p.lower() in low:
                products.append(p)
                vendors.append(v)
                sectors.extend(entry.get("sectors") or [])
    return (
        list(dict.fromkeys(vendors)),
        list(dict.fromkeys(products)),
        list(dict.fromkeys(sectors)),
    )


def _freshness_factor(published_at: datetime, in_kev: bool) -> float:
    """
    1.0 si < 7 jours, décroît linéairement jusqu'à 0.15 à 180 jours.
    Si in_kev=True : plancher à 0.7 (CVE encore activement exploitée).
    """
    dt = published_at
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    age_days = max(0, (_utcnow() - dt).days)
    if age_days <= 7:
        f = 1.0
    elif age_days >= 180:
        f = 0.15
    else:
        f = 1.0 - (age_days - 7) * (0.85 / 173)
    if in_kev:
        f = max(f, 0.7)
    return round(f, 3)


def compute_morocco_relevance(item: MoroccoThreatItem) -> tuple[float, dict[str, float]]:
    """
    Calcule relevance_score + breakdown inspectable (pas de boîte noire).
    """
    breakdown: dict[str, float] = {}
    base_key = f"base_{item.source}"
    base = WEIGHTS.get(base_key, WEIGHTS["base_default"])
    breakdown["source_base"] = base

    blob = " ".join(
        [item.title, item.summary, " ".join(item.vendors), " ".join(item.products)]
    )
    vendors, products, sectors = _match_tech_stack(blob)
    if not item.vendors:
        item.vendors = vendors
    if not item.products:
        item.products = products
    if not item.sector_tags and sectors:
        item.sector_tags = sectors

    stack_hit = 1.0 if (vendors or products) else 0.0
    breakdown["stack_match"] = WEIGHTS["stack_match"] * stack_hit

    oiv_hit = 1.0 if set(item.sector_tags) & set(OIV_SECTORS) else 0.0
    breakdown["oiv_sector"] = WEIGHTS["oiv_sector"] * oiv_hit

    fresh = _freshness_factor(item.published_at, item.in_kev)
    breakdown["freshness"] = WEIGHTS["freshness"] * fresh

    kev = 1.0 if item.in_kev or any(c.upper() in _kev_set for c in item.cve_ids) else 0.0
    if kev:
        item.in_kev = True
    breakdown["kev_bonus"] = WEIGHTS["kev_bonus"] * kev

    sev_w = SEVERITY_WEIGHT.get(item.severity, 0.5)
    breakdown["severity"] = WEIGHTS["severity"] * sev_w

    total = sum(breakdown.values())
    total = max(0.0, min(100.0, round(total, 1)))
    return total, breakdown


def _finalize(item: MoroccoThreatItem) -> MoroccoThreatItem:
    score, breakdown = compute_morocco_relevance(item)
    item.relevance_score = score
    item.score_breakdown = breakdown
    if not item.id:
        item.model_post_init(None)
    return item


# ── Collecteurs ──────────────────────────────────────────────────────────────


def _load_kev() -> set[str]:
    global _kev_set
    if not MOROCCO_SOURCES.get("cisa_kev", {}).get("enabled", True):
        return _kev_set
    try:
        url = MOROCCO_SOURCES["cisa_kev"]["api"]
        resp = httpx.get(url, timeout=25, follow_redirects=True)
        if resp.status_code == 200:
            data = resp.json()
            _kev_set = {
                (v.get("cveID") or "").upper()
                for v in (data.get("vulnerabilities") or [])
                if v.get("cveID")
            }
            logger.info(f"CISA KEV loaded: {len(_kev_set)} CVE")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"CISA KEV skip: {exc}")
    return _kev_set


def collect_dgssi(limit: int = 25) -> list[MoroccoThreatItem]:
    """Scrape bulletins DGSSI/maCERT — source officielle Maroc."""
    if not MOROCCO_SOURCES["dgssi"]["enabled"]:
        return []
    url = MOROCCO_SOURCES["dgssi"]["url"]
    out: list[MoroccoThreatItem] = []
    try:
        from bs4 import BeautifulSoup
    except ImportError:
        logger.warning("beautifulsoup4 manquant — pip install beautifulsoup4")
        return []

    try:
        resp = httpx.get(
            url,
            timeout=30,
            follow_redirects=True,
            headers={"User-Agent": "IntelFusion-MoroccoIntel/1.0 (defensive-research)"},
        )
        if resp.status_code != 200:
            logger.warning(f"DGSSI HTTP {resp.status_code}")
            return []
        soup = BeautifulSoup(resp.text, "html.parser")

        # Cartes / articles / liens bulletins
        candidates = []
        for a in soup.find_all("a", href=True):
            href = a["href"]
            text = " ".join(a.get_text(" ", strip=True).split())
            if not text or len(text) < 20:
                continue
            low_h = href.lower()
            if "bulletin" in low_h or "vulnerab" in low_h or CVE_RE.search(text):
                full = href if href.startswith("http") else f"https://www.dgssi.gov.ma{href}"
                candidates.append((text, full))

        # Aussi paragraphes contenant CVE
        for p in soup.find_all(["p", "h2", "h3", "div"]):
            text = " ".join(p.get_text(" ", strip=True).split())
            if CVE_RE.search(text) and len(text) > 40:
                candidates.append((text[:280], url))

        seen = set()
        for text, ref in candidates:
            cves = [c.upper() for c in CVE_RE.findall(text)]
            key = (text[:100], tuple(cves))
            if key in seen:
                continue
            seen.add(key)
            sev = "critical" if re.search(r"critique|critical|exploitation", text, re.I) else (
                "high" if cves else "medium"
            )
            vendors, products, sectors = _match_tech_stack(text)
            item = MoroccoThreatItem(
                source="dgssi",
                title=text[:200],
                cve_ids=list(dict.fromkeys(cves)),
                severity=sev,  # type: ignore[arg-type]
                sector_tags=sectors or ["administration"],
                published_at=_utcnow(),
                raw_ref=ref,
                vendors=vendors,
                products=products,
                summary=text[:500],
                in_kev=any(c in _kev_set for c in cves),
            )
            out.append(_finalize(item))
            if len(out) >= limit:
                break
        logger.info(f"DGSSI: {len(out)} bulletins")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"DGSSI collect error: {exc}")
    return out


def collect_abuseipdb(limit: int = 40) -> list[MoroccoThreatItem]:
    """AbuseIPDB blacklist filtrée Maroc (countryCode=MA)."""
    if not MOROCCO_SOURCES["abuseipdb"]["enabled"]:
        return []
    key = getattr(settings, "ABUSEIPDB_API_KEY", "") or ""
    if not key:
        logger.debug("AbuseIPDB: ABUSEIPDB_API_KEY manquante — skip")
        return []
    out: list[MoroccoThreatItem] = []
    try:
        resp = httpx.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            params={
                "confidenceMinimum": 90,
                "onlyCountries": "MA",
                "limit": min(limit, 100),
            },
            headers={"Key": key, "Accept": "application/json"},
            timeout=25,
        )
        if resp.status_code != 200:
            # Fallback : certains plans n'acceptent pas onlyCountries
            logger.warning(f"AbuseIPDB blacklist MA: HTTP {resp.status_code} — {resp.text[:120]}")
            return []
        data = resp.json().get("data") or []
        for row in data[:limit]:
            ip = row.get("ipAddress") or ""
            conf = int(row.get("abuseConfidenceScore") or 0)
            sev = "critical" if conf >= 95 else "high" if conf >= 85 else "medium"
            item = MoroccoThreatItem(
                source="abuseipdb",
                title=f"IP malveillante signalée (MA) — {ip}",
                cve_ids=[],
                severity=sev,  # type: ignore[arg-type]
                sector_tags=["telecom", "administration"],
                published_at=_parse_dt(row.get("lastReportedAt")),
                raw_ref=f"https://www.abuseipdb.com/check/{ip}",
                iocs=[ip],
                summary=f"AbuseIPDB confidence={conf}% · country=MA",
            )
            out.append(_finalize(item))
        logger.info(f"AbuseIPDB MA: {len(out)} IPs")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"AbuseIPDB collect error: {exc}")
    return out


def collect_otx_morocco(limit: int = 20) -> list[MoroccoThreatItem]:
    """OTX pulses tagués Morocco / North Africa / Maroc."""
    if not MOROCCO_SOURCES["otx"]["enabled"]:
        return []
    key = getattr(settings, "OTX_API_KEY", "") or ""
    if not key:
        return []
    out: list[MoroccoThreatItem] = []
    headers = {"X-OTX-API-KEY": key}
    queries = ["Morocco", "Maroc", "North Africa", "maCERT"]
    try:
        for q in queries:
            resp = httpx.get(
                "https://otx.alienvault.com/api/v1/search/pulses",
                params={"q": q, "limit": 10},
                headers=headers,
                timeout=20,
            )
            if resp.status_code != 200:
                continue
            for pulse in (resp.json().get("results") or [])[:10]:
                name = pulse.get("name") or "OTX pulse"
                desc = pulse.get("description") or ""
                tags = [t.lower() for t in (pulse.get("tags") or [])]
                geo_ok = any(
                    t in {"morocco", "maroc", "north africa", "maghreb", "ma"}
                    or "morocco" in t or "maroc" in t
                    for t in tags
                ) or bool(re.search(r"morocco|maroc|maghreb", name + " " + desc, re.I))
                if not geo_ok and q not in ("Morocco", "Maroc"):
                    continue
                cves = [c.upper() for c in CVE_RE.findall(name + " " + desc)]
                refs = pulse.get("references") or []
                item = MoroccoThreatItem(
                    source="otx",
                    title=name[:200],
                    cve_ids=list(dict.fromkeys(cves)),
                    severity="high" if cves else "medium",
                    sector_tags=_match_tech_stack(name + " " + desc)[2] or ["administration"],
                    published_at=_parse_dt(pulse.get("created") or pulse.get("modified")),
                    raw_ref=refs[0] if refs else f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}",
                    summary=(desc or "")[:500],
                    vendors=_match_tech_stack(name + " " + desc)[0],
                    in_kev=any(c in _kev_set for c in cves),
                )
                out.append(_finalize(item))
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        logger.info(f"OTX Morocco: {len(out)} pulses")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"OTX Morocco error: {exc}")
    return out


def collect_nvd_stack(limit: int = 30) -> list[MoroccoThreatItem]:
    """NVD CVE filtrées par vendors MOROCCO_TECH_STACK."""
    if not MOROCCO_SOURCES["nvd"]["enabled"]:
        return []
    out: list[MoroccoThreatItem] = []
    keywords = ["Temenos", "FLEXCUBE", "Fortinet", "Oracle Identity", "SAP NetWeaver", "Magento"]
    try:
        for kw in keywords:
            resp = httpx.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": kw, "resultsPerPage": 5},
                timeout=30,
            )
            if resp.status_code != 200:
                continue
            for vuln in (resp.json().get("vulnerabilities") or []):
                cve = vuln.get("cve") or {}
                cve_id = cve.get("id") or ""
                descs = cve.get("descriptions") or []
                desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or (
                    descs[0].get("value") if descs else ""
                )
                metrics = cve.get("metrics") or {}
                sev = "medium"
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    arr = metrics.get(key) or []
                    if arr:
                        sev = (arr[0].get("cvssData") or {}).get("baseSeverity") or sev
                        sev = str(sev).lower()
                        break
                if sev not in {"low", "medium", "high", "critical"}:
                    sev = "medium"
                published = _parse_dt(cve.get("published"))
                vendors, products, sectors = _match_tech_stack(f"{kw} {desc}")
                item = MoroccoThreatItem(
                    source="nvd",
                    title=f"{cve_id} — {kw}",
                    cve_ids=[cve_id] if cve_id else [],
                    severity=sev,  # type: ignore[arg-type]
                    sector_tags=sectors or ["finance"],
                    published_at=published,
                    raw_ref=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    summary=desc[:500],
                    vendors=vendors or [kw],
                    products=products,
                    in_kev=cve_id.upper() in _kev_set,
                )
                out.append(_finalize(item))
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        logger.info(f"NVD stack MA: {len(out)} CVE")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"NVD collect error: {exc}")
    return out


def collect_shodan_ma(limit: int = 15) -> list[MoroccoThreatItem]:
    """Shodan country:MA — services exposés (ASM défensif)."""
    if not MOROCCO_SOURCES["shodan"]["enabled"]:
        return []
    key = getattr(settings, "SHODAN_API_KEY", "") or ""
    if not key:
        return []
    out: list[MoroccoThreatItem] = []
    try:
        resp = httpx.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": key, "query": "country:MA", "minify": True},
            timeout=25,
        )
        if resp.status_code != 200:
            return []
        for m in (resp.json().get("matches") or [])[:limit]:
            ip = m.get("ip_str") or ""
            port = m.get("port")
            org = m.get("org") or "unknown"
            product = m.get("product") or m.get("http", {}).get("server") or "service"
            item = MoroccoThreatItem(
                source="shodan",
                title=f"Service exposé MA — {ip}:{port} ({product})",
                severity="medium",
                sector_tags=["telecom"],
                published_at=_utcnow(),
                raw_ref=f"https://www.shodan.io/host/{ip}",
                iocs=[ip],
                summary=f"org={org} · product={product}",
                products=[str(product)],
            )
            out.append(_finalize(item))
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Shodan MA error: {exc}")
    return out


# ── Orchestration / cache / dédup ────────────────────────────────────────────


def _dedupe_merge(items: list[MoroccoThreatItem]) -> dict[str, MoroccoThreatItem]:
    """Déduplication par (cve_id+source) puis par id."""
    by_key: dict[str, MoroccoThreatItem] = {}
    for item in items:
        keys = []
        if item.cve_ids:
            for cve in item.cve_ids:
                keys.append(f"{item.source}:{cve.upper()}")
        else:
            keys.append(item.id or f"{item.source}:{item.title[:60]}")
        for k in keys:
            prev = by_key.get(k)
            if not prev or item.relevance_score > prev.relevance_score:
                by_key[k] = item
    # Index aussi par id
    out = {it.id: it for it in by_key.values()}
    return out


def _persist_cache(store: dict[str, MoroccoThreatItem]) -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "at": _utcnow().isoformat(),
            "items": [it.model_dump(mode="json") for it in store.values()],
        }
        CACHE_PATH.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Morocco cache write: {exc}")


def _load_cache() -> dict[str, MoroccoThreatItem]:
    if not CACHE_PATH.exists():
        return {}
    try:
        data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        items = {}
        for raw in data.get("items") or []:
            try:
                it = MoroccoThreatItem(**raw)
                items[it.id] = it
            except Exception:
                continue
        return items
    except Exception:
        return {}


def collect_all(force: bool = False) -> list[MoroccoThreatItem]:
    """Collecte multi-sources + cache + dédup. Thread-safe."""
    global _store, _last_collect_at
    with _lock:
        if (
            not force
            and _last_collect_at
            and (_utcnow() - _last_collect_at).total_seconds() < CACHE_TTL_SECONDS
            and _store
        ):
            return sorted(_store.values(), key=lambda x: x.relevance_score, reverse=True)

    _load_kev()
    collected: list[MoroccoThreatItem] = []
    collected.extend(collect_dgssi())
    collected.extend(collect_abuseipdb())
    collected.extend(collect_otx_morocco())
    collected.extend(collect_nvd_stack())
    collected.extend(collect_shodan_ma())

    merged = _dedupe_merge(collected)
    # Conserver aussi le cache précédent pour items encore frais
    old = _load_cache()
    for oid, oitem in old.items():
        if oid not in merged:
            age = (_utcnow() - (oitem.published_at if oitem.published_at.tzinfo else oitem.published_at.replace(tzinfo=timezone.utc))).days
            if age < 30:
                merged[oid] = oitem

    with _lock:
        new_critical = [
            it for it in merged.values()
            if it.id not in _store
            and it.severity == "critical"
            and it.relevance_score >= 55
        ]
        _store = merged
        _last_collect_at = _utcnow()
        _persist_cache(_store)

    for it in new_critical:
        try:
            escalate_critical_threat(it)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Escalate skip: {exc}")

    return sorted(merged.values(), key=lambda x: x.relevance_score, reverse=True)


def list_threats(
    sector: str | None = None,
    min_severity: str | None = None,
    source: str | None = None,
    min_relevance: float = 0.0,
) -> list[MoroccoThreatItem]:
    order = ["low", "medium", "high", "critical"]
    min_idx = order.index(min_severity) if min_severity in order else 0
    items = collect_all(force=False) if not _store else sorted(
        _store.values(), key=lambda x: x.relevance_score, reverse=True
    )
    if not items and not _store:
        items = collect_all(force=True)
    out = []
    for it in items:
        if sector and sector.lower() not in [s.lower() for s in it.sector_tags]:
            continue
        if order.index(it.severity) < min_idx:
            continue
        if source and it.source != source:
            continue
        if it.relevance_score < min_relevance:
            continue
        out.append(it)
    return out


def get_threat(threat_id: str) -> MoroccoThreatItem | None:
    if not _store:
        collect_all()
    return _store.get(threat_id)


def correlate_threat(threat_id: str) -> dict[str, Any]:
    """Items liés : même CVE, même vendor, même secteur."""
    item = get_threat(threat_id)
    if not item:
        return {"error": "not_found", "id": threat_id}
    related = []
    for other in _store.values():
        if other.id == item.id:
            continue
        reasons = []
        shared_cve = set(c.upper() for c in item.cve_ids) & set(c.upper() for c in other.cve_ids)
        if shared_cve:
            reasons.append(f"CVE partagée: {', '.join(sorted(shared_cve))}")
        shared_vendor = set(item.vendors) & set(other.vendors)
        if shared_vendor:
            reasons.append(f"Vendor: {', '.join(sorted(shared_vendor))}")
        shared_sector = set(item.sector_tags) & set(other.sector_tags)
        if shared_sector:
            reasons.append(f"Secteur: {', '.join(sorted(shared_sector))}")
        if reasons:
            related.append({
                "item": other.model_dump(mode="json"),
                "reasons": reasons,
                "link_strength": len(reasons),
            })
    related.sort(key=lambda r: (r["link_strength"], r["item"].get("relevance_score", 0)), reverse=True)
    sectors = item.sector_tags or ["non précisé"]
    return {
        "threat": item.model_dump(mode="json"),
        "related": related[:30],
        "narrative": (
            f"Cette menace ({item.source.upper()}) touche potentiellement des organisations "
            f"marocaines des secteurs « {', '.join(sectors)} »"
            + (f" via {', '.join(item.cve_ids)}" if item.cve_ids else "")
            + (f" / vendors {', '.join(item.vendors)}" if item.vendors else "")
            + f". {len(related)} corrélation(s) multi-sources détectée(s)."
        ),
        "score_formula": WEIGHTS,
    }


def escalate_critical_threat(item: MoroccoThreatItem) -> dict[str, Any]:
    """
    Alerte proactive + suggestion de plan de remédiation pré-généré.
    Persiste dans la table alerts si DB dispo.
    """
    from app.db.database import SessionLocal
    from app.models.alert import Alert
    from app.services.remediation_engine import RemediationContext, generate_remediation_plan

    sector = (item.sector_tags or ["administration"])[0]
    is_oiv = sector in OIV_SECTORS
    plan = generate_remediation_plan(
        RemediationContext(
            incident_type="cve_exploitation" if item.cve_ids else "ddos",
            sector=sector,
            is_oiv=is_oiv,
            asset_criticality="critical" if item.severity == "critical" else "high",
            cve_id=item.cve_ids[0] if item.cve_ids else None,
            involve_personal_data=False,
        ),
        use_llm=False,  # rapide en job ; LLM optionnel côté API
    )
    title = f"[Maroc NT] {item.severity.upper()} — {item.title[:120]}"
    message = (
        f"Source: {item.source} · relevance={item.relevance_score}\n"
        f"CVE: {', '.join(item.cve_ids) or 'n/a'}\n"
        f"Plan suggéré (top actions): {'; '.join(plan.priority_actions[:3])}\n"
        f"Ref: {item.raw_ref}"
    )
    alert_id = None
    try:
        db = SessionLocal()
        try:
            alert = Alert(
                title=title,
                message=message,
                severity=item.severity,
                status="new",
            )
            db.add(alert)
            db.commit()
            db.refresh(alert)
            alert_id = alert.id
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Alert persist: {exc}")

    logger.info(f"Escalade Maroc NT: {title} alert={alert_id}")
    return {
        "alert_id": alert_id,
        "threat_id": item.id,
        "remediation_preview": plan.model_dump(mode="json"),
    }


def sources_registry() -> dict[str, Any]:
    return {
        "sources": MOROCCO_SOURCES,
        "oiv_sectors": OIV_SECTORS,
        "tech_stack": MOROCCO_TECH_STACK,
        "weights": WEIGHTS,
        "last_collect_at": _last_collect_at.isoformat() if _last_collect_at else None,
        "store_size": len(_store),
    }
