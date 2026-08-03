"""
MOROCCO_SOURCES — registre des sources CTI Maroc (cadre 100 % légal).

Règle stricte : uniquement sources officielles / ouvertes.
Interdit : dark web, données volées, marchés illicites, dumps credentials.
Chaque entrée documente la légitimité pour soutenance / audit.
"""

MOROCCO_SOURCES = {
    "dgssi": {
        "name": "DGSSI / maCERT — Bulletins de sécurité",
        "url": "https://www.dgssi.gov.ma/fr/bulletins/",
        "type": "official_gov",
        # Légitimité : autorité nationale marocaine (Direction Générale de la
        # Sécurité des Systèmes d'Information). Bulletins publics officiels.
        "legitimacy": "Source gouvernementale officielle Maroc — bulletins publics.",
        "legal": True,
        "requires_api_key": False,
        "enabled": True,
    },
    "abuseipdb": {
        "name": "AbuseIPDB — Blacklist filtrée countryCode=MA",
        "url": "https://www.abuseipdb.com/",
        "api": "https://api.abuseipdb.com/api/v2/blacklist",
        "type": "osint_reputational",
        # Légitimité : base de réputation IP communautaire, API publique documentée.
        # Filtre géographique MA uniquement — pas de données volées.
        "legitimacy": "API publique de réputation IP ; filtre pays Maroc.",
        "legal": True,
        "requires_api_key": True,
        "enabled": True,
    },
    "otx": {
        "name": "AlienVault OTX — pulses Morocco / North Africa",
        "url": "https://otx.alienvault.com/",
        "type": "osint_community",
        # Légitimité : plateforme OSINT ouverte AT&T/AlienVault, pulses partagés
        # volontairement par la communauté. Filtre géographique uniquement.
        "legitimacy": "OSINT communautaire ouvert — pulses publics tagués Maroc.",
        "legal": True,
        "requires_api_key": True,
        "enabled": True,
    },
    "nvd": {
        "name": "NIST NVD — CVE filtrées stack technologique Maroc",
        "url": "https://nvd.nist.gov/",
        "api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "type": "official_standards",
        # Légitimité : base CVE officielle NIST (États-Unis), données publiques.
        "legitimacy": "Base CVE officielle NIST — données publiques.",
        "legal": True,
        "requires_api_key": False,
        "enabled": True,
    },
    "shodan": {
        "name": "Shodan — services exposés country:MA",
        "url": "https://www.shodan.io/",
        "type": "osint_internet_scan",
        # Légitimité : scan Internet public (bannières / ports ouverts).
        # Usage défensif ASM uniquement — pas d'exploitation.
        "legitimacy": "Scan Internet public (bannières) — posture défensive ASM.",
        "legal": True,
        "requires_api_key": True,
        "enabled": True,
    },
    "cisa_kev": {
        "name": "CISA Known Exploited Vulnerabilities",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "api": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "type": "official_gov",
        # Légitimité : catalogue officiel CISA des CVE activement exploitées.
        "legitimacy": "Catalogue officiel CISA KEV — exploitation active confirmée.",
        "legal": True,
        "requires_api_key": False,
        "enabled": True,
    },
}

# Secteurs OIV — loi 05-20 relative à la cybersécurité (Maroc)
OIV_SECTORS = [
    "energie",
    "transport",
    "sante",
    "telecom",
    "finance",
    "eau",
    "administration",
]

# Vendors / produits dominants du paysage techno marocain (banque, ERP, infra)
# Curé pour le scoring de pertinence — éditable sans redéploiement (JSON miroir).
MOROCCO_TECH_STACK = [
    {"vendor": "Temenos", "products": ["Transact", "T24", "Infinity"], "sectors": ["finance"]},
    {"vendor": "Oracle", "products": ["FLEXCUBE", "Database", "WebLogic", "Identity Manager"], "sectors": ["finance", "administration"]},
    {"vendor": "Sopra Banking Software", "products": ["Sopra Banking", "Amplitude"], "sectors": ["finance"]},
    {"vendor": "Path Solutions", "products": ["iMAL"], "sectors": ["finance"]},
    {"vendor": "SAP", "products": ["Business One", "S/4HANA", "S4HANA", "ERP"], "sectors": ["finance", "energie", "telecom"]},
    {"vendor": "Microsoft", "products": ["Windows", "Exchange", "Active Directory", "Azure", "Office"], "sectors": ["administration", "finance", "telecom"]},
    {"vendor": "Fortinet", "products": ["FortiGate", "FortiOS", "FortiCloud"], "sectors": ["telecom", "finance", "administration"]},
    {"vendor": "VMware", "products": ["ESXi", "vCenter", "VeloCloud"], "sectors": ["telecom", "administration"]},
    {"vendor": "Cisco", "products": ["IOS", "ASA", "Firepower"], "sectors": ["telecom", "energie"]},
    {"vendor": "Check Point", "products": ["Security Gateway", "Quantum"], "sectors": ["finance", "telecom"]},
    {"vendor": "Linux", "products": ["Kernel", "XFS"], "sectors": ["administration", "telecom"]},
    {"vendor": "Apache", "products": ["HTTP Server", "Tomcat", "Struts"], "sectors": ["administration", "telecom"]},
    {"vendor": "Adobe", "products": ["Magento", "ColdFusion"], "sectors": ["telecom"]},
    {"vendor": "Joomla", "products": ["CMS", "SP Page Builder"], "sectors": ["administration"]},
]
