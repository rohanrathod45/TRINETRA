import os
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.schemas import ExtractedEntity, ExtractedIoc, NlpExtractResponse

try:
    import spacy
except ImportError:
    spacy = None

NLP_MODEL_NAME = os.getenv("NLP_MODEL_NAME", "en_core_web_sm")
_SPACY_NLP = None
_SPACY_LOADED_NAME: Optional[str] = None

if spacy is not None:
    try:
        _SPACY_NLP = spacy.load(NLP_MODEL_NAME)
        _SPACY_LOADED_NAME = NLP_MODEL_NAME
    except Exception:
        _SPACY_NLP = None
        _SPACY_LOADED_NAME = None

KNOWN_MALWARE = [
    "LockBit", "BlackCat", "ALPHV", "Emotet", "QakBot", "TrickBot", "Cobalt Strike",
    "Mimikatz", "WannaCry", "NotPetya", "Mirai", "AsyncRAT", "RedLine", "Lumma Stealer",
    "Agent Tesla", "Dridex", "IcedID", "Raccoon Stealer", "DarkGate", "Akira", "Cl0p",
    "BianLian", "Conti", "Ryuk", "SUNBURST", "Medusa", "Play", "Black Basta",
]

KNOWN_ACTORS = [
    "APT28", "APT29", "APT41", "Lazarus Group", "Fancy Bear", "Cozy Bear",
    "Volt Typhoon", "Salt Typhoon", "Midnight Blizzard", "Scattered Spider",
    "FIN7", "FIN11", "Sandworm", "Charming Kitten", "Kimsuky", "Turla", "MuddyWater",
]

KNOWN_CAMPAIGNS = [
    "SUNBURST", "SolarWinds", "Operation Aurora", "Operation Triangulation",
]

FILE_EXT_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "sh", "py", "js", "json", "xml",
    "yaml", "yml", "csv", "txt", "log", "md", "pdf", "doc", "docx", "xls", "xlsx",
    "zip", "tar", "gz", "rar", "7z", "png", "jpg", "jpeg", "gif", "svg", "html",
    "htm", "css", "php", "asp", "jsp", "jar", "bin", "iso", "msi", "apk", "elf",
}

IPV4_EXACT_RE = re.compile(
    r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"
)
DOMAIN_EXACT_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)

CVE_RE = re.compile(r"\bCVE-(?:1999|20\d{2})-\d{4,7}\b", re.I)
SHA256_RE = re.compile(r"(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])", re.I)
SHA1_RE = re.compile(r"(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])", re.I)
MD5_RE = re.compile(r"(?<![a-f0-9])[a-f0-9]{32}(?![a-f0-9])", re.I)
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>()\[\]]+", re.I)
IPV4_SCAN_RE = re.compile(r"(?<![a-zA-Z\d.])(?:\d{1,3}\.){3}\d{1,3}(?![a-zA-Z\d.])")
DOMAIN_SCAN_RE = re.compile(
    r"(?<![a-zA-Z0-9@._-])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9._-])"
)
CAMPAIGN_PHRASE_RE = re.compile(
    r"\b(Operation\s+[A-Z][a-zA-Z0-9-]+(?:\s+[A-Z][a-zA-Z0-9-]+)?|[A-Z][a-zA-Z0-9-]+\s+campaign)\b"
)


def get_nlp_status() -> Dict[str, Optional[str]]:
    return {
        "engine": "spacy+rules" if _SPACY_NLP is not None else "rules-fallback",
        "spacy_model": _SPACY_LOADED_NAME,
    }


def _refang_text(raw_text: str) -> str:
    text = re.sub(r"hxxps(?:\[:\]|:)//", "https://", raw_text, flags=re.I)
    text = re.sub(r"hxxp(?:\[:\]|:)//", "http://", text, flags=re.I)
    text = re.sub(r"https\[:\]//", "https://", text, flags=re.I)
    text = re.sub(r"http\[:\]//", "http://", text, flags=re.I)
    return text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[:]", ":")


def _snippet(text: str, start: int, end: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    chunk = text[left:right].replace("\n", " ").strip()
    return f"...{chunk}..." if (left > 0 or right < len(text)) else chunk


def _extract_iocs(text: str, source: str, source_url: Optional[str]) -> List[ExtractedIoc]:
    dedup: Dict[Tuple[str, str], ExtractedIoc] = {}

    def add_ioc(val: str, norm: str, ioc_type: str, confidence: int) -> None:
        key = (ioc_type, norm)
        if key not in dedup:
            dedup[key] = ExtractedIoc(
                value=val,
                normalized_value=norm,
                type=ioc_type,
                confidence=confidence,
                source=source,
                source_url=source_url,
            )

    for m in CVE_RE.findall(text):
        upper = m.upper()
        add_ioc(upper, upper.lower(), "cve", 90)

    for m in SHA256_RE.findall(text):
        low = m.lower()
        add_ioc(low, low, "sha256", 88)

    for m in SHA1_RE.findall(text):
        low = m.lower()
        add_ioc(low, low, "sha1", 82)

    for m in MD5_RE.findall(text):
        low = m.lower()
        add_ioc(low, low, "md5", 78)

    masked = text
    for raw_url in URL_RE.findall(text):
        cleaned = raw_url.rstrip(".,;:!?)]}")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if parsed.scheme in ("http", "https") and (IPV4_EXACT_RE.match(host) or DOMAIN_EXACT_RE.match(host)):
            norm_url = cleaned.lower().rstrip("/") if parsed.path in ("", "/") and not parsed.query else cleaned.lower()
            add_ioc(cleaned, norm_url, "url", 80)
            host_type = "ipv4" if IPV4_EXACT_RE.match(host) else "domain"
            if host_type == "ipv4" or host.split(".")[-1] not in FILE_EXT_TLDS:
                add_ioc(host, host, host_type, 80)
        masked = masked.replace(raw_url, " ")

    for ip in IPV4_SCAN_RE.findall(masked):
        if IPV4_EXACT_RE.match(ip):
            add_ioc(ip, ip, "ipv4", 78)

    for dom in DOMAIN_SCAN_RE.findall(masked):
        clean_dom = dom.rstrip(".").lower()
        tld = clean_dom.split(".")[-1]
        if len(clean_dom) >= 3 and DOMAIN_EXACT_RE.match(clean_dom) and tld not in FILE_EXT_TLDS:
            add_ioc(clean_dom, clean_dom, "domain", 75)

    return list(dedup.values())


def _match_terms(
    text: str,
    terms: List[str],
    entity_type: str,
    confidence: int,
    source: str,
    source_url: Optional[str],
) -> List[ExtractedEntity]:
    found: Dict[str, ExtractedEntity] = {}
    for term in terms:
        clean = term.strip()
        if len(clean) < 2:
            continue
        pattern = re.compile(rf"\b{re.escape(clean)}\b", re.I)
        match = pattern.search(text)
        if match:
            key = clean.lower()
            if key not in found:
                found[key] = ExtractedEntity(
                    name=clean,
                    entity_type=entity_type,
                    confidence=confidence,
                    source=source,
                    source_url=source_url,
                    evidence_snippet=_snippet(text, match.start(), match.end()),
                )
    return list(found.values())


def process_intelligence_text(
    raw_text: str,
    source: str = "manual-advisory",
    source_url: Optional[str] = None,
    known_actors: Optional[List[str]] = None,
) -> NlpExtractResponse:
    text = _refang_text(raw_text)
    iocs = _extract_iocs(text, source, source_url)

    # Combine built-in actor list with MongoDB MITRE ATT&CK actors passed from backend
    merged_actors = list(dict.fromkeys([*KNOWN_ACTORS, *(known_actors or [])]))

    malware = _match_terms(text, KNOWN_MALWARE, "malware", 85, source, source_url)
    threat_actors = _match_terms(text, merged_actors, "threat-actor", 85, source, source_url)

    campaigns_dict: Dict[str, ExtractedEntity] = {
        c.name.lower(): c
        for c in _match_terms(text, KNOWN_CAMPAIGNS, "campaign", 80, source, source_url)
    }
    for m in CAMPAIGN_PHRASE_RE.finditer(text):
        phrase = m.group(1).strip()
        key = phrase.lower()
        if key not in campaigns_dict:
            campaigns_dict[key] = ExtractedEntity(
                name=phrase,
                entity_type="campaign",
                confidence=75,
                source=source,
                source_url=source_url,
                evidence_snippet=_snippet(text, m.start(), m.end()),
            )
    campaigns = list(campaigns_dict.values())

    # Use spaCy NER for organizations/vendors where available, excluding already-classified terms
    organizations: List[ExtractedEntity] = []
    if _SPACY_NLP is not None:
        excluded_names = {
            *[e.name.lower() for e in malware],
            *[e.name.lower() for e in threat_actors],
            *[e.name.lower() for e in campaigns],
            *[i.normalized_value for i in iocs],
        }
        seen_orgs = set()
        doc = _SPACY_NLP(text[:50000])
        for ent in doc.ents:
            if ent.label_ in ("ORG", "PRODUCT"):
                clean_name = ent.text.strip()
                norm = clean_name.lower()
                if (
                    len(clean_name) >= 2
                    and norm not in excluded_names
                    and norm not in seen_orgs
                    and not CVE_RE.search(clean_name)
                ):
                    seen_orgs.add(norm)
                    organizations.append(
                        ExtractedEntity(
                            name=clean_name,
                            entity_type="organization" if ent.label_ == "ORG" else "product",
                            confidence=70,
                            source=source,
                            source_url=source_url,
                            evidence_snippet=_snippet(text, ent.start_char, ent.end_char),
                        )
                    )

    status = get_nlp_status()
    summary = (
        f"Extracted {len(iocs)} IOC(s), {len(malware)} malware mention(s), "
        f"{len(threat_actors)} threat actor(s), {len(campaigns)} campaign(s), "
        f"and {len(organizations)} organization/product entity(ies) from {source}."
    )

    return NlpExtractResponse(
        engine=status["engine"] or "rules-fallback",
        spacy_model=status["spacy_model"],
        iocs=iocs,
        malware=malware,
        threat_actors=threat_actors,
        campaigns=campaigns,
        organizations=organizations[:20],
        summary=summary,
    )
