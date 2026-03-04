#!/usr/bin/env python3
"""
Phishing Scanner
----------------
1. Extrait toutes les URLs du fichier (PDF, Office, HTML, texte brut)
2. Vérifie chaque URL contre Google Safe Browsing API (gratuit, 10k req/jour)
3. Analyse heuristique : mots-clés phishing, domaines imitateurs, urgence
4. Vérifie les domaines contre OpenPhish (feed public gratuit, pas de clé)
"""
import hashlib
import json
import logging
import re
import urllib.parse

import requests

logger = logging.getLogger("phishing_scanner")

# ── Patterns URL ──────────────────────────────────────────────────────────────
URL_RE = re.compile(
    r'https?://[^\s\'"<>\]\[)(\{\}\\,;|]{4,300}',
    re.IGNORECASE
)

# ── Marques fréquemment imitées ───────────────────────────────────────────────
BRAND_KEYWORDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "facebook", "instagram",
    "netflix", "spotify", "binance", "coinbase", "kraken", "blockchain",
    "impots", "impot", "dgfip", "gouv", "ameli", "caf", "cpam",
    "banque", "boursorama", "bnp", "credit-agricole", "lcl", "societe-generale",
    "ing", "hsbc", "barclays", "halifax", "lloyds", "natwest", "santander",
    "ebay", "aliexpress", "leboncoin", "laposte", "colissimo", "chronopost",
    "dhl", "fedex", "ups", "worldline", "stripe", "visa", "mastercard",
]

# ── Mots-clés phishing dans le contenu ───────────────────────────────────────
PHISHING_CONTENT_KEYWORDS = [
    # Urgence / menace
    "verify your account", "verify your identity", "confirm your account",
    "your account has been", "account suspended", "account locked",
    "unusual activity", "unauthorized access", "security alert",
    "immediate action required", "act now", "expires in",
    # Credential harvesting
    "enter your password", "enter your username", "login to continue",
    "sign in to verify", "update your payment", "update billing",
    "confirm your payment", "payment declined", "card declined",
    # Français
    "vérifiez votre compte", "compte suspendu", "accès bloqué",
    "activité suspecte", "connexion non autorisée", "alerte de sécurité",
    "action requise", "mise à jour requise", "mettre à jour votre",
    "confirmer votre identité", "valider votre compte",
    "votre colis", "livraison échouée", "frais de livraison",
    "remboursement disponible", "trop-perçu fiscal",
]

# ── Indicateurs de domaine suspect ───────────────────────────────────────────
SUSPICIOUS_TLD = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
                  ".loan", ".win", ".bid", ".stream", ".download", ".accountant"}


class PhishingScanner:
    def __init__(self, path: str, gsb_api_key: str = ""):
        self.path      = path
        self.gsb_key   = gsb_api_key
        self._opf_list = None   # cache OpenPhish

    # ── Extraction URLs ───────────────────────────────────────────────────────
    def _extract_urls(self) -> list[str]:
        urls = set()
        try:
            # Lecture brute (fonctionne pour HTML, texte, et partiellement PDF/Office)
            with open(self.path, "rb") as f:
                raw = f.read(5 * 1024 * 1024)  # max 5 MB lu

            # Texte brut
            text = raw.decode("utf-8", errors="replace")
            for m in URL_RE.finditer(text):
                u = m.group(0).rstrip(".,;)")
                urls.add(u)

            # PDF : chercher /URI dans le binaire
            for m in re.finditer(rb"/URI\s*\(([^)]{4,300})\)", raw):
                try:
                    urls.add(m.group(1).decode("latin-1").strip())
                except Exception:
                    pass

            # HTML : href et action
            for m in re.finditer(r'(?:href|action|src)\s*=\s*["\']([^"\']{4,300})["\']',
                                  text, re.IGNORECASE):
                u = m.group(1).strip()
                if u.startswith("http"):
                    urls.add(u)

        except Exception as e:
            logger.warning(f"Extraction URLs: {e}")

        # Nettoyer et dédupliquer
        clean = []
        seen_domains = set()
        for u in urls:
            try:
                p = urllib.parse.urlparse(u)
                if p.scheme in ("http", "https") and p.netloc:
                    clean.append(u)
                    seen_domains.add(p.netloc.lower())
            except Exception:
                pass

        return clean[:100], seen_domains  # max 100 URLs

    # ── Google Safe Browsing ──────────────────────────────────────────────────
    def _check_gsb(self, urls: list[str]) -> list[dict]:
        if not self.gsb_key or not urls:
            return []
        try:
            endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_key}"
            payload = {
                "client":    {"clientId": "securedownload", "clientVersion": "2.0"},
                "threatInfo": {
                    "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING",
                                         "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes":    ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries":    [{"url": u} for u in urls[:500]],
                },
            }
            r = requests.post(endpoint, json=payload, timeout=15)
            r.raise_for_status()
            data = r.json()
            matches = data.get("matches", [])
            return [
                {
                    "url":         m.get("threat", {}).get("url", ""),
                    "threat_type": m.get("threatType", ""),
                    "platform":    m.get("platformType", ""),
                }
                for m in matches
            ]
        except Exception as e:
            logger.warning(f"Google Safe Browsing: {e}")
            return []

    # ── OpenPhish (feed public, sans clé) ────────────────────────────────────
    def _check_openphish(self, domains: set) -> list[str]:
        if not domains:
            return []
        try:
            if self._opf_list is None:
                r = requests.get("https://openphish.com/feed.txt", timeout=10)
                if r.ok:
                    self._opf_list = set()
                    for line in r.text.splitlines():
                        try:
                            d = urllib.parse.urlparse(line.strip()).netloc.lower()
                            if d:
                                self._opf_list.add(d)
                        except Exception:
                            pass
                else:
                    self._opf_list = set()
            return [d for d in domains if d in self._opf_list]
        except Exception as e:
            logger.warning(f"OpenPhish: {e}")
            return []

    # ── Heuristiques domaines ─────────────────────────────────────────────────
    def _check_domains(self, domains: set, urls: list[str]) -> dict:
        brand_matches   = []  # domaine imite une marque connue
        suspicious_tlds = []  # TLD à haut risque
        typosquatting   = []  # ex: "paypa1.com", "amaz0n.net"

        for domain in domains:
            d = domain.lower().split(":")[0]  # ignorer le port

            # TLD suspect
            for tld in SUSPICIOUS_TLD:
                if d.endswith(tld):
                    suspicious_tlds.append(domain)
                    break

            # Marque dans le domaine mais pas comme domaine officiel
            for brand in BRAND_KEYWORDS:
                if brand in d:
                    # Heuristique : si "paypal" dans le domaine mais pas "paypal.com" exact
                    official = brand.replace("-", "") + ".com"
                    if not d.startswith(brand + ".") and d != official:
                        brand_matches.append({"domain": domain, "brand": brand})
                    break

            # Typosquatting simple : chiffres remplaçant lettres (a→4, e→3, i→1, o→0)
            normalized = d.replace("4", "a").replace("3", "e").replace("1", "i").replace("0", "o")
            for brand in BRAND_KEYWORDS:
                if brand in normalized and brand not in d:
                    typosquatting.append({"domain": domain, "looks_like": brand})
                    break

        return {
            "brand_impersonation": brand_matches[:10],
            "suspicious_tlds":     suspicious_tlds[:10],
            "typosquatting":       typosquatting[:10],
        }

    # ── Heuristiques contenu ──────────────────────────────────────────────────
    def _check_content(self) -> list[str]:
        found = []
        try:
            with open(self.path, "rb") as f:
                text = f.read(2 * 1024 * 1024).decode("utf-8", errors="replace").lower()
            for kw in PHISHING_CONTENT_KEYWORDS:
                if kw.lower() in text:
                    found.append(kw)
        except Exception:
            pass
        return found[:15]

    # ── Analyse principale ────────────────────────────────────────────────────
    def analyze(self) -> dict:
        result = {
            "urls_found":          0,
            "gsb_threats":         [],   # Google Safe Browsing
            "openphish_hits":      [],   # OpenPhish blacklist
            "brand_impersonation": [],   # domaines imitant des marques
            "suspicious_tlds":     [],   # TLD suspects
            "typosquatting":       [],   # typosquatting détecté
            "phishing_keywords":   [],   # mots-clés phishing dans le contenu
            "phishing_score":      0,
            "verdict":             "CLEAN",
        }

        urls, domains = self._extract_urls()
        result["urls_found"] = len(urls)

        if not urls and not domains:
            result["verdict"] = "CLEAN"
            result["note"]    = "Aucune URL trouvée dans le fichier"
            return result

        # Google Safe Browsing
        result["gsb_threats"] = self._check_gsb(urls)

        # OpenPhish (si réseau disponible)
        result["openphish_hits"] = self._check_openphish(domains)

        # Heuristiques domaines
        domain_check = self._check_domains(domains, urls)
        result["brand_impersonation"] = domain_check["brand_impersonation"]
        result["suspicious_tlds"]     = domain_check["suspicious_tlds"]
        result["typosquatting"]       = domain_check["typosquatting"]

        # Heuristiques contenu
        result["phishing_keywords"] = self._check_content()

        # ── Score ─────────────────────────────────────────────────────────────
        score = 0
        score += len(result["gsb_threats"])         * 80  # très fort signal
        score += len(result["openphish_hits"])       * 70
        score += len(result["brand_impersonation"])  * 25
        score += len(result["typosquatting"])        * 30
        score += len(result["suspicious_tlds"])      * 10
        score += len(result["phishing_keywords"])    *  5

        result["phishing_score"] = min(score, 100)
        result["verdict"] = (
            "MALICIOUS"  if result["phishing_score"] >= 60 else
            "SUSPICIOUS" if result["phishing_score"] >= 20 else
            "CLEAN"
        )

        return result