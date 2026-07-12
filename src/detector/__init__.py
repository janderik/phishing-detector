"""Phishing Detector Core Engine - URL analysis and classification."""

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


class PhishingDetector:
    """Core phishing URL detection engine."""

    def __init__(self):
        self.model = None
        self.feature_extractor = None
        self._load_model()

    def _load_model(self):
        try:
            from src.ml.model import PhishingModel
            self.model = PhishingModel()
            self.model.load()
        except Exception:
            print("[!] ML model not available, using rule-based detection")
            self.model = None

    def analyze(self, url: str) -> Dict:
        features = self._extract_features(url)

        if self.model:
            prediction = self.model.predict(features)
            confidence = prediction.get("confidence", 0.5)
            is_phishing = prediction.get("phishing", False)
        else:
            score = self._rule_based_score(features)
            is_phishing = score > 0.5
            confidence = score

        return {
            "url": url,
            "phishing": is_phishing,
            "confidence": round(confidence, 4),
            "risk_level": self._get_risk_level(confidence),
            "features": features,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

    def analyze_batch(self, urls: List[str]) -> List[Dict]:
        return [self.analyze(url) for url in urls]

    def _extract_features(self, url: str) -> Dict:
        features = {}
        parsed = urlparse(url)

        features["url_length"] = len(url)
        features["domain_length"] = len(parsed.hostname or "")
        features["path_length"] = len(parsed.path or "")
        features["query_length"] = len(parsed.query or "")

        features["uses_https"] = parsed.scheme == "https"
        features["has_port"] = ":" in (parsed.hostname or "")

        features["dot_count"] = url.count(".")
        features["hyphen_count"] = url.count("-")
        features["underscore_count"] = url.count("_")
        features["slash_count"] = url.count("/")
        features["question_mark_count"] = url.count("?")
        features["equal_sign_count"] = url.count("=")
        features["at_sign_count"] = url.count("@")
        features["exclamation_count"] = url.count("!")
        features["tilde_count"] = url.count("~")
        features["percent_count"] = url.count("%")

        hostname = parsed.hostname or ""
        features["subdomain_count"] = len(hostname.split(".")) - 2 if hostname else 0

        features["has_ip_address"] = 1 if self._is_ip_address(hostname) else 0
        features["digit_ratio"] = sum(c.isdigit() for c in url) / max(len(url), 1)
        features["letter_ratio"] = sum(c.isalpha() for c in url) / max(len(url), 1)

        features["has_suspicious_keywords"] = self._has_suspicious_keywords(url)
        features["has_login_keywords"] = self._has_login_keywords(url)
        features["has_financial_keywords"] = self._has_financial_keywords(url)

        features["entropy"] = self._calculate_entropy(url)
        features["has_encoded_chars"] = 1 if "%" in url else 0
        features["consecutive_dots"] = self._max_consecutive(url, ".")
        features["consecutive_hyphens"] = self._max_consecutive(url, "-")

        return features

    def _rule_based_score(self, features: Dict) -> float:
        score = 0.0

        if features["url_length"] > 75:
            score += 0.15
        if features["url_length"] > 150:
            score += 0.10

        if features["has_ip_address"]:
            score += 0.20

        if not features["uses_https"]:
            score += 0.10

        if features["subdomain_count"] > 2:
            score += 0.10

        if features["has_suspicious_keywords"]:
            score += 0.15

        if features["has_login_keywords"]:
            score += 0.10

        if features["digit_ratio"] > 0.3:
            score += 0.10

        if features["hyphen_count"] > 3:
            score += 0.05

        if features["at_sign_count"] > 0:
            score += 0.15

        if features["has_encoded_chars"]:
            score += 0.05

        if features["entropy"] > 4.0:
            score += 0.05

        return min(score, 1.0)

    def _is_ip_address(self, hostname: str) -> bool:
        parts = hostname.split(".")
        if len(parts) != 4:
            return False
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)

    def _has_suspicious_keywords(self, url: str) -> bool:
        keywords = ["login", "signin", "verify", "account", "update",
                     "secure", "banking", "confirm", "password", "suspend"]
        return any(kw in url.lower() for kw in keywords)

    def _has_login_keywords(self, url: str) -> bool:
        keywords = ["login", "signin", "auth", "sso", "oauth"]
        return any(kw in url.lower() for kw in keywords)

    def _has_financial_keywords(self, url: str) -> bool:
        keywords = ["bank", "paypal", "venmo", "crypto", "bitcoin", "wallet"]
        return any(kw in url.lower() for kw in keywords)

    def _calculate_entropy(self, text: str) -> float:
        import math
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        entropy = 0.0
        for count in freq.values():
            p = count / len(text)
            entropy -= p * math.log2(p)
        return entropy

    def _max_consecutive(self, text: str, char: str) -> int:
        max_count = 0
        current = 0
        for c in text:
            if c == char:
                current += 1
                max_count = max(max_count, current)
            else:
                current = 0
        return max_count

    def _get_risk_level(self, confidence: float) -> str:
        if confidence > 0.8:
            return "critical"
        elif confidence > 0.6:
            return "high"
        elif confidence > 0.4:
            return "medium"
        elif confidence > 0.2:
            return "low"
        return "safe"
