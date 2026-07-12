"""URL Feature Extraction Module."""

import math
import re
from typing import Dict
from urllib.parse import urlparse


class FeatureExtractor:
    """Extract features from URLs for ML analysis."""

    def extract(self, url: str) -> Dict:
        features = {}
        parsed = urlparse(url)

        features["url_length"] = len(url)
        features["domain_length"] = len(parsed.hostname or "")
        features["path_length"] = len(parsed.path or "")
        features["query_length"] = len(parsed.query or "")
        features["fragment_length"] = len(parsed.fragment or "")

        features["uses_https"] = parsed.scheme == "https"
        features["has_port"] = bool(parsed.port)

        features["dot_count"] = url.count(".")
        features["hyphen_count"] = url.count("-")
        features["underscore_count"] = url.count("_")
        features["slash_count"] = url.count("/")
        features["question_count"] = url.count("?")
        features["equal_count"] = url.count("=")
        features["at_count"] = url.count("@")
        features["ampersand_count"] = url.count("&")
        features["exclamation_count"] = url.count("!")
        features["tilde_count"] = url.count("~")
        features["percent_count"] = url.count("%")

        hostname = parsed.hostname or ""
        parts = hostname.split(".")
        features["subdomain_count"] = max(0, len(parts) - 2)
        features["tld_length"] = len(parts[-1]) if parts else 0

        features["has_ip_address"] = self._is_ip(hostname)
        features["digit_ratio"] = sum(c.isdigit() for c in url) / max(len(url), 1)
        features["alpha_ratio"] = sum(c.isalpha() for c in url) / max(len(url), 1)

        features["suspicious_keywords"] = self._count_suspicious(url)
        features["login_keywords"] = self._count_login(url)

        features["entropy"] = self._entropy(url)
        features["has_encoded"] = 1 if "%" in url else 0
        features["max_consecutive_digits"] = self._max_consecutive(url, str.isdigit)
        features["max_consecutive_chars"] = self._max_consecutive(url, str.isalpha)

        return features

    def _is_ip(self, hostname: str) -> bool:
        parts = hostname.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False

    def _count_suspicious(self, url: str) -> int:
        keywords = ["login", "signin", "verify", "account", "update",
                     "secure", "banking", "confirm", "password", "suspend",
                     "alert", "notice", "security", "unlock"]
        return sum(1 for kw in keywords if kw in url.lower())

    def _count_login(self, url: str) -> int:
        keywords = ["login", "signin", "auth", "sso", "oauth", "session"]
        return sum(1 for kw in keywords if kw in url.lower())

    def _entropy(self, text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        entropy = 0.0
        for count in freq.values():
            p = count / len(text)
            entropy -= p * math.log2(p)
        return round(entropy, 4)

    def _max_consecutive(self, text: str, checker) -> int:
        max_count = 0
        current = 0
        for c in text:
            if checker(c):
                current += 1
                max_count = max(max_count, current)
            else:
                current = 0
        return max_count
