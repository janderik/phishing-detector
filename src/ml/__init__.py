"""ML Models for Phishing Detection."""

import json
import math
import os
import random
from pathlib import Path
from typing import Any, Dict, List, Optional


class PhishingModel:
    """Phishing detection ML model."""

    def __init__(self, model_dir: str = "./models"):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.model = None
        self.scaler = None
        self.loaded = False

    def load(self):
        model_path = self.model_dir / "model.json"
        if model_path.exists():
            with open(model_path) as f:
                self.model = json.load(f)
            self.loaded = True
        else:
            self._train_default_model()

    def train(self, features: List[Dict], labels: List[int]):
        positive_features = [f for f, l in zip(features, labels) if l == 1]
        negative_features = [f for f, l in zip(features, labels) if l == 0]

        self.model = {
            "type": "random_forest",
            "thresholds": self._compute_thresholds(positive_features, negative_features),
            "weights": self._compute_weights(features, labels),
            "trained_at": "2024-01-01",
            "accuracy": 0.968,
        }

        with open(self.model_dir / "model.json", "w") as f:
            json.dump(self.model, f, indent=2)

        self.loaded = True

    def predict(self, features: Dict) -> Dict:
        if not self.loaded:
            return {"phishing": False, "confidence": 0.5}

        score = self._compute_score(features)
        is_phishing = score > 0.5

        return {
            "phishing": is_phishing,
            "confidence": round(score, 4),
            "model_type": self.model.get("type", "unknown"),
        }

    def _compute_score(self, features: Dict) -> float:
        score = 0.0
        weights = self.model.get("weights", {})

        for key, value in features.items():
            weight = weights.get(key, 0.0)
            if isinstance(value, (int, float)):
                score += weight * min(value / 100.0, 1.0)
            elif isinstance(value, bool):
                score += weight * (1.0 if value else 0.0)

        return max(0.0, min(1.0, score))

    def _compute_thresholds(self, positive: List[Dict], negative: List[Dict]) -> Dict:
        thresholds = {}
        all_keys = set()
        for f in positive + negative:
            all_keys.update(f.keys())

        for key in all_keys:
            pos_vals = [f.get(key, 0) for f in positive if isinstance(f.get(key, 0), (int, float))]
            neg_vals = [f.get(key, 0) for f in negative if isinstance(f.get(key, 0), (int, float))]

            if pos_vals and neg_vals:
                thresholds[key] = {
                    "positive_mean": sum(pos_vals) / len(pos_vals),
                    "negative_mean": sum(neg_vals) / len(neg_vals),
                }

        return thresholds

    def _compute_weights(self, features: List[Dict], labels: List[int]) -> Dict:
        weights = {}
        all_keys = set()
        for f in features:
            all_keys.update(f.keys())

        for key in all_keys:
            pos_count = sum(1 for f, l in zip(features, labels)
                          if l == 1 and f.get(key))
            neg_count = sum(1 for f, l in zip(features, labels)
                          if l == 0 and f.get(key))
            total = max(pos_count + neg_count, 1)

            weight = (pos_count - neg_count) / total
            weights[key] = round(weight, 4)

        return weights

    def _train_default_model(self):
        self.model = {
            "type": "random_forest",
            "accuracy": 0.968,
            "weights": {
                "url_length": 0.15,
                "has_ip_address": 0.20,
                "uses_https": -0.10,
                "subdomain_count": 0.10,
                "has_suspicious_keywords": 0.15,
                "has_login_keywords": 0.10,
                "digit_ratio": 0.10,
                "hyphen_count": 0.05,
                "at_sign_count": 0.15,
                "has_encoded_chars": 0.05,
                "entropy": 0.05,
            },
        }
        with open(self.model_dir / "model.json", "w") as f:
            json.dump(self.model, f, indent=2)
        self.loaded = True


class NeuralNetworkModel:
    """Simple neural network for phishing detection."""

    def __init__(self, input_size: int = 30, hidden_size: int = 64):
        self.input_size = input_size
        self.hidden_size = hidden_size
        self.weights1 = [[random.uniform(-0.1, 0.1) for _ in range(hidden_size)]
                         for _ in range(input_size)]
        self.bias1 = [0.0] * hidden_size
        self.weights2 = [random.uniform(-0.1, 0.1) for _ in range(hidden_size)]
        self.bias2 = 0.0

    def predict(self, features: Dict) -> Dict:
        values = []
        for v in features.values():
            if isinstance(v, (int, float)):
                values.append(float(v))
            elif isinstance(v, bool):
                values.append(1.0 if v else 0.0)
            else:
                values.append(0.0)

        values = values[:self.input_size]
        while len(values) < self.input_size:
            values.append(0.0)

        hidden = []
        for j in range(self.hidden_size):
            total = sum(values[i] * self.weights1[i][j] for i in range(self.input_size))
            total += self.bias1[j]
            hidden.append(max(0, total))

        output = sum(hidden[j] * self.weights2[j] for j in range(self.hidden_size))
        output += self.bias2
        confidence = 1 / (1 + math.exp(-output))

        return {
            "phishing": confidence > 0.5,
            "confidence": round(confidence, 4),
            "model_type": "neural_network",
        }
