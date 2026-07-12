"""Phishing Detector REST API."""

try:
    from flask import Flask, request, jsonify
except ImportError:
    Flask = None

from datetime import datetime, timezone
from src.detector import PhishingDetector


def create_app():
    if Flask is None:
        raise ImportError("Flask required")

    app = Flask(__name__)
    detector = PhishingDetector()

    @app.route("/api/v1/analyze", methods=["POST"])
    def analyze():
        data = request.get_json()
        url = data.get("url", "")
        if not url:
            return jsonify({"error": "No URL provided"}), 400

        result = detector.analyze(url)
        return jsonify(result)

    @app.route("/api/v1/batch", methods=["POST"])
    def batch_analyze():
        data = request.get_json()
        urls = data.get("urls", [])
        if not urls:
            return jsonify({"error": "No URLs provided"}), 400

        results = detector.analyze_batch(urls)
        return jsonify({"results": results, "total": len(results)})

    @app.route("/api/v1/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "version": "1.0.0",
            "model_loaded": detector.model is not None,
        })

    return app


def main():
    app = create_app()
    app.run(host="0.0.0.0", port=5000, debug=True)
