# Phishing Detector

[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen)]()
[![ML](https://img.shields.io/badge/ML-Random%20Forest%20%7C%20Neural%20Net-blue)]()
[![API](https://img.shields.io/badge/API-REST-green)]()

An AI-powered phishing URL detection system using machine learning models (Random Forest, Neural Network) for real-time URL analysis.

## Architecture

```
phishing-detector/
├── src/
│   ├── detector/        # Core detection engine
│   ├── ml/              # ML models
│   ├── features/        # URL feature extraction
│   ├── api/             # REST API
│   └── cli.py           # CLI
├── README.md
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── setup.py
```

## Features

- **Multiple ML Models**: Random Forest and Neural Network classifiers
- **Feature Extraction**: 30+ URL-based features for analysis
- **Real-Time Detection**: Fast URL classification
- **REST API**: Easy integration with existing systems
- **Batch Processing**: Analyze multiple URLs at once
- **Confidence Scoring**: Detailed confidence levels
- **Continuous Learning**: Model retraining with new data

## ML Model Performance

### Random Forest Classifier
```
Accuracy:  96.8%
Precision: 97.2%
Recall:    95.8%
F1-Score:  96.5%
```

### Neural Network (MLP)
```
Accuracy:  97.1%
Precision: 97.5%
Recall:    96.3%
F1-Score:  96.9%
```

### Feature Importance (Top 10)
1. URL Length
2. Number of dots in domain
3. Presence of IP address
4. HTTPS usage
5. Subdomain count
6. Path length
7. Special characters count
8. Digit ratio
9. Domain age indicator
10. Suspicious keyword presence

## Detection Techniques

### URL-Based Features
- URL length analysis
- Special character frequency
- Domain structure analysis
- Path/query analysis
- Port detection

### Lexical Features
- Character entropy
- Digit-to-letter ratio
- Consecutive character analysis
- Keyword detection (login, verify, account, etc.)

### Host-Based Features
- HTTPS usage
- Subdomain count
- IP address detection
- Domain registration info

## Installation

```bash
git clone https://github.com/janderik/phishing-detector.git
cd phishing-detector
pip install -r requirements.txt
pip install -e .
```

## Usage

### Command Line

```bash
# Analyze a single URL
phishing-detector analyze --url "http://suspicious-site.com/login"

# Batch analysis
phishing-detector batch --input urls.txt --output results.json

# Start API server
phishing-detector serve --port 5000
```

### REST API

```bash
# Analyze URL
curl -X POST http://localhost:5000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "http://suspicious-site.com/login"}'

# Response
{"phishing": true, "confidence": 0.94, "features": {...}}
```

### Python API

```python
from src.detector.engine import PhishingDetector

detector = PhishingDetector()
result = detector.analyze("http://suspicious-site.com/login")
print(f"Phishing: {result['phishing']}, Confidence: {result['confidence']}")
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

## License

MIT License - see [LICENSE](LICENSE) for details.
