"""Phishing Detector CLI."""

import argparse
import json
import sys
from src.detector import PhishingDetector


def cmd_analyze(args):
    detector = PhishingDetector()
    result = detector.analyze(args.url)
    print(json.dumps(result, indent=2))


def cmd_batch(args):
    detector = PhishingDetector()
    with open(args.input) as f:
        urls = [line.strip() for line in f if line.strip()]
    results = detector.analyze_batch(urls)
    with open(args.output, "w") as f:
        json.dump({"results": results}, f, indent=2)
    print(f"[+] Analyzed {len(results)} URLs, results saved to {args.output}")


def cmd_serve(args):
    from src.api import create_app
    app = create_app()
    app.run(host="0.0.0.0", port=args.port, debug=True)


def main():
    parser = argparse.ArgumentParser(description="Phishing URL Detector")
    subparsers = parser.add_subparsers(dest="command")

    analyze = subparsers.add_parser("analyze", help="Analyze a URL")
    analyze.add_argument("--url", required=True)
    analyze.set_defaults(func=cmd_analyze)

    batch = subparsers.add_parser("batch", help="Batch analyze URLs")
    batch.add_argument("--input", required=True, help="File with URLs (one per line)")
    batch.add_argument("--output", default="results.json")
    batch.set_defaults(func=cmd_batch)

    serve = subparsers.add_parser("serve", help="Start API server")
    serve.add_argument("--port", type=int, default=5000)
    serve.set_defaults(func=cmd_serve)

    args = parser.parse_args()
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
