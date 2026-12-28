import argparse
import json
from pathlib import Path


from phishingguard.artifacts import load_local_model
from phishingguard.inference import assess_email
from phishingguard.eml import parse_file_bytes
from phishingguard.headers import analyze as analyze_headers


def main():
    parser = argparse.ArgumentParser(description="Analyze email text")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text")
    source.add_argument("--file")
    parser.add_argument("--profile", default="balanced",
                        choices=["balanced", "low_false_positives", "very_low_false_positives"],
                        help="decision threshold; the last two use thresholds stored with the model")
    parser.add_argument("--model", default="models/selected.joblib" if Path("models/selected.joblib").is_file() else "models/baseline.joblib")
    args = parser.parse_args()

    findings = None
    try:
        if args.text is not None:
            message = args.text
        else:
            parsed = parse_file_bytes(Path(args.file).read_bytes(), Path(args.file).suffix)
            message = parsed.combined
            if Path(args.file).suffix.lower() == ".eml":
                findings = analyze_headers(parsed)
    except (OSError, UnicodeError) as error:
        parser.error(f"Could not read email: {error}")
    model_path = Path(args.model)
    if not model_path.is_file():
        parser.error("Model not found. Train the classifier first.")

    try:
        model = load_local_model(model_path)
        threshold = 0.5
        info_path = model_path.with_suffix(".json")
        info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.is_file() else {}
        if args.profile != "balanced":
            points = info.get("operating_points", {})
            if args.profile not in points:
                parser.error(f"This model has no {args.profile} threshold; retrain it with phishingguard-train.")
            threshold = points[args.profile]["threshold"]
        result = assess_email(model, message, threshold=threshold, window_threshold=info.get("window_threshold"))
        result["threshold"] = threshold
    except (ValueError, OSError) as error:
        parser.error(str(error))
    if findings is not None:
        result["header_findings"], result["header_risk"] = findings
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
