"""Write source cleaning, normalized overlap and template diagnostics locally."""
import argparse
import json
from pathlib import Path

from phishingguard.audit import overlap_report, template_report
from phishingguard.data import load_emails
from phishingguard.text import file_digest
from phishingguard.train import load_combined, resolve_default_data
from scripts.check_overlap import fingerprint as prefix_fingerprint, fingerprints as prefix_fingerprints


def run(paths, external):
    emails = load_combined(paths)
    report = {"source_sha256": {str(p): file_digest(p) for p in paths},
              "cleaned_rows": len(emails), "audit": emails.attrs,
              "templates": template_report(emails.text), "overlap": {}}
    prefixes = prefix_fingerprints(emails.text)
    for name, path in external.items():
        frame = load_emails(path, require_both_classes=False)
        row = overlap_report(frame.text, emails.text)
        row["prefix_120_matches_heuristic"] = int(frame.text.map(lambda t: prefix_fingerprint(t) in prefixes).sum())
        row["prefix_note"] = "First 120 normalized letters/digits, with subject-stripped references. Flags truncation/template matches, not proof of identical complete messages."
        row["templates"] = template_report(frame.text)
        row["source_sha256"] = file_digest(path)
        report["overlap"][name] = row
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", nargs="+", default=None, help='default: the commercial training data that is present')
    p.add_argument("--external", nargs="*", default=[])
    p.add_argument("--output", default="reports/current/data_audit.json")
    args = p.parse_args()
    report = run(args.data or resolve_default_data(), dict(x.split("=", 1) for x in args.external))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    print("Audited", report["cleaned_rows"], "emails; wrote", output)


if __name__ == "__main__":
    main()
