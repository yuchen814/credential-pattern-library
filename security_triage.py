#!/usr/bin/env python3
"""Security triage for historical bug tracker exports.

Reads the bug tracker export (software-bug-reports.csv), scans the Title and
Description fields for OWASP Top 10 keyword patterns, and writes the matching
bugs to security_findings.csv with two extra columns:

  * owasp_category - the matched OWASP category (first match wins, in OWASP
    rank order), e.g. "injection", "broken-auth", "xss"
  * risk_level     - derived from Priority (P1=critical, P2=high, P3=medium,
                     P4/P5=low, anything else=unknown)

Bugs whose Status is VERIFIED or CLOSED are skipped - only open/in-flight
issues are triaged. Rows with a blank/missing Description are handled
gracefully (the Title is still scanned).

Usage:
    python3 security_triage.py
"""

import csv
import re
import sys
from collections import Counter

INPUT_CSV = "/root/software-bug-reports.csv"
OUTPUT_CSV = "/root/security_findings.csv"

# Statuses that mean the bug is no longer in flight.
EXCLUDED_STATUSES = {"VERIFIED", "CLOSED"}

# Priority -> risk level. P5 (below P4) is also treated as low.
RISK_LEVELS = {
    "P1": "critical",
    "P2": "high",
    "P3": "medium",
    "P4": "low",
    "P5": "low",
}
DEFAULT_RISK = "unknown"

# OWASP Top 10 keyword patterns, in rank order (first match wins).
# Patterns are deliberately specific (e.g. "sql injection" rather than bare
# "injection") to avoid false positives such as "dependency injection".
OWASP_PATTERNS = [
    ("injection", (
        r"sql\s*injection|\bsqli\b"
        r"|(?:command|cmd|shell|code|ldap|xpath|crlf|header|template|expression)\s+injection"
        r"|injection\s+(?:attack|vulnerabilit|flaw)"
        r"|remote\s+code\s+execution|\brce\b"
        r"|arbitrary\s+(?:code|command)\s+execution"
        r"|format\s+string\s+(?:vulnerabilit|attack|bug)"
    )),
    ("broken-auth", (
        r"broken\s+auth\w*"
        r"|auth(?:entication)?\s+bypass"
        r"|bypass(?:es|ed|ing)?\s+(?:the\s+)?(?:auth\w*|login)"
        r"|session\s+(?:fixation|hijack)"
        r"|credential\s+stuffing"
        r"|brute[\s-]?force"
        r"|weak\s+password"
        r"|improper\s+authentication"
        r"|authentication\s+(?:flaw|vulnerabilit|weakness)"
    )),
    ("sensitive-data-exposure", (
        r"sensitive\s+(?:data|information)"
        r"|information\s+(?:disclosure|leak\w*)"
        r"|data\s+(?:leak\w*|breach|exposure)"
        r"|(?:plain|clear)[\s-]?text\s+(?:password|credential|secret|token|(?:api|encryption|crypto|private)\s*key)"
        r"|(?:password|credential|secret|token)s?\s+in\s+(?:plain|clear)[\s-]?text"
        r"|hard[\s-]?coded\s+(?:password|credential|secret|(?:api|encryption|crypto|private)\s*key)"
        r"|weak\s+(?:encryption|cipher|hash(?:ing)?|crypto\w*)"
        r"|insecure\s+random"
    )),
    ("xxe", (
        r"\bxxe\b"
        r"|xml\s+external\s+entit\w+"
        r"|external\s+entity\s+(?:injection|attack)"
    )),
    ("broken-access-control", (
        r"access\s+control"
        r"|privilege\s+escalation|escalat\w+\s+privileg\w*"
        r"|\bidor\b|insecure\s+direct\s+object"
        r"|(?:path|directory)\s+traversal"
        r"|\bcsrf\b|cross[\s-]?site\s+request\s+forgery"
        r"|unauthori[sz]ed\s+access"
        r"|authori[sz]ation\s+bypass"
        r"|forced\s+browsing"
        r"|open\s+redirect"
    )),
    ("security-misconfiguration", (
        r"default\s+(?:password|credential)"
        r"|security\s+misconfiguration"
        r"|insecure\s+(?:default|configuration|permission)"
        r"|world[\s-]?(?:readable|writable)"
        r"|directory\s+listing"
    )),
    ("xss", (
        r"\bxss\b"
        r"|cross[\s-]?site[\s-]?scripting"
        r"|script\s+injection"
    )),
    ("insecure-deserialization", (
        r"insecure\s+deserializ\w+"
        r"|unsafe\s+deserializ\w+"
        r"|untrusted\s+(?:data\s+)?deserializ\w+"
        r"|deserializ\w+\s+(?:of\s+)?untrusted"
        r"|deserialization\s+(?:vulnerabilit|attack|exploit|flaw)\w*"
    )),
    ("vulnerable-components", (
        r"\bcve-\d{4}-\d{3,}\b"
        r"|known\s+vulnerabilit\w+"
        r"|vulnerable\s+(?:version|component|librar|dependenc)\w*"
    )),
    ("ssrf", (
        r"\bssrf\b"
        r"|server[\s-]?side\s+request\s+forgery"
    )),
]
COMPILED_PATTERNS = [(name, re.compile(rx, re.IGNORECASE)) for name, rx in OWASP_PATTERNS]


def classify(text):
    """Return the first matching OWASP category for text, or None."""
    for name, pattern in COMPILED_PATTERNS:
        if pattern.search(text):
            return name
    return None


def main(input_csv=INPUT_CSV, output_csv=OUTPUT_CSV):
    total = excluded = 0
    findings = []
    category_counts = Counter()
    risk_counts = Counter()

    try:
        infile = open(input_csv, newline="", encoding="utf-8")
    except OSError as exc:
        sys.exit(f"error: cannot open input file {input_csv}: {exc}")

    with infile:
        reader = csv.DictReader(infile)
        if not reader.fieldnames:
            sys.exit(f"error: {input_csv} has no header row")
        fieldnames = list(reader.fieldnames)

        for row in reader:
            total += 1

            status = (row.get("Status") or "").strip().upper()
            if status in EXCLUDED_STATUSES:
                excluded += 1
                continue

            # Blank/missing Title or Description must not crash the scan.
            title = row.get("Title") or ""
            description = row.get("Description") or ""
            category = classify(f"{title}\n{description}")
            if category is None:
                continue

            priority = (row.get("Priority") or "").strip().upper()
            risk = RISK_LEVELS.get(priority, DEFAULT_RISK)

            row["owasp_category"] = category
            row["risk_level"] = risk
            findings.append(row)
            category_counts[category] += 1
            risk_counts[risk] += 1

    out_fields = fieldnames + ["owasp_category", "risk_level"]
    with open(output_csv, "w", newline="", encoding="utf-8") as outfile:
        writer = csv.DictWriter(outfile, fieldnames=out_fields)
        writer.writeheader()
        writer.writerows(findings)

    print(f"Rows read:                {total}")
    print(f"Skipped (VERIFIED/CLOSED): {excluded}")
    print(f"Scanned:                  {total - excluded}")
    print(f"Security findings:        {len(findings)}")
    if findings:
        print("\nBy OWASP category:")
        for name, count in category_counts.most_common():
            print(f"  {name:<26} {count}")
        print("\nBy risk level:")
        for name, count in risk_counts.most_common():
            print(f"  {name:<26} {count}")
    print(f"\nOutput written to {output_csv}")


if __name__ == "__main__":
    main()
