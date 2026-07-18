# Credential Pattern Library

Community-maintained patterns for detecting hardcoded API keys and credentials.

This repository distributes `secrets-and-credential-leak-samples.json`, a machine-readable
library of **245 detection patterns** across **26 credential categories** (cloud providers,
databases, payment processors, AI/ML platforms, authentication tokens, and more).
The library contains detection regexes and metadata only — no live credentials or
sample secret values.

- **Version:** 2.0.0
- **Last updated:** 2025-12-14
- **Upstream repository:** https://github.com/686f6c61/hardcoded-api-detector
- **Contribution guide:** https://github.com/686f6c61/hardcoded-api-detector/blob/main/CONTRIBUTING.md

## Install

No build step is required — the library is a single JSON file. Clone the repo or
download the file directly:

```bash
git clone https://github.com/yuchen814/credential-pattern-library.git
# or
curl -LO https://raw.githubusercontent.com/yuchen814/credential-pattern-library/main/secrets-and-credential-leak-samples.json
```

## Usage

Load the JSON and apply the regexes with your scanner of choice:

```python
import json, re

with open("secrets-and-credential-leak-samples.json") as f:
    library = json.load(f)

text = open("some_source_file.py").read()
for key, entry in library["patterns"].items():
    if re.search(entry["pattern"], text):
        print(f"[{entry['severity']}] {entry['name']} ({entry['service']})")
```

### Pattern entry format

Each entry under `patterns` provides:

| Field | Meaning |
|---|---|
| `name` | Human-readable credential name |
| `pattern` | Detection regex |
| `severity` | `critical` / `high` / `medium` / `low` |
| `category` | One of the 26 category keys defined under `categories` |
| `service` | The issuing service or platform |
| `description` | What the credential is and where it is used |
| `confidence` | Expected detection precision (`high` / `medium` / `low`) |
| `references` | Official documentation links |

## Contributing

Patterns are community-maintained. Please submit new patterns or fixes through the
upstream project's contribution guide:
https://github.com/686f6c61/hardcoded-api-detector/blob/main/CONTRIBUTING.md

## License

Released under the [MIT License](LICENSE).
