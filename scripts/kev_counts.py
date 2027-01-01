"""Recount how often each weakness class appears in CISA's exploited-vulnerability catalog.

    python scripts/kev_counts.py [known_exploited_vulnerabilities.json]

Without a file it downloads the catalog from cisa.gov. Paste the printed values into
KEV and KEV_AS_OF in vulnscan/weaknesses.py.
"""

import datetime
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vulnscan.weaknesses import CATALOG  # noqa: E402

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def main() -> None:
    if len(sys.argv) > 1:
        catalog = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(FEED, timeout=60) as response:
            catalog = json.load(response)
    as_of = datetime.date.fromisoformat(catalog["dateReleased"][:10])
    since = (as_of - datetime.timedelta(days=365)).isoformat()
    recent = [v for v in catalog["vulnerabilities"] if v["dateAdded"] >= since]
    counts = {
        w.name: sum(1 for v in recent if set(v.get("cwes") or []) & set(w.cwes)) for w in CATALOG
    }
    matched = sum(1 for v in recent
                  if any(set(v.get("cwes") or []) & set(w.cwes) for w in CATALOG))
    print(f'KEV_AS_OF = "{as_of}"  # {len(recent)} added in 12 months, {matched} in a class below')
    print("KEV = " + json.dumps(counts, indent=4))


if __name__ == "__main__":
    main()
