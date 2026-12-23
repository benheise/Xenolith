"""Keep the Content-Security-Policy in docs/index.html in step with its inline script.

The page allows exactly one script: its own, named by a SHA-256 hash in a <meta> policy. A
link that smuggles markup into the page can then add elements but cannot run code. The hash
has to change whenever the script does:

    python tools/csp_hash.py --write    # after editing docs/index.html
    python tools/csp_hash.py            # check only; exit 1 on a mismatch (the tests run this)

The publish job runs --write too, so a forgotten update cannot take the site down.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

PAGE = Path(__file__).resolve().parent.parent / "docs" / "index.html"
SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)
META = re.compile(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">\n?')
# The CVE lookup page reads these from the visitor's browser, for the one CVE they ask about.
LOOKUP_HOSTS = ("https://raw.githubusercontent.com", "https://api.first.org", "https://vulnerability.circl.lu")
POLICY = ("default-src 'none'; script-src '{hash}'; style-src 'unsafe-inline'; img-src 'self' data:; "
          "font-src 'self'; connect-src 'self' " + " ".join(LOOKUP_HOSTS) + "; base-uri 'none'; form-action 'none'")


def expected(html: str) -> str:
    scripts = SCRIPT.findall(html)
    if len(scripts) != 1:
        raise SystemExit(f"expected one inline <script> in {PAGE.name}, found {len(scripts)}")
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode()
    return f'<meta http-equiv="Content-Security-Policy" content="{POLICY.format(hash="sha256-" + digest)}">\n'


def current(html: str) -> str | None:
    m = META.search(html)
    return m.group(0) if m else None


def main() -> int:
    html = PAGE.read_text(encoding="utf-8")
    want, have = expected(html), current(html)
    if have == want or (have or "").rstrip("\n") == want.rstrip("\n"):
        return 0
    if "--write" not in sys.argv:
        print(f"{PAGE.name}: the Content-Security-Policy hash does not match the script; run python tools/csp_hash.py --write")
        return 1
    if have:
        html = html.replace(have, want)
    else:
        html = html.replace('<meta charset="utf-8">\n', '<meta charset="utf-8">\n' + want, 1)
    PAGE.write_text(html, encoding="utf-8")
    print(f"{PAGE.name}: Content-Security-Policy updated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
