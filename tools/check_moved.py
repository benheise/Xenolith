"""Check that a change keeps old product links working.

    python tools/check_moved.py <commit>

Builds the site data on top of the product list published at <commit> (the base of a pull request)
and fails if data/history/moved_products.json isn't the committed one: the change moves or drops
product addresses and doesn't record it. Working from <commit>'s list matters, because a branch that
commits its own docs/data has already replaced the list the build compares with.

It rewrites docs/data and the ledger in the working tree; commit the ledger it writes.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEDGER = "data/history/moved_products.json"
PRODUCTS = "docs/data/products.json"


def main(base: str) -> int:
    published = subprocess.run(["git", "show", f"{base}:{PRODUCTS}"], cwd=ROOT, capture_output=True, check=True).stdout
    (ROOT / PRODUCTS).write_bytes(published)
    subprocess.run([sys.executable, "-m", "xenolith", "build"], cwd=ROOT, check=True)
    diff = subprocess.run(["git", "diff", "HEAD", "--", LEDGER], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    if not diff:
        print("Every product address that changed is recorded.")
        return 0
    changed = [line for line in diff.splitlines() if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    print("\n".join(changed[:60]))
    print(f"::error::This change moves or drops product addresses. Run `python tools/check_moved.py {base}`, check the lines "
          f"above in {LEDGER}, and commit that file. For an entry that says null, add the pair to catalog/moved_products.yaml "
          "if the product was renamed.")
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
