"""Check that a change keeps old product links working.

    python tools/check_moved.py <commit>

Builds the site of <commit> (the base of a pull request, or main) in a folder of its own, then this
working tree's, and fails when an address that a product had there leads nowhere here and nobody has
recorded it: data/history/moved_products.json isn't the committed one, an old address has lost its
forward, or a new pair in catalog/moved_products.yaml does nothing. The base is built because most
products are only in docs/data/products_more.json, which isn't in git, and because a branch that
commits its own docs/data has replaced the list of the rest.

It rewrites docs/data and the ledger in the working tree; commit the ledger it writes. Pull requests
are checked by it, a push to main isn't: run it before one.
"""

from __future__ import annotations

import json
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LEDGER, PRODUCTS, FORWARDS, PAIRS = "data/history/moved_products.json", "docs/data/products.json", "docs/data/moved.json", "catalog/moved_products.yaml"
sys.path.insert(0, str(ROOT))

from xenolith import cvesite, moved  # noqa: E402


def git(*command: str, check: bool = True) -> str:
    return subprocess.run(["git", *command], cwd=ROOT, check=check, stdout=subprocess.PIPE, text=True).stdout


def build(folder: Path, *options: str) -> None:
    subprocess.run([sys.executable, "-m", "xenolith", "build", *options], cwd=folder, check=True, stdout=None if options else subprocess.DEVNULL)


def read(file: Path) -> dict | list:
    return json.loads(file.read_text(encoding="utf-8"))


def base_of(commit: str) -> str:
    """Where this branch has left the one of `commit`: what that has gained since isn't missing here."""
    known = git("rev-parse", "--verify", "--quiet", commit + "^{commit}", check=False).strip()
    if not known:
        sys.exit(f"::error::There is no commit {commit} here. Fetch it first.")
    if base := git("merge-base", "HEAD", known, check=False).strip():
        if base == git("rev-parse", "HEAD").strip() and not git("status", "--porcelain", "--untracked-files=no", "--", ".", ":!docs/data", f":!{LEDGER}"):
            print(f"::warning::HEAD is {commit} itself and nothing else has changed, so this compares it with itself. After a commit on main, give origin/main.")
        return base
    # GitHub checks a pull request out without its history. HEAD is its merge into main there, and names the main that it was merged into.
    if known in re.findall(r"^parent (\w+)$", git("cat-file", "-p", "HEAD"), re.M):
        return known
    sys.exit(f"::error::This clone doesn't know where HEAD has left {commit}. Get the history first, with git fetch --unshallow.")


def base_site(base: str, scratch: Path) -> tuple[list[dict], dict[str, str], dict[str, list] | None]:
    """The products and the forwards that the base's site has, and the ledger entries that aren't this change's doing: the base's data
    can be newer than the products.json committed with it, and its own next build is going to find what went in between."""
    committed, products, forwards = (json.loads(git("show", f"{base}:{file}")) for file in (LEDGER, PRODUCTS, FORWARDS))
    tree = scratch / "base"
    try:
        git("worktree", "add", "--quiet", "--detach", str(tree), base)
        build(tree)
        built = read(tree / PRODUCTS) + cvesite.read_more(tree / "docs/data")
        have = {p["k"] for p in built}
        left = [p for p in products if p["k"] not in have]
        return built + left, read(tree / FORWARDS), {**{p["k"]: [None, p["s"], p["p"]] for p in left},
                                                     **{old: entry for old, entry in read(tree / LEDGER).items() if committed.get(old) != entry}}
    except subprocess.CalledProcessError:
        print(f"::warning::The site of {base} can't be built, so only the products in its {PRODUCTS} are compared")
        return products, forwards, None
    finally:
        git("worktree", "remove", "--force", "--force", str(tree), check=False)          # twice, for one that git was still making


def lines(ledger: dict[str, list]) -> str:
    return "\n".join(f"{json.dumps(old)}: {json.dumps(entry, ensure_ascii=False)}" for old, entry in sorted(ledger.items()))


def main(commit: str) -> int:
    base, committed = base_of(commit), json.loads(git("show", f"HEAD:{LEDGER}"))
    # An attempt that was taken back may have ended an entry. What has none any more goes again in the build.
    moved.save(ROOT / LEDGER, {**committed, **moved.load(ROOT / LEDGER)})
    with tempfile.TemporaryDirectory() as scratch:
        print(f"Building {base} to see which addresses it has", flush=True)
        products, forwards, pending = base_site(base, Path(scratch))
        # The build records what is gone of the products that have statements ("n"). Here that is all of them.
        (Path(scratch) / "before.json").write_text(json.dumps([{"k": p["k"], "s": p["s"], "p": p["p"], "n": 1} for p in products]), encoding="utf-8")
        print("Building this change", flush=True)
        build(ROOT, "--before", str(Path(scratch) / "before.json"))
    ledger, leads = read(ROOT / LEDGER), read(ROOT / FORWARDS)
    in_use = {p["k"] for p in read(ROOT / PRODUCTS) + cvesite.read_more(ROOT / "docs/data")}
    alive = in_use | leads.keys()
    news = {old: entry for old, entry in ledger.items() if committed.get(old) != entry and old not in in_use}
    if pending and git("diff", "--name-only", base, "HEAD", "--", PRODUCTS) == "":
        # As long as the base's list stays, its own next build finds these.
        theirs = {old: entry for old, entry in news.items() if pending.get(old) == entry}
        news = {old: entry for old, entry in news.items() if old not in theirs}
        if theirs:
            print(f"{lines(theirs)}\nThe base's data has moved or dropped these, not this change. Whoever commits docs/data has to commit them with it.")
    cut = sorted(old for old, to in forwards.items() if old not in alive and to in alive)
    if fallen := sorted(f"{old} (to {to})" for old, to in forwards.items() if old not in alive and to not in alive):
        print(f"{len(fallen)} older addresses lead nowhere now, because the product that they led to is gone: {', '.join(fallen)}")
    if turned := sorted(f"{old} ({to} before, {leads[old]} now)" for old, to in forwards.items() if leads.get(old, to) != to):
        print(f"{len(turned)} older addresses lead to another product now: {', '.join(turned)}")
    pairs, before = (yaml.safe_load(text) or {} for text in ((ROOT / PAIRS).read_text(encoding="utf-8"), git("show", f"{base}:{PAIRS}", check=False)))
    added = {old: new for old, new in pairs.items() if before.get(old) != new}
    idle = sorted(f"{old}: {new} ({old if old in in_use else new} is {'in use itself' if old in in_use else 'no address of a product'})"
                  for old, new in added.items() if old not in leads)
    if pending is not None and (strange := sorted(added.keys() - {p["k"] for p in products} - forwards.keys() - committed.keys())):
        print(f"::warning::Neither the base nor the ledger knows these old addresses of new pairs in {PAIRS}. Are they spelled right? {', '.join(strange)}")
    if news:
        print(lines(news))
        print(f"::error::This change moves or drops {len(news)} product addresses. Run `python tools/check_moved.py {commit}`, check the lines "
              f"above in {LEDGER}, and commit that file. For an entry that says null, add the pair to {PAIRS} if the product was renamed.")
    if cut:
        print(f"::error::{len(cut)} old addresses led to a product that is still there, and lead nowhere now: {', '.join(cut)}. "
              f"Put their lines back, in {LEDGER} or {PAIRS}.")
    if idle:
        print(f"::error::{len(idle)} new pairs in {PAIRS} do nothing: {', '.join(idle)}")
    if news or cut or idle:
        return 1
    print("Every product address that changed is recorded." if pending is not None else
          f"Of the products in the base's {PRODUCTS}, every address that changed is recorded. Nobody has compared the others.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))              # so that the base's worktree goes also when a time limit ends this
    sys.exit(main(sys.argv[1]))
