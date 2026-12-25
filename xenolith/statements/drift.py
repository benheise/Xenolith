"""How much news one read of a source may bring.

A vendor that starts to write its files in another way can turn hundreds of answers around in one night, and no file is broken.
On ordinary days that doesn't happen: in the first three weeks of the watchlist's crawl no provider changed what it says in more than
two of its advisories a day. So a read that changes far more than that waits until a person has looked.

An operating system has a file for each of up to 80,000 CVEs, and a night reads some hundred of them: a share of what is stored would be more than
all of those. There most news is good news. After a kernel update half of the files that SUSE has changed say "fixed" for the first time, and 2 %
bring a flaw back that was fixed or did not affect the product. So a read also waits when many more than that do. What this can't see is a night on
which hundreds of files say "fixed" and are misread: on some nights that is the news."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from .. import fetch

SHARE, FEW = 0.05, 10                 # what may have another answer: of what is stored, and never fewer than this many
BACK, SOME = 0.1, 50                  # and what may be open again: of what was read again, and never fewer than this many
# What an answer means to someone who has to act on it, for the letters of the statement store and the words of the watchlist.
_MEANS = {"f": "fixed", "n": "clear", "x": "clear", "not_affected": "clear", "absent": "clear"}


def outlook(statuses: Iterable[str]) -> frozenset[str]:
    """What a product's statuses for one CVE come to: fixed, clear, open, or several of them. "Not affected in part" is only a footnote."""
    said = set(statuses)
    return frozenset(_MEANS.get(s, s if s == "fixed" else "open") for s in (said - {"p"} or said))


def change(before: dict, after: dict, *, settling: bool = False) -> str:
    """What became of the answers that were there before: "" when all are the same, "back" when something is open that was settled, or "other" for
    any other change. Each maps a key to its statuses. With `settling`, an answer that was only "under investigation" can become any other: NetApp
    opens an advisory with those, and has settled them for 877 CVEs in one day."""
    moved = [(outlook(before[k]), outlook(after[k])) for k in before.keys() & after.keys() if not (settling and set(before[k]) - {"p"} == {"i"})]
    if any("open" in now and "open" not in then for then, now in moved):
        return "back"
    return "other" if any(now != then for then, now in moved) else ""


def too_many(changes: Counter, stored: int, what: str) -> str:
    """Says so when the `changes` (see `change`) of what was read again are too many to be believed. `stored` is how many there are in all, and
    `what` they are."""
    changed, again = changes["other"] + changes["back"], changes.total()
    if changed > max(FEW, stored * SHARE):
        return f"{changed} of {stored} {what} have another answer at once than before"
    if changes["back"] > max(SOME, again * BACK):
        return f"{changes['back']} of the {again} {what} that were read again bring back a flaw that was settled"
    return ""


class Held(fetch.FetchError):
    """The news was read and is not believed: the stored statements stay until somebody has looked."""
