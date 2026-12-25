"""How much news one read of a source may bring.

A vendor that starts to write its files in another way can turn hundreds of answers around in one night, and no file is broken.
On ordinary days that doesn't happen: in the first three weeks of the watchlist's crawl no provider changed what it says in more than
two of its advisories a day. So a read that changes far more than that waits until a person has looked."""

from __future__ import annotations

from typing import Iterable

SHARE, FEW = 0.05, 10                 # of what is stored, and never fewer than this many
# What an answer means to someone who has to act on it, for the letters of the statement store and the words of the watchlist.
_MEANS = {"f": "fixed", "n": "clear", "x": "clear", "not_affected": "clear", "absent": "clear"}


def outlook(statuses: Iterable[str]) -> frozenset[str]:
    """What a product's statuses for one CVE come to: fixed, clear, open, or several of them. "Not affected in part" is only a footnote."""
    said = set(statuses)
    return frozenset(_MEANS.get(s, s if s == "fixed" else "open") for s in (said - {"p"} or said))


def turned(before: dict, after: dict) -> bool:
    """Whether any answer that was there before is another one now. Each maps a key to its statuses."""
    return any(outlook(before[k]) != outlook(after[k]) for k in before.keys() & after.keys())


def too_many(changed: int, stored: int) -> bool:
    return changed > max(FEW, stored * SHARE)
