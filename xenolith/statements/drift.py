"""How much news one read of a source may bring.

A vendor that starts to write its files in another way can turn hundreds of answers around in one night, and no file is broken.
On ordinary days that doesn't happen: in the first three weeks of the watchlist's crawl no provider changed what it says in more than
two of its advisories a day. So a read that changes far more than that waits until a person has looked.

An operating system has a file for each of up to 80,000 CVEs, and a night reads some hundred of them: a share of what is stored would be more than
all of those. There most news is good news. After a kernel update half of the files that SUSE has changed say "fixed" for the first time, and 2 %
bring a flaw back that was fixed or did not affect the product. So a read also waits when many more than that do. What this can't see is a night on
which hundreds of files say "fixed" and are misread: on some nights that is the news.

A source that is read file by file has other news the next night, and among enough of that the odd news would pass. So it gets a mark (`mark`), and
nothing more is read from it until somebody has taken the news in (`--accept`). A source that comes as one download is held against everything that is
stored each night, and needs none."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from .. import fetch

SHARE, FEW = 0.05, 10                 # what may have another answer: of what is stored, and never fewer than this many
BACK, SOME = 0.1, 50                  # and what may be open again: of what was read again, and never fewer than this many
SETTLED = 0.15                        # and what may have come out of an investigation, where a vendor opens its advisories with that (`settles`)
LEFT = 0.1                            # an answer that many statements gave (SOME) and fewer than this share still do has moved to where we don't look
SILENT = 7                            # days without a source, after which somebody has to find out why it doesn't answer
LONG = 1000                           # entries in a list of which each field that we go by has something in one of them
NEWS = ("", "settled", "other", "back")                                # what `change` says, the most telling last
# What an answer means to someone who has to act on it, for the letters of the statement store and the words of the watchlist.
_MEANS = {"f": "fixed", "n": "clear", "x": "clear", "not_affected": "clear", "absent": "clear"}


def outlook(statuses: Iterable[str]) -> frozenset[str]:
    """What a product's statuses for one CVE come to: fixed, clear, open, or several of them. "Not affected in part" is only a footnote."""
    said = set(statuses)
    return frozenset(_MEANS.get(s, s if s == "fixed" else "open") for s in (said - {"p"} or said))


def change(before: dict, after: dict, *, settling: bool = False) -> str:
    """What became of the answers that were there before: "" when all are the same, "back" when something is open that was settled, or "other" for
    any other change. Each maps a key to its statuses. Where every product has another name than before, what is said of all of them together counts.
    With `settling`, it is "settled" when only what was "under investigation" has an answer now: NetApp opens an advisory with those, and has settled
    them in 385 of its 5,100 advisories in one day."""
    if before and after and not before.keys() & after.keys():
        before, after = ({"": {status for said in answers.values() for status in said}} for answers in (before, after))
    moved = {k: (then, now) for k in before.keys() & after.keys() if (then := outlook(before[k])) != (now := outlook(after[k]))}
    if any("open" in now and "open" not in then for then, now in moved.values()):
        return "back"
    if settling and moved and all(set(before[k]) - {"p"} == {"i"} for k in moved):
        return "settled"
    return "other" if moved else ""


def too_many(changes: Counter, stored: int, what: str) -> str:
    """Says so when the `changes` (see `change`) of what was read again are too many to be believed. `stored` is how many there are in all, and
    `what` they are."""
    changed, again = changes["other"] + changes["back"], changes.total()
    if changed > max(FEW, stored * SHARE):
        return f"{changed} of {stored} {what} have another answer at once than before"
    if changes["back"] > max(SOME, again * BACK):
        return f"{changes['back']} of the {again} {what} that were read again bring back a flaw that was settled"
    if changes["settled"] > max(FEW, stored * SETTLED):
        return f"{changes['settled']} of {stored} {what} that were under investigation have an answer at once"
    return ""


def filled(entries: list[dict], fields: Iterable[str]) -> None:
    """Stops the read of a long list when none of its `entries` has anything in one of the `fields` that we go by: its maker keeps that somewhere else
    now. Without IBM's column of fix levels, 26 rows would turn from "no fix planned" into "fixed", which is too few for the rules above."""
    if len(entries) >= LONG and (empty := [f for f in fields if not any(e.get(f) for e in entries)]):
        raise LookupError(f"none of its {len(entries)} entries has anything in {' or '.join(empty)}")


class Held(fetch.FetchError):
    """The news was read and is not believed: the stored statements stay until somebody has looked."""


def mark(day: str, why: str) -> dict[str, str]:
    """What the place of a source that is read file by file gets when its news is not believed."""
    return {"since": day, "why": why}


def told(held: dict[str, str]) -> str:
    """What the nights after that say of it."""
    return f"held back since {held['since']}: {held['why']}"
