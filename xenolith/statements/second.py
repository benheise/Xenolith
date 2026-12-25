"""A second reader of vendors' advisories: what in a CSAF file speaks against "an update for this product is out"?

The first reader turns advisories into statuses. This one shares nothing with it, neither code nor word lists nor assumptions, and answers one
question only: where the first says "fixed" and this one finds a refusal, an open promise or the end of support, a person should read the advisory.

It cuts every text of a file into sentences, list items and table rows, takes out the phrases that hold a refusing word but refuse nothing, and
judges what is left with three sets of patterns. Whom a sentence is about follows from the products and CVEs that it names, or else from the list
that it leads, the sentences before it and the heading above it; if none names any, it is about all that its entry is filed under. When in doubt it
is a doubt. The wording comes from reading some 10,000 advisories of 2010 to 2026, all but one in English: what nobody has written yet can be missed.
"""
import html
import re
from collections import defaultdict
from functools import lru_cache
from itertools import takewhile
from typing import NamedTuple

LISTS = {       # what a vendor calls a fix, what he does with one, what a fix does to a flaw, and what may stand between "not" and these
    "FIX": r"(?:(?:hot-?|bug-?)?fix(?:e[sd])?|patch(?:es)?|updates?|upgrades?|remed(?:y|iations?)|solutions?(?! files?)|"
           r"(?:corrective|remedial) (?:actions?|measures)|firmware|releases?|versions?)",
    "GIVE": r"(?:releas|issu|provid|receiv|produc|develop|creat|offer|suppl|cover)\w*(?: by)?",
    "MEND": r"(?:(?:hot-?)?fix(?:e[sd])?|patch(?:e[sd])?|remediat(?:e[sd]?)|remed(?:y|ied)|resolve[sd]?|address(?:e[sd])?|corrected|mitigated|updated|upgraded)",
    "NOT": r"(?:not|n't|never|no longer|cannot)",
    "SOON": r"(?:(?:yet|been|be|made|to|have|plan\w*|intend\w*|(?!only)\w+ly) )*",
    "MONTH": r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*",
    "GAP": r"(?:[^.;]|\.(?=\d)){0,60}?",
}


def _any(*patterns: str) -> re.Pattern:
    """One pattern out of many, with <FIX> and the like replaced by the lists above."""
    return re.compile(re.sub(r"<([A-Z]+)>", lambda m: LISTS[m[1]], "|".join(patterns)), re.I)


# Phrases with a refusing or promising word that refuse and promise nothing. They are cut out before a sentence is judged.
HARMLESS = _any(
    r"https?://\S+", r"\bproducts and solutions\b", r"\bremoved? (?:the )?(?:[\"“][^\"”]*[\"”]|ETAs?\b.*)", r"\bpreparing\b[^.]*\brecommends\b.*",
    r"\bno (?:need to\b[^.,;]*|(?:[\w-]+ ){0,4}?(?:(?:is|are) )?(?:been )?(?:required|needed|necessary|pending|applied|charge)\b)",
    # advice for those who cannot or do not want to update, or have not done so yet
    r"(?:^should|\b(?:if|whether|for example|in case|in the event|in (?:use )?cases in which))\b(?:,[^,;]*,)?(?:[^.,;:]|\.(?=\d))*",
    r"\b(?:when|where|who|(?:users|systems|products|devices|releases|versions) (?:which|that))\b(?:[^.;]|\.\d){0,140}?\b(?:cannot|can't|unable|not able|"
    r"no <FIX>|are not|not possible|(?:do(?:es)?|has|have) (?:not|never)|not (?:been )?(?:updated|upgraded|installed|applied|patched))\b[^.,;:]*"
    r"(?:, or not yet available)?",
    r"\b(?:customers|users) (?:(?!(?:is|are|will)\b)\w+ ){0,6}?unable to\b[^.,;]*", r"\buntil\b[^.;,]*\b(?:can be|installed)\b[^.;,]*",
    r"\bas (?:soon as )?(?:they|<FIX>) (?:are|become) (?:available|released)", r"\bconsiders any workarounds.*",
    # said of workarounds and old versions, not of the fix
    r"\b(?:measures|documentation|older (?:\w+ )?versions)\b[^.;]{0,80}?\bnot (?:\w+ )?<MEND>[^.;,]*",
    r"\bnot fixed in\b.*\bbut is fixed in\b", r"\bend[- ]of[- ]\w+ (?:\(\w+\) )?(?:versions )?are (?:presumed to be )?affected.*",
    r"\bdo(?:es)? not evaluate or (?:provide )?patch\w*[^.]*", r"\bnot released Software Maintenance Upgrades\b[^.]*", r"\bremoved in (?:a )?future releases?\b",
    r"\bend[- ]of[- ](?:life|support|sale)[^.]{0,40}? (?:policy|announcements?|notices?|information)(?:[^.]|\.\S)*",
    # it is the advisory or some information that will be updated or published; or the fix comes by itself
    r"\b(?:advisory|bulletin|document|tables?|notification|information|details)\b[^.;]{0,40}?"
    r"\b(?:will be (?:\w+ )?(?:updated|published|added|available)|was (?:first|initially|originally) published)",
    r"\b(?:be (?:\w+ )?automatically|automatically be|be \w+ as part of|regularly scheduled)\b")

NO = _any(          # a refusal
    r"\b(?:no|none of the) (?:(?!(?:longer|other|action)\b)[\w/-]+ ){0,4}?(?:<FIX>|plans?|maintenance)\b", r"\bnone planned\b", r"\bnot all\b<GAP>\b<MEND>\b",
    r"\b(?:offers?|produced|currently) no mitigations\b", r"\bnot (?:currently )?have (?:an?|any) (?:\w+ )?<FIX>\b",
    r"\b<NOT> <SOON><GIVE> (?:[\w'-]+ ){0,6}?(?:<FIX>|mitigations?|product to <MEND>)\b", r"(?<!\bmay )(?<!\bmight )\b(?:not|no longer) <SOON><MEND>\b",
    r"\bdeclined to (?:service|<GIVE>|<MEND>)\b", r"\b<FIX>\b<GAP>\b(?:(?:is|are|be|currently) unavailable|does not exist)\b",
    r"\b<FIX>\b<GAP>\b<NOT> <SOON>(?:available(?! (?:for \w+ )?(?:by|from|on|in|as)\b)|released|provided|published|delivered|possible(?! to)|defined|"
    r"created|incorporated|integrated)\b", r"\b(?:not|no longer) (?:yet (?:available|released)|planned)\b", r"\bnot (?:\w+ )?(?:updat|upgrad|patch)e?able\b",
    r"\b(?:updat(?:es?|ing)|patch|fix)\b<GAP>\b(?:does not (?:apply|pertain|remove)|not (?:sufficient|enough))\b", r"\b(?:has|did) not (?:yet )?respond(?:ed)? to\b",
    r"\b(?:cannot|unable to|not (?:able to|capable of|possible to|eligible for an|support)) (?:be )?(?:\w+ )?(?:<MEND>|backport|updates?|upgrades?|"
    r"accept\w* (?:\w+ )?<FIX>)\b(?! by the user)", r"\bpartial(?:ly)? (?:\w+ )?(?:fix|effective|address|remed|correct)\w*",
    # what an update leaves open
    r"\b(?:<FIX>|<MEND>)\b<GAP>\b(?:vulnerabilit\w+|issues|CVEs?)\b[^.;]{0,12}\bexcept\b", r"\b<MEND> (?:only )?(?:one|two|three|four) of the\b(?!.*\bboth\b)",
    r"\bnot (?:address|fix|patch|resolv|correct|remediat)ing\b", r"\bnot include countermeasures\b", r"\bnot all (?:products|devices|models|versions)\b",
    r"\bstill (?:contains|present on|affected by CVE)\b", r"\bremain possible\b", r"\bcorrects only\b",
    r"\bhardware vulnerability\b", r"\bboth the hardware and\b", r"\bnot in mainstream support\b", r"\bcountermeasures are (?:needed|required)\b",
    # the fix comes with new units only
    r"\bnew hardware(?: (?:version|revision|platform|generation))?\b[^.;]{0,30}\b(?:required|needed|necessary)\b",
    r"\bserial (?:no\b\.?|numbers?)[^;]{0,30}?(?:>|\d\S* (?:and|or) (?:later|higher|above|greater|newer)\b)",
    r"\b(?:nicht|keine?)\b")            # one file is in German (vde-2021-009): every "not" counts there

LATER = _any(       # a promise
    r"\bto be (?:determined(?! based| by)|announced|released|published)\b", r"\bestablishing an? remediation plan\b", r"\bfuture release\b", r"\bin the process of <GIVE>\b",
    r"\b<FIX>\b<GAP>\b(?:planned|scheduled|forthcoming|pending|upcoming|under (?:\w+ )?development|in (?:preparation|progress)|being developed|will follow)\b",
    r"\b(?:expected|expects|targeted|planned|scheduled) (?:(?:to (?:be )?)?(?:<GIVE>|<MEND>|available)|(?:update|remediation)\b|for (?:the )?(?:\w+ ){0,3}?20\d\d)",
    r"(?<!mitigation )\bplan(?:s|ning)? (?:are )?(?:to (?:\w+ )?(?:<GIVE>|<MEND>|clos\w+)|the following)",
    r"\bwill (?:\w+ly )*be (?:(?:also|soon|then|made) )*(?:<MEND>|available|released|provided|published|included|implemented|integrated)\b",
    r"\bwill (?:\w+ly )*(?:release|provide|include|contain) (?!these |the guidelines)(?:[\w-]+ ){0,5}?<FIX>\b",
    r"\b(?:in|into|with|for|through|the|an) (?:an? )?(?:next|future|upcoming) (?:\w+[ -]){0,3}?<FIX>\b",
    r"\b(?:investigating|assessing|evaluating) (?:[\w-]+ ){0,3}?(?:solutions|options|the feasibility)\b", r"\bsoon to include new\b",
    r"\b(?:is|are|currently|actively) (?:working (?:on|to)|developing)\b", r"\bwill receive an? (?:\w+ )?(?:<FIX>|<MEND>)\b(?! prompt)",
    r"\b(?:as soon as|once|when|until) (?:(?:[\w-]+,? ){0,4}?(?:<FIX>|it|they),? (?:[\w-]+,? ){0,5}?)?(?:available|released|ready|published)\b")

# "11.2 (TBD)", "15.0 MR (Aug 2024)", "3.53 (planned Q1 2026)": the bracket behind a version says when it comes out.
OPEN = _any(r"\bTB[DAC]\b", r"\d\S* ?\((?:pending|planned|future release)\)", r"\bafter (?:\w+ )?certification\b", r"\bstatus: (?:planned|pending)\b",
            r"\bworking on (?:this|these|the) vulnerabilit\w+")
DATED = _any(r"\bETAs?\b[: ]*(?:[-–] |for\b|first|<MONTH>)",
    r"\d\S*(?: [^\s()]+){0,2} ?\( ?(?:planned|target|expected|available|eta|late|last|early|mid|end|of|fall|week|[-:, ])*"
    r"(?:<MONTH>[ .,-]*(?:\d{1,2},? )?|Q[1-4][ /-]*)?20\d\d ?\)")

DEAD = _any(        # the end of support, or another product instead: a doubt only while nothing better is said
    r"\bend[- ]of[- ](?:the[- ])?(?:\w+[- ])?(?:life|support|service|sale|commerciali[sz]ation|maint\w+)(?:time)?\b", r"\bEO[LM]\b",
    r"\b(?:obsolete|discontinued|retired|unmaintained|phased[- ]out|sunset\w*|(?:out of|no) support(?! for))\b", r"\bdiscontinue (?:the )?use of (?:the|these|older)\b",
    r"\bno longer (?!be available|available for)(?:\w+ ){0,3}?(?:support\w*|maintain\w*|updated|developed|produced|production|sold|sells?|available)\b",
    r"\b(?:migrat\w+|replac\w+|upgrad\w+) (?:[\w-]+ ){0,6}?(?:successor|succeeding|follow[- ]up|replacement|newer|new|contemporary|up-to-date) (?:[\w-]+ ){0,2}?"
    r"(?:products?|models?|hardware|platform|solution)\b(?! version)", r"\busers to use \w+ [\w ]+ as a replacement\b", r"\b(?:not be maintained|to replace this product)\b",
    r"\breplac\w+ (?:[\w-]+ ){1,6}?(?:with|by) (?:an? )?new (?:ones?|units?|devices?)\b", r"\bfor discontinuation\b",
    r"\b(?:migrat\w+|transition\w*) (?:[\w'-]+ ){0,4}?to (?:the )?(?-i:(?![A-Z]?\d|\S+ [vV]?\d|Version|Release|Fixed|Cisco|Packet|Linux)[A-Z])",
    r"(?<!by )\breplac(?:e|ing|ement of) (?:[\w'®™,/.-]+ ){1,9}?(?:with|by) (?:[\w-]+'s )?(?:\w+ ){0,3}?(?-i:[A-Z])")
GIVES = _any(       # words that hand out an update: a version, and what to do with it
    r"\b(?:updat\w*|upgrad\w*|install\w*|appl\w*|fix\w*|released|available|to)\b[^.;]{0,80}?(?:\b(?:v|version|release|firmware|sp|r) ?\.?\d|\b\d+\.\d+)",
    r"\b(?:v|version|firmware) ?\.?\w*\d(?:[^.;]|\.(?=\d)){0,120}?\b(?:(?:includes?|contains?) (?:a )?<FIX>|available|fixes)\b",
    r"\b(?:there is|created|produced|developed|installing) an? (?:software )?<FIX>\b")
NEWER = _any(       # "Data Transfer, Version 3.41T or later"
    r"(?:\b(?:v|version|revision|firmware) ?\d|\d\.\d)[\w.]*(?: [\w().]+){0,3} (?:or|and) (?:later|newer|higher|above|greater)\b")
FIXWORD = _any(r"\b(?:<FIX>|<MEND>|software)\b")
PAST = _any(r"\b(?:released|published|was|were|end of (?:life|support|maintenance|sale))\b", r"\bupdate:")
BRANCH = _any(r"\b[vr]?\d+(?:\.[\dx]+)+", r"\b[vr]\d+\b", r"\b(?:earlier|older|previous|prior|lower|legacy|branch(?:es)?|(?<!fixed )(?<!new )(?<!patched )(?<!future )(?<!all )versions?)\b")
OTHERS = _any(r"\b(?:other|remaining|legacy|rest of)\b(?: [\w-]+){0,2} "
    r"(?:products?|devices?|models?|versions?|releases?|branches|solutions?|variants|platforms|vulnerabilit\w+)\b")

ENDS = {m: n for n, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)} | {"q1": 3, "q2": 6, "q3": 9, "q4": 12}
WHEN = _any(r"\b(?P<day>20\d\d-\d\d-\d\d)\b",
    r"(?:\b(?:in|of|by|early|mid|late|end|until|during|spring|summer|fall|autumn|winter)[ -]+|\((?=20\d\d\)))(?P<only>20\d\d)\b(?![-.]\d)",
    r"\b(?P<part>Q(?:uarter)? ?0?[1-4]|<MONTH>|\d\d?(?=/(?:\d\d?/)?20))[^\w(;]*(?:(?:of|in|(?P<nth>\d\d?)(?:st|nd|rd|th)?)\b[^\w(;]*)*(?P<year>20\d\d)\b(?! for\b)")


def _deadline(sentence: str) -> str:
    """The last day that a sentence speaks of, as YYYY-MM-DD: a month, a quarter or a year lasts to the 31st of its last month. Empty without a date."""
    days = [""]
    for m in WHEN.finditer(sentence):
        part = (m["part"] or "dec").lower()
        month = min(int(part), 12) if part.isdigit() else ENDS[part[0] + part[-1] if part[0] == "q" else part[:3]]
        days.append(m["day"] or f"{m['year'] or m['only']}-{month:02}-{int(m['nth'] or 31):02}")
    return max(days)


@lru_cache(maxsize=50000)
def _judge(words: str, release: str) -> tuple[int, str]:
    """How much a sentence speaks against an update, and the decisive words: 3 = a refusal, 2 = a promise that was still open on the day of the
    file, 1 = the end of support or another product, 0 = nothing."""
    s = " ".join(HARMLESS.sub(" ", words).split())
    if m := NO.search(s): return 3, m[0]
    if m := OPEN.search(s): return 2, m[0]
    fix, day = FIXWORD.search(s), _deadline(s)
    m = DATED.search(s) or fix and LATER.search(s)
    if fix and day[:7] > release[:7] and not PAST.search(s): m = m or WHEN.search(s)                # "Fixed version: End of Q3 2023" is a promise, too
    clause = m and s[s.rfind(";", 0, m.start()) + 1:m.end()] + s[m.end():].split(";")[0]            # the next cell of a table may hold another day
    if m and not "" < _deadline(clause) <= release and "Not vulnerable" not in s: return 2, m[0]    # when its day has come it counts as kept
    if (m := DEAD.search(s)) and not GIVES.search(s): return 1, m[0]
    return 0, ""


class Piece(NamedTuple):
    words: str
    kind: str           # "sentence", "label" (a heading, a loose cell), "item" of a list or of a table of versions, "row" of a table of products
    line: int
    depth: int = 0      # for the lines of a list: 1 and how far they are indented


BULLET = r"(?:[-–—*•●▪+o]|\d{1,2}[.)]) +"
STOP = re.compile(r"(?<=[.!?;])\s+(?=[A-Z0-9\"'(“])")


@lru_cache(maxsize=20000)
def _pieces(text: str) -> list[Piece]:
    """The sentences, headings, list items and table rows of a text. A row says what stands in which column: "Cisco ISE Release: 3.1; First Fixed
    Release: 3.1P9"."""
    text = html.unescape(re.sub(r"<(?:br|/?(?:p|li|tr|div|ul|ol|h\d))\b[^>]*>", "\n", text))
    text = re.sub(r"</?[a-z][^>]{0,200}>|\*\*|\r| ?\[\s*\"[^\"]*\"\s*\]", "", text).replace("’", "'").replace("\xa0", " ")
    if "Fixed Release" in text:         # Cisco's tables come as runs of blanks: 2, 5 or 13 to 20 stand between two cells, all others between two rows
        text = re.sub(r"(?<=\S)(?:\n {13,20}| {5}| {13,20})(?=\S)", "  ", text)
        text = re.sub(r"(?m)(?<=\S)\n(?=\d\S*(?: ?\(.*\))?$)", " ", text)                           # several versions in one cell
        text = re.sub(r"(?m)(\S  \S.*)$", r"\1\n", re.sub(r" {3,}", "\n\n", text))
    text = re.sub(r"(?m)[ \t]+$", "", re.sub(r"[ \t]*[•●▪] *", "\n• ", text))
    text = re.sub(rf"(?m)^( *)({BULLET}.*)\n\1 {{2,}}(?!{BULLET}|[|])(?=\S)", r"\1\2 ", text)       # the second line of a list item
    # a line goes on in the next one that begins with a small letter, or if it is long or stops in the middle of a phrase
    text = re.sub(rf"(?<=[^|\n.!?:;])\n {{0,12}}(?=[a-z])(?!{BULLET})", " ", text)
    text = re.sub(rf"((?<=[^|\n]{{55}}[^\n|.!?:;])|(?:,|\b(?:and|or|of|the|to|for|with|in|by|a|is|are|from|on|that)))\n {{0,12}}(?!{BULLET}|[|\n ])", r"\1 ", text)
    out, header = [], []
    for n, raw in enumerate(text.split("\n")):
        if set(raw) <= set("|-: "): continue
        line = raw.strip()
        cells = [" ".join(c.split()) for c in (line.strip("|").split("|") if line[0] == "|" else line.split("  "))]
        if len(cells) > 1 and (line[0] == "|" and not header or line[0] != "|" and re.search(r"Fixed Release|First Fixed|Bug ID", line)):
            header = cells
        elif len(cells) > 1 and len(cells) == len(header):              # Cisco's column "for All Vulnerabilities" does not speak of this one
            kind = "row" if re.search(r"product|platform|model|article|device|component|name", header[0], re.I) else "item"
            row = [(h, f"{h}: {c}") for h, c in zip(header, cells) if c and "All" not in h.split()]
            columns = [h for h, _ in row if "CVE-" in h]                # "First Fixed Release for CVE-2023-20193": each of these speaks for itself
            for column in columns or [""]:
                out.append(Piece("; ".join(x for h, x in row if h == column or h not in columns), kind, n))
        else:
            item = re.sub("^" + BULLET, "", line)
            sentences, depth = [" ".join(x.split()) for x in STOP.split(item) if x.strip()], (item != line) * (1 + len(raw) - len(raw.lstrip()))
            for x in sentences:
                out.append(Piece(x, "item" if depth and len(sentences) == 1 and len(x) < 150 else "sentence" if x[-1] in ".!?" else "label", n, depth))
    return out


def _places(pieces: list[Piece], i: int) -> list[str]:
    """Where to look for the names of the products that a piece is about, the best place first."""
    words, kind, line, depth = pieces[i]
    if kind == "row": return [words]
    after, before = [p for p in pieces[i + 1:i + 60] if p.line != line], [p for p in pieces[max(0, i - 40):i] if p.line != line][::-1]
    places = [p.words for p in pieces[max(0, i - 40):i + 1] if p.line == line][::-1]                # itself and the sentences before it in its paragraph
    items = list(takewhile(lambda p: p.kind in ("item", "row"), before))
    leads = kind != "item" and (not items or "following" in " ".join(places))
    if after and (words[-1] == ":" or leads and after[0].kind == "item"):                           # it leads a list, and the list says who
        places.insert(0, " | ".join(p.words for p in takewhile(lambda p: p.kind != "sentence" and p.words[-1] != ":", after)))
    if OTHERS.search(words): return places[:1]                                                      # whoever stands before is not meant
    if kind != "item" and not depth: places.append(" | ".join(p.words for p in items))              # the list before it; an item's siblings are no place
    for p in before:
        if p.kind in ("item", "row"):
            if 0 < p.depth < depth: places, depth = places + [p.words], p.depth                     # the item that it stands under
            continue
        if p.kind == "label" or items: places.append(p.words)                                       # what leads that list, and the headings above
        if p.kind == "sentence" and (items or kind == "sentence") or p.words[-1] == ":": break
    return places


VERSIONS = {"product_version", "product_version_range", "service_pack", "patch_level", "architecture", "language", "specification", "legacy", "host_name", "vendor"}
DULL = set("the and for with in all any new firmware software version versions series product products device devices system systems family module modules incl including "
           "variants installed release based application cve inc ltd gmbh co corporation first fixed bug id".split())


@lru_cache(maxsize=50000)
def _words(text: str, prose: bool) -> frozenset[str]:
    """The words of a text that can name a product. In prose these are the capitalised ones and those with a digit."""
    found = [w for w in re.findall(r"(?=[A-Za-z0-9.-]*\d)[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*|[A-Za-z]{2,}", text) if not prose or w != w.lower() or re.search(r"\d", w)]
    if prose: found += [a + b for a, b in zip(found, found[1:])] + re.findall(r"\b[A-Z]{2,}(?=\d)", text)   # "Gurum Networks" is GurumNetworks, RV340 an RV
    return frozenset(w[:-1] if len(w) > 4 and w[-1] == "s" and w.isalpha() else w for w in {w.lower() for w in found} - DULL)


def _leaves(node: dict, path: tuple = ()):
    """Every product in a tree of branches, with the (category, name) of the branches that lead to it."""
    if product := node.get("product"): yield product, path
    for branch in node.get("branches") or []: yield from _leaves(branch, (*path, (branch.get("category"), str(branch.get("name") or ""))))


class _Products:
    """The products of a file: which IDs are versions of one product, and which words name it."""

    def __init__(self, tree: dict, known: set[str]):
        self.kin: dict[str, str] = {}                                                               # product ID -> name of the product without its version
        self.title: dict[str, str] = {}                                                             # product ID -> its full name with the version
        self.maker = defaultdict(frozenset)                                                         # product ID -> the words of its vendor's name
        self.numbers = defaultdict(frozenset)                                                       # product ID -> its model and article numbers
        self.built = defaultdict(set)                                                               # ID of a firmware or a device -> the IDs of both together
        self.endless = set()                                                                        # the IDs of "all versions" or ">= 5.0", without an upper end
        for product, path in (*_leaves(tree), *((p, ()) for p in tree.get("full_product_names") or [])):
            i, helper = product.get("product_id"), product.get("product_identification_helper") or {}
            self.numbers[i] = _words(" ".join(map(str, [*(helper.get("model_numbers") or ()), *(helper.get("skus") or ())])), False)
            self.title[i] = str(product.get("name") or "")
            self.kin[i] = ([name for category, name in path if category not in VERSIONS] or [self.title[i]])[-1]
            maker = frozenset().union(*(_words(name, False) for category, name in path if category == "vendor"))
            self.maker[i] = maker & _words(self.kin[i], False) or maker                             # CISA files "ValueHD, PTZOptics, SMTAV" as one vendor
            version = " ".join(name for category, name in path if category in ("product_version", "product_version_range"))
            if version and (not re.search(r"\d", version) or ">" in version and "<" not in version): self.endless.add(i)
        for pair in tree.get("relationships") or []:                                                # firmware on hardware: the hardware leads
            i, hardware = (pair.get("full_product_name") or {}).get("product_id"), pair.get("relates_to_product_reference")
            self.numbers[i], self.title[i] = self.numbers[hardware], str((pair.get("full_product_name") or {}).get("name") or "")
            self.kin[i], self.maker[i] = f'{self.kin.get(hardware, "")} / {self.kin.get(pair.get("product_reference"), "")}', self.maker[hardware]
            if pair.get("product_reference") in self.endless: self.endless.add(i)
            for part in (hardware, pair.get("product_reference")): self.built[part].add(i)
        self.groups = {g.get("group_id"): set(g.get("product_ids") or ()) for g in tree.get("product_groups") or []}
        self.known = known or set(self.kin)                                                         # the IDs that the file says anything about
        self.ids = defaultdict(set)
        for i, kin in self.kin.items(): self.ids[kin].add(i)
        self.words = {kin: _words(kin, False) for kin in self.ids}
        self.short = {kin: {w for w in words.union(*(self.numbers[i] for i in self.ids[kin])) if len(w) > 2 and (re.search(r"\d", w) or f"({w.upper()})" in kin)}
                      for kin, words in self.words.items()}
        self.common = frozenset().union(*self.maker.values())                                       # words that tell no product from another
        if len(self.words) > 1: self.common |= frozenset.intersection(*self.words.values())

    def named(self, text: str) -> set[str]:
        """The IDs of the products that a text names: in full, by a type number or an acronym, or by half of the words that are their own (three will
        do). Of two names that fit the closer one counts."""
        found: set[str] = set()
        for part in text.split(" | "):                                                              # the items of a list each name their own
            said, hits = _words(part, True), {}
            for kin, words in self.words.items():
                hit, own = (words | self.short[kin]) & said, (words | self.short[kin]) & said - self.common
                if hit and (words <= hit or own & self.short[kin] or own and 2 * len(own) >= min(6, len(words - self.common))): hits[kin] = hit
            best = set(hits.values())
            found = found.union(*(self.ids[kin] for kin, hit in hits.items() if not any(hit < other for other in best)))
        return found.union(*(self.built[i] for i in found if i in self.built)) & self.known


def _entries(head: dict, vulnerabilities: list[dict], products: _Products, affected: dict[str, set[str]]) -> dict[tuple[str, str, frozenset[str]], set[str]]:
    """Every text of a file with what it is filed under: (kind, text, product IDs) -> CVEs."""
    entries, everything = defaultdict(set), frozenset().union(*affected.values())
    notes = [note.get("text") for note in head.get("notes") or [] if note.get("category") != "legal_disclaimer"]
    history = sorted((head.get("tracking") or {}).get("revision_history") or [], key=lambda r: str(r.get("date")))
    if history and not any(v.get("remediations") for v in vulnerabilities): notes.append(history[-1].get("summary"))        # Palo Alto tells of ETAs here
    for text in notes: entries["note", text or "", everything] |= set(affected)
    for i, name in products.kin.items(): entries["list", name, frozenset({i})] |= set(affected)
    fixed = {i for v in vulnerabilities for i in (v.get("product_status") or {}).get("fixed") or ()} & set(products.title)
    for i in fixed:                                                                                 # "Firmware 6.1.1-3 planned for Q2 2027" is listed as fixed
        ids = products.ids[products.kin[i]]
        entries["fixed", f"Listed as the fixed version: {products.title[i]}", frozenset(ids if ids & fixed == {i} else {i})] |= set(affected)
    for v in vulnerabilities:
        cve = v["cve"]
        for note in v.get("notes") or []: entries["quote", note.get("text") or "", frozenset(affected[cve])].add(cve)
        for remedy in v.get("remediations") or []:
            filed = set(remedy.get("product_ids") or ()).union(*(products.groups.get(g, ()) for g in remedy.get("group_ids") or ()))
            kin = set().union(*(products.ids.get(products.kin.get(i, i), ()) for i in filed))                       # Fortinet files under the product's
            ids = filed & affected[cve] or kin & affected[cve] or (affected[cve] if not kin else set())                       # name, not under its versions
            entries[remedy.get("category"), remedy.get("details") or "", frozenset(ids)].add(cve)
    return entries


def _about(products: _Products, places: list[str], row: bool, kind: str, ids: frozenset[str]) -> set[str]:
    """The product IDs that a piece is about: the products named in the best place, else those of the vendor named, else all that its entry is filed under."""
    if kind in ("list", "fixed"): return ids
    if kind == "quote": places = places[:1]                                                         # often a library's maker about his library
    for place in places:
        named = products.named(place)
        if named & ids or named and (place is places[0] or kind in ("note", "quote")): return named & ids           # it may be about others
    said = _words(" ".join(places), True)
    made = {i for i in ids if products.maker[i] & said}
    return set() if row and len(products.ids) > 1 else made if made or kind == "quote" else ids


def _said(text: str, release: str, products: _Products, kind: str, ids: frozenset[str]):
    """Every piece of a text that speaks against an update: (weight, words, whether it is said of one version branch, the CVEs named, the product IDs)."""
    pieces = _pieces(text)
    fresh = any(GIVES.search(p.words) and not _judge(p.words, release)[0] for p in pieces)          # the text hands out an update as well
    for i, p in enumerate(pieces):
        weight, decisive = _judge(p.words, release)
        if not weight: continue
        places, at = _places(pieces, i), p.words.find(decisive[:20])
        shown = p.words if at < 160 else "... " + p.words[at - 80:]                                 # the decisive words must survive the cut
        cves = next((own for place in (p.words, *places) if (own := set(re.findall(r"CVE-\d{4}-\d{4,}", place)))), set())
        about = _about(products, [shown if place is p.words else place for place in places], p.kind == "row", kind, ids)
        branch = bool(BRANCH.search(p.words)) and " except " not in p.words                         # "10.7.2 fixes all issues except …" is no old branch
        if branch and fresh and weight != 2:                                                        # no news for a product that can tell its branches apart
            about = {i for i in about if len(products.ids[products.kin.get(i, "")] & ids) < 2}
        if OTHERS.search(p.words): about = about - products.named(" | ".join(q.words for q in pieces[:i])) or about         # not those named so far
        yield weight, shown[:240], branch, cves, about


def doubts(doc: dict) -> dict[tuple[str, str], str]:
    """(CVE, product ID) -> the sentence of a CSAF file that speaks against "an update for this product is out"."""
    head, vulnerabilities = doc.get("document") or {}, [v for v in doc.get("vulnerabilities") or [] if v.get("cve")]
    release = str((head.get("tracking") or {}).get("current_release_date") or "9999")[:10]
    known = {i for v in vulnerabilities for ids in (v.get("product_status") or {}).values() for i in ids or ()}
    products = _Products(doc.get("product_tree") or {}, known)
    affected: dict[str, set[str]] = defaultdict(set)
    for v in vulnerabilities:
        affected[v["cve"]] |= set().union(*(ids or () for k, ids in (v.get("product_status") or {}).items() if k != "known_not_affected")) or set(products.kin)
    found: dict[tuple[str, str], tuple[int, str, bool]] = {}
    updated: dict[tuple[str, str], set[str]] = defaultdict(set)         # (CVE, product) -> the IDs with an update in an entry that does not take it back
    given: set[tuple[str, str]] = set()                                 # (CVE, product ID): those where that entry names the version to install
    for (kind, text, ids), cves in _entries(head, vulnerabilities, products, affected).items():
        said = [(*rest, own & set(affected) if own else cves, about) for *rest, own, about in _said(text, release, products, kind, ids)]
        refused = {(cve, i) for weight, *_, own, about in said if weight > 1 for cve in own for i in about}
        if kind in ("no_fix_planned", "none_available") and not refused:                            # the category itself refuses
            said = [(3, " ".join((text or kind.replace("_", " ")).split())[:240], False, cves, ids)]
        elif kind == "fixed":                                                                       # what its own name says counts more than "Update to 6.1.1-3"
            said = [(3, words, False, own, about) for weight, words, _, own, about in said if weight > 1]
        elif kind not in ("note", "quote", "list") and (kind == "vendor_fix" and not said or GIVES.search(text) or NEWER.search(text)):
            for i in products.named(text) & ids or ids:
                for cve in cves:
                    if (cve, i) not in refused:
                        updated[cve, products.kin.get(i, "")].add(i)
                        if kind == "vendor_fix" and GIVES.search(text): given.add((cve, i))
        for weight, words, branch, own, about in said:
            for cve in own:
                for i in about & affected[cve]:
                    if (cve, i) not in found or weight > found[cve, i][0]: found[cve, i] = weight, words, branch
    out = {}
    for (cve, i), (weight, words, branch) in sorted(found.items(), key=str):           # the same order in every run
        others = updated[cve, products.kin.get(i, "")]
        if others and (weight == 1 or OTHERS.search(words)): continue                               # it is about old or other versions
        if weight == 2 and (cve, i) in given and not _deadline(words): continue                     # a promise without a day that has been kept since
        if i in products.endless and not branch: others = set()                                     # the version that the update brings is among them
        if any(branch or (cve, o) not in found for o in others - {i}): continue                     # the same product in a version that has its update
        out[cve, i] = words
    return out
