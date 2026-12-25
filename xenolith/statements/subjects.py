"""Which of an advisory's products a sentence is about.

Coordinators file every text of an advisory under all of its products, and some vendors write one text for all of
theirs: "Update REX 200/250 to 7.3.0. REX 300 is EOL and will not receive any further updates." Taken as a whole,
that text offers REX 300 an update. So a text is cut into parts, and each part goes to the products it names.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable, NamedTuple

# A version is no part of a product's name: "SNMP v3" names no "Stratix 3", and "V7.01 HF01" no "PCS 7". But R08SFCPU is a model.
_VERSION = re.compile(
    r"\b(?:versions?|ver\.?|releases?|rev\.?|revision|build|kb|frn)\s*[a-z]?\d[\w.()-]*|\b(?:sp|hf|update|upd|patch)\s*\d{1,2}(?![\w/-])|\b[vr](?!\d+\S*CPU)\d[\w.()-]*|\bv\.? ?\d[\w.()-]*"
    r"|\bhw\s*[<>=]*\s*\d+\w*|\b(?:cve|icsa|icsma|cwe|cnvd|sevd|vde|ysar)-[\w-]*\d|\b\d+(?:\.[\dx]+)+\w*|https?://\S+|\S+@\S+\.\w+", re.I)
_WORD = re.compile(r"[^\W_]+")


def _singular(word: str) -> str:
    if word == "für":                                       # "PSSu-Module für PSS 4000" is the "PSSu-Module for PSS 4000"
        return "for"
    return word[:-1] if len(word) > 4 and word.isalpha() and word.endswith("s") and not word.endswith("ss") else word


_A_SERIES = re.compile(r"serie [a-z\d]|[b-z\d] serie")            # "Series B" and "C-series" tell models apart; "a series of" does not
# Words of product names that say nothing on their own, and turn up in every advisory.
_COMMON = frozenset(map(_singular, """
    access active add advanced agent all analysis analytics and any app appliance application archive area asset audit automation base basic bit block board box browser build builder
    building business cabinet card center central channel classic client cloud code command common communication compact component computer config configuration configurator connect
    connected connection connectivity console control controller core data database desktop development device digital direct display distributed driver edge edition electric embedded
    energy engine engineering enterprise entry ethernet event exchange expert explorer express extended extension family field file firewall firmware flex for free full function gateway
    general generation global hardware high historian home host hub human image in industrial information infrastructure input installer instrument integrated integration integrity
    intelligent interface internet io ip key kit lan legacy library license light line linux link local log logger logic logistics machine management manager manufacturing master medical
    micro mini mobile model modular module monitor monitoring motion multi net network new next node object of office on online op open operating operation operator option or os
    output package panel part party pc platform plc plus point policy portable portal power premium pro process processor product professional program programming project protection
    protocol proxy public radio real relay release remote report reporting robot router rtu runtime safe safety scada scan secure security sensor serial series server service set setup
    shop single site small smart soft software solution source standard station step storage studio suite supervisory supervision switch system tablet tag tcp technology terminal test the
    third time tool touch traffic training transfer type ultra unit universal unified update user utility variant version video view viewer virtual vision visual web windows wireless with
    workbench worker workspace workstation zone""".split()))
_NO_NAME_AFTER = frozenset("port tcp udp http article id document note qa number no error iso iec rfc than to by".split())     # "port 1200", "article 1055391"
_LIMIT = 8                                   # the most words of a name that are looked for at once

_EXCEPT = re.compile(r"\b(?:except(?:ing)?(?: for)?|excluding|other than|apart from|with the exception of)\b", re.I)
_OTHERS = re.compile(r"\b(?:(?:all|any|the|for) (?:the )?(?:other|remaining)|rest of the|remaining|(?:other|further) affected|for (?:the |all |any )?(?:legacy|discontinued))\b(?: [\w™®/-]+){0,6}? "
                     r"(?:products?|devices?|versions?|models?|variants?|switch(?:es)?|controllers?|systems?|series|modules?|components?)\b", re.I)
_LISTED_HERE = re.compile(r"\b(?:for|of|in|all) (?:(?:the|all|any) )?(?:[\w-]+ ){0,3}?(?:products?|devices?|versions?|models?|systems?|modules?) listed in this (?:advisory|document|notification)\b", re.I)
# "If A is installed on the same PC, update B": a sentence about B
_IF_IT_IS_THERE = re.compile(r"^\W*(?:if|when|where)\b[^.;,]{2,80}?\b(?:is|are) (?:also )?(?:installed|present|running)\b[^.;,]*,", re.I)
# "R08/16/32/120SFCPU": R08SFCPU, R16SFCPU, R32SFCPU and R120SFCPU
_SEVERAL_MODELS = re.compile(r"\b([A-Z]{1,3})(\d{2,3}(?:/\d{2,3})+)((?:\([A-Z]+\))?[A-Z][\w-]*)")
# "Migrate to MicroLogix 1400 and apply v21.006": a move to another product. "which is the successor to the SM-2556", "that replaces Web SCADA"
_MOVE = re.compile(r"\b(?P<verb>migrat|transition|switch|mov|replac|updat|upgrad|us)(?:e|es|ed|ing)?\b(?P<way>[^.;]{0,80}?\b(?:to|with|by)\b|)\s+(?P<onto>[^.;,(]{2,90})", re.I)
_SUCCESSOR = re.compile(r"\bto (?:a|the|its) (?:[\w-]+ )?(?:successor|replacement)\b(?! version)|\b(?:that|which) (?:replaces|supersedes|is the successor (?:to|of))\b", re.I)
_PHASED_OUT = re.compile(r"\b(?:phased out|end[- ]of[- ]life|discontinued|obsolete|no longer (?:sold|sells|supported|maintained|manufactured|available))\b", re.I)
_OWN_WAY = frozenset("version versions release releases firmware software latest newest new newer later current updated fixed patched patch build and or v using".split())
_ALL_OF_THEM = re.compile(r"\b(?:all|any|the)(?: of)?(?: the| these)? (?:affected|above|listed|mentioned) (?:products?|devices?|versions?|models?|systems?)\b", re.I)
_HEADING = re.compile(r"(?::|^\s*#+ .*)\s*$")
_BEFORE_A_NAME = "".join(rf"(?<!\b{x})" for x in (r"Inc\.", r"Co\.", r"Ltd\.", r"Corp\.", r"No\.", r"e\.g\.", r"i\.e\.", r"vs\.", r"[Vv]er\.", r"[Rr]ev\.", r"[Vv]\.", r"approx\."))
# "Update to 4.24. The release of this version is planned for February.": the second sentence takes the first one back.
_NOT_YET = r"(?:(?:The )?[Rr]elease of )?(?:[Tt]h(?:is|ese|e) )?(?:new |fixed |updated )?(?:firmware |software )?(?:versions?|releases?|updates?|fix(?:es)?|patch(?:es)?|firmware) (?:is|are) (?:currently )?(?:planned|scheduled|expected)\b"
_SENTENCE = re.compile(rf"(?<=[.;!?]){_BEFORE_A_NAME}\s+(?!{_NOT_YET})(?=[A-Z(\[*•#|])|\s+[•*]\s+|(?<=[.;:)])\s+-\s+(?=[A-Z])")
_BULLET = re.compile(r"\s*(?:[-•*|]|\d+[.)])\s*")
_IN_A_NAME = re.compile(r"[\s,/&+.\-–_()'™®:]{0,4}")        # between two words of one name
_CLOSE = re.compile(r"[\s\-–(™®]{0,3}")                     # "CECC-X Gen3": two pieces of one name
# "Migrate from A to B", "replace A with B": a sentence about A
_ONTO = re.compile(r"\b(?:migrat|upgrad|updat|mov|switch|transition|replac|convert)\w*\b[^.;]*?\b(?:to|with|by)\b", re.I)
# "Update A to 3.1 and update B to 3.2": two sentences
_AND_UPDATE = re.compile(r"(?<=\w),?\s+and\s+(?=(?:updat|upgrad|migrat)\w*\s+(?!to\b|it\b|the\b|your\b|their\b)[^.;]*?\bto\b)", re.I)
_YEAR = re.compile(r"(?:19|20)\d\d")
# a line that goes on in the next one
_WRAPPED = re.compile(r"(?<![.;:|!?\\])[ \t]*\n(?=[a-z])|(?:" + "|".join(rf"(?<= {w})" for w in ("of", "the", "and", "to", "for", "with", "from", "by", "or", "a", "an")) + r")[ \t]*\n(?=\w)")
# "Patches are available for A and will be available in May for B"
_CLAUSE = re.compile(r"\s*(?:[,;]\s*(?:and|but|while|whereas)?|\b(?:and|but|while|whereas)\b)\s+", re.I)
_OWN_VERB = re.compile(r"(?:[^\s.;:]+\s+){0,14}?(?:will|is|are|was|were|has|have|had|does|do|cannot|can|must|should)\b", re.I)      # not the "B" of "for A and B"
_MODEL = re.compile(r"\b(?=[A-Z-]*\d)[A-Z]{2,}[A-Z\d-]*\d{2,}[A-Z\d-]*\b")           # "MX8000"
_JOINING = frozenset("and or for of in on the with to by a an".split())
NEVER = 10 ** 9
_SAYS_MORE = re.compile(r"\b(?:is|are|was|were|has|have|will|to|updat\w*|upgrad\w*|install\w*|no|not|fix\w*|available|versions?|firmware|patch\w*|use|apply|see)\b", re.I)


class Part(NamedTuple):
    names: frozenset[str] | None             # the products a part is about, None for all of them
    text: str                                # what it says, with the heading above it
    at: int = 0                              # which of the texts it comes from
    others: bool = False                     # it is about "the other products": those that no other part is about
    direct: bool = False                     # it names them itself, and does not only go on about them
    away: bool = False                       # it tells their users to move to another product ...
    onto: frozenset[str] = frozenset()       # ... which is this one


def _spelled_out(text: str) -> str:
    return _SEVERAL_MODELS.sub(lambda m: " ".join(m[1] + n + m[3] for n in m[2].split("/")), text)


def _hide(text: str) -> str:
    return _VERSION.sub(lambda m: "\0" * len(m.group()), text)


def _words(text: str) -> list[tuple[str, str, int, int]]:
    """[(word, as written, start, end)]; a plural reads as its singular."""
    return [(_singular(m.group().lower()), m.group(), m.start(), m.end()) for m in _WORD.finditer(text)]


def _is_model(word: str) -> bool:
    return any(c.isdigit() for c in word)


class Products:
    """The products of one advisory, to look up in its texts. `products` maps an ID to its (vendor, name)."""

    def __init__(self, products: dict[str, tuple[str, str]]):
        self.name = {pid: name for pid, (_, name) in products.items()}
        self.names = frozenset(self.name.values())
        suppliers = {vendor.lower() for vendor, _ in products.values() if vendor}
        self.vendors = len(suppliers)
        self.supplier = {w for w, *_ in _words(next(iter(suppliers)))} if len(suppliers) == 1 else set()
        # words next to each other in a name -> name -> the words before and after them there
        self.runs: dict[tuple[str, ...], dict[str, set[tuple[str, str]]]] = defaultdict(lambda: defaultdict(set))
        self.whole: dict[tuple[str, ...], set[str]] = defaultdict(set)         # a name, or a part of one in brackets -> the names it belongs to
        self.joined: dict[str, tuple[str, str]] = {}                           # "driveplus", as a text may write "Drive Plus"
        self.spelled: set[str] = set()                                         # names that the text at hand writes out in full
        self.essence = {name: {w for w, *_ in _words(_hide(re.split(r"[()]", name)[0])) if w not in _COMMON} for name in self.names}
        for vendor, name in dict.fromkeys(products.values()):
            spelled = _spelled_out(name)
            for piece in [*re.split(r"[()]", spelled), *([vendor] if vendor and self.vendors > 1 else [])]:
                words = [w for w, *_ in _words(_hide(piece)) or _words(piece)]
                if piece in (spelled, vendor) or not all(w in _COMMON for w in words):      # not the "System Image" of "DA-662C (GLB) System Image"
                    self.whole[tuple(words)].add(name)
                self.joined.update({_singular(a + b): (a, b) for a, b in zip(words, words[1:]) if len(a) > 2 and len(b) > 2 and (a + b).isalpha()})
                for i in range(len(words)):
                    for j in range(i + 1, min(len(words), i + _LIMIT) + 1):
                        self.runs[tuple(words[i:j])][name].add((words[i - 1] if i else "", words[j] if j < len(words) else ""))

    def named(self, text: str) -> tuple[frozenset[str], bool]:
        """(the products that a text names, whether it names a model that is none of them)."""
        text = _hide(_spelled_out(text))
        words = [part for w in self._together(_words(text), text) for part in self._apart(w)]
        found, other = [], False
        gaps = [text[a[3]:b[2]] for a, b in zip(words, words[1:])] + [None]
        i = 0
        while i < len(words):
            end = i                                            # the longest piece of a name that starts here
            while end - i + 1 < _LIMIT and gaps[end] is not None and _IN_A_NAME.fullmatch(gaps[end]) and tuple(w for w, *_ in words[i: end + 2]) in self.runs:
                end += 1
            run = tuple(w for w, *_ in words[i: end + 1])
            if run not in self.runs or run[0] in _JOINING or not self._is_name(run, words[i][1], words[i - 1][0] if i else ""):
                i += 1
                continue
            previous = words[i - 1][0] if i and _CLOSE.fullmatch(gaps[i - 1]) else ""
            following = words[end + 1][0] if gaps[end] is not None and _CLOSE.fullmatch(gaps[end]) else ""
            fits = {name for name, places in self.runs[run].items() for before, after in places
                    if not any(there != here and _is_model(there) and _is_model(here) for there, here in ((before, previous), (after, following)))}
            other = other or not fits                          # "Stratix 5410", next to a "Stratix 5400" and a "Stratix 5700"
            if exact := self.whole.get(run, set()) & fits:     # "Drive: 1.5. Drive Plus: 1.7": the first is not about both
                self.spelled |= exact
                fits = {name for name in fits if name in exact or name not in self.spelled}
            if found and found[-1][0] == i and previous and found[-1][1] & fits:
                found[-1] = (end + 1, found[-1][1] & fits)
            elif fits:
                found.append((end + 1, fits))
            i = end + 1
        return frozenset().union(*(fits for _, fits in found if len(fits) < len(self.names))), other

    def _together(self, words: list[tuple[str, str, int, int]], text: str) -> list[tuple[str, str, int, int]]:
        """The text's words, where "EM 2400" is the EM2400 of a product's name."""
        out: list[tuple[str, str, int, int]] = []
        for w in words:
            a = out[-1] if out else ("", "", 0, 0)
            if a[0].isalpha() and w[0].isdigit() and text[a[3]:w[2]] in (" ", "-") and (a[0] + w[0],) in self.runs and (a[0], w[0]) not in self.runs:
                out[-1] = (a[0] + w[0], a[1] + w[1], a[2], w[3])
            else:
                out.append(w)
        return out

    def _apart(self, word: tuple[str, str, int, int]) -> list[tuple[str, str, int, int]]:
        w, written, start, end = word
        if w not in self.joined or (w,) in self.runs:
            return [word]
        a, b = self.joined[w]
        middle = start + len(a)
        return [(a, written[: len(a)], start, middle), (b, written[len(a):], middle, end)]

    def _is_name(self, run: tuple[str, ...], written: str, previous: str) -> bool:
        if run not in self.whole and self.supplier.issuperset(run):            # "Phoenix Contact recommends" names no "Phoenix Contact Activation Wizard"
            return False
        if all(w in _COMMON or len(w) < 2 for w in run):
            return len(run) > 1 and (run in self.whole or len(run) == 2 and _A_SERIES.fullmatch(" ".join(run)) is not None)
        if len(run) > 1 or run in self.whole and not run[0].isdigit():
            return True
        return len(run[0]) > 2 and previous not in _NO_NAME_AFTER if run[0].isdigit() else any(c.isdigit() or c.isupper() for c in written)

    def stranger(self, text: str) -> bool:
        """Whether a text is about a model that the advisory does not list: "As the MX8000 is out of support, ..."."""
        return len(self.names) > 1 and any(all(w not in names for names in self.essence.values()) for m in _MODEL.finditer(_hide(text)) for w, *_ in _words(m.group())[:1])

    def staying(self, text: str) -> str:
        """A text without the sentences that send users to a product which the advisory does not list."""
        return " ".join(s for s in _SENTENCE.split(text) if s and not self._moves_on(s))

    def _moves_on(self, text: str) -> bool:
        """"MicroLogix 1100 users: migrate to MicroLogix 1400". An update of the product itself has its name behind the verb, or none."""
        if _SUCCESSOR.search(text):
            return True
        phased_out = bool(_PHASED_OUT.search(text))
        for m in _MOVE.finditer(text) if self.names else ():
            verb = m["verb"].lower()
            if not (phased_out or verb in ("migrat", "transition", "switch")) or verb == "us" and " instead" not in m["onto"]:
                continue
            for w, written, *_ in _words(_hide(m["onto"])):
                if w in _OWN_WAY:
                    break
                if (w,) not in self.runs and w not in self.supplier and w not in _COMMON and (sum(map(str.isupper, written)) > 1 or len(w) > 2 and _is_model(w) and not _YEAR.fullmatch(w)):
                    return True
        return False

    def clauses(self, part: Part) -> list[Part]:
        """A sentence cut in two where each half is about other products, or the sentence as it is."""
        for m in _CLAUSE.finditer(part.text):
            halves = part.text[: m.start()], part.text[m.end():]
            names = [self.named(half)[0] for half in halves]
            if all(names) and not names[0] & names[1] and _OWN_VERB.match(halves[1]) and not re.match(r"\W*(?:until|if|when|while|as|for|once|after|before)\b", halves[0], re.I):
                return [part._replace(names=n, text=half) for n, half in zip(names, halves)]
        return [part]

    def _subjects(self, line: str, about: frozenset[str] | None) -> Part:
        """Whom a line is about. The names are None where it names nobody."""
        if _LISTED_HERE.search(line):
            return Part(None, line, direct=True)
        if (beside := _IF_IT_IS_THERE.match(line)) and self.named(line[beside.end():])[0]:
            return self._subjects(line[beside.end():], about)._replace(text=line)
        others = bool(_OTHERS.search(line))
        apart = _EXCEPT.search(line)
        if apart:                                              # "For all products except A and B: ..."
            left_out, _, after = line[apart.end():].partition(":")
            excepted, _ = self.named(left_out)
            if excepted:
                return Part((self.named(f"{line[: apart.start()]} \n {after}")[0] or self.names) - excepted, line, direct=True)
        names, other = self.named(line)
        onto = _ONTO.search(line)
        if names and onto:
            first, _ = self.named(line[: onto.end()])          # "Migrate from A to B" is about A ...
            target, _ = self.named(line[onto.end():])
            whom = first or about                              # ... and "A: no patch. Upgrade to B." is, too
            if whom and not whom & target:
                written = {w for w, *_ in _words(line[onto.end():])}
                kind = lambda name: {w for w in self.essence[name] if not _YEAR.fullmatch(w)}        # "Center 2024" and "Center 2026" are one product
                away = frozenset(name for name in target if self.essence[name] and self.essence[name] <= written and not all(kind(name) == kind(old) for old in whom))
                return Part(whom, line, others=others, direct=bool(first), away=bool(away), onto=away)
            names = first or about and about & target or names
        if about and names < about and _ALL_OF_THEM.search(line):
            names = about
        return Part(names if names or other and not others else None, line, others=others, direct=True)

    def _only_names(self, line: str) -> bool:
        words = [w for w, *_ in _words(line)]
        return 0 < len(words) <= 24 and not _SAYS_MORE.search(line) and "\0" not in _hide(line) and not re.search(r":\s*\S", line) \
            and sum(tuple([w]) not in self.runs for w in words) <= 2 and bool(self.named(line)[0])

    def parts(self, texts: Iterable[str]) -> list[Part]:
        """What texts that follow on from each other say about whom."""
        lines = [(n, at, line.strip()) for n, (at, paragraph) in enumerate((at, p) for at, text in enumerate(texts) for p in re.split(r"\n\s*\n|\n(?=#+ )", text))
                 for raw in _WRAPPED.sub(" ", paragraph).split("\n") for sentence in _SENTENCE.split(raw) if sentence and sentence.strip(" -*•|#")
                 for line in (_AND_UPDATE.split(sentence) if _ONTO.match(sentence) else [sentence])]
        self.spelled = set()
        for *_, line in lines:
            self.named(line)
        out: list[Part] = []
        about: frozenset[str] | None = None                    # whom the last part named: the next ones go on about them
        until = 0                                              # ... to the end of this paragraph
        listed = False                                         # they were one name to a line, and what holds for all of them comes after the last
        above, given = "", False                               # the last heading that names nobody ("The following updates are available:"), and whether names came below it
        for (n, at, line), (*_, following) in zip(lines, [*lines[1:], ("",)]):
            is_item = bool(_BULLET.match(line)) or len(line) < 90
            is_heading = bool(_HEADING.search(line)) or not _BULLET.match(line) and bool(_BULLET.match(following)) and (line[-1] not in ".;!?,|" or "the following" in line)
            about = about if n <= until else None
            part = self._subjects(line, about)
            if part.names is not None or part.others:
                only_names = part.names is not None and self._only_names(line)
                about = part.names | about if only_names and listed and about else part.names
                listed = only_names
                until = NEVER if is_heading else n + 1 if only_names else n
                out.append(part._replace(names=about, at=at, text=f"{above} {line}" if above and not part.others and not is_heading else line))
                if part.onto:                                  # "A: move to B and install 2.40" is news for B, too
                    out.append(Part(part.onto, line, at=at, direct=True))
                given = True
            elif is_heading:
                if line.startswith("#") or until != NEVER:
                    about = None
                above, given, listed = line, False, False
                out.append(Part(about, line, at=at))
            else:
                above = above if is_item and (about is not None or not given) else ""
                listed = False
                out.append(Part(about, f"{above} {line}" if above else line, at=at))
        # A heading above a list belongs to the products on it.
        return [p for p, after in zip(out, [*out[1:], None]) if not (p.names is None and not p.others and after and after.names is not None and after.text.startswith(p.text))]
