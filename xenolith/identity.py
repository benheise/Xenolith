"""Canonical supplier and product names, so one product gets one key.

See catalog/identity.yaml for the alias tables and the rules applied here.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

import yaml

IDENTITY_FILE = Path(__file__).resolve().parent.parent / "catalog" / "identity.yaml"

LEGAL_SUFFIX = re.compile(
    r"(?:[\s,]+(?:gmbh und co kg|inc|incorporated|llc|l l c|ltd|limited|corp|corporation|co|company|gmbh|ag|se|sa|s a|nv|n v|"
    r"bv|b v|plc|pty|oy|ab|a s|kk|k k|srl|spa|s p a|lp|l p|kg|kgaa))+$")
ACRONYM_PAREN = re.compile(r"\s*\(([A-Z0-9][A-Za-z0-9\-]{0,7})\)")


def _plain(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _apart(name: str, nothing: str) -> str:
    """The key of a name without one Latin letter or digit. Each has its own, so that a maker in Shanghai and one in
    Bangkok are not taken for one; `nothing` is for a name that says none, such as "-"."""
    text = "".join(c for c in unicodedata.normalize("NFKC", name or "").casefold() if c.isalnum())
    return f"name {hashlib.sha256(text.encode()).hexdigest()[:8]}" if text else nothing


def decoded(name: str) -> str:
    """A name as its source meant it: "Geutebr&#195;&#188;ck" is Geutebrück, and 15\\" is 15"."""
    text = html.unescape(name)
    for wrong in ("latin-1", "cp1252"):              # UTF-8 that something read as one of these
        if re.search("[ÃÂâ]", text):
            try:
                text = text.encode(wrong).decode("utf-8")
            except UnicodeError:
                pass
    if re.fullmatch(r"\S*%[2-7][0-9A-Fa-f]\S*", text):   # "libstdc%2B%2B-devel"
        text = unquote(text)
    return re.sub(r"\\(?=[\"'])", "", text).strip()


@lru_cache(maxsize=1)
def _spellings() -> tuple[dict[str, str], dict[str, str]]:
    """({name without spaces: canonical name}, {canonical name: label}) for the `supplier_spelling` list:
    NVD writes "phoenixcontact" where the vendor writes "Phoenix Contact"."""
    cfg = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) if IDENTITY_FILE.exists() else {}
    labels = {_plain(label): label for label in cfg.get("supplier_spelling") or []}
    return {c.replace(" ", ""): c for c in labels}, labels


@lru_cache(maxsize=1)
def _tables() -> tuple[dict[str, str], dict[str, dict[str, str]], dict[str, list[str]]]:
    cfg = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) if IDENTITY_FILE.exists() else {}
    supplier_alias: dict[str, str] = {}
    supplier_names: dict[str, list[str]] = {}
    for canon, aliases in (cfg.get("suppliers") or {}).items():
        c = _plain(canon)
        supplier_alias[c] = c
        supplier_names[c] = [c] + [_plain(a) for a in aliases or []]
        for a in aliases or []:
            supplier_alias[_plain(a)] = c
    for canon, label in (cfg.get("supplier_names") or {}).items():
        supplier_alias.setdefault(_plain(label), _plain(canon))      # a name read back from the site finds its supplier
    product_alias: dict[str, dict[str, str]] = {}
    for sup, prods in (cfg.get("products") or {}).items():
        table = product_alias.setdefault(_plain(sup), {})
        for canon, aliases in (prods or {}).items():
            c = _plain(canon)
            table[c] = c
            for a in aliases or []:
                table[_plain(a)] = c
    return supplier_alias, product_alias, supplier_names


def canonical_supplier(name: str) -> str:
    n = _plain(name)
    prev = None
    while prev != n:                       # "Foo Holdings Co., Ltd." -> "foo holdings"
        prev = n
        n = LEGAL_SUFFIX.sub("", n).strip()
    alias, _, _ = _tables()
    n = alias.get(n) or _spellings()[0].get(n.replace(" ", "")) or n
    return n or _plain(name) or _apart(name, "unknown")


@lru_cache(maxsize=1)
def _labels() -> dict[str, str]:
    cfg = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) if IDENTITY_FILE.exists() else {}
    return {_plain(canon): label for canon, label in (cfg.get("supplier_names") or {}).items()}


def supplier_label(name: str) -> str:
    """The supplier name the site shows: the one set in catalog/identity.yaml, else the source's own."""
    canon = canonical_supplier(name)
    return _labels().get(canon) or _spellings()[1].get(canon) or name


@lru_cache(maxsize=1)
def product_labels() -> dict[str, str]:
    """{product key: the name the site shows for it}, for the products named in catalog/identity.yaml."""
    cfg = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) if IDENTITY_FILE.exists() else {}
    return {product_key(supplier, product): label for supplier, names in (cfg.get("product_names") or {}).items() for product, label in names.items()}


@lru_cache(maxsize=1)
def cpe_apart() -> dict[str, frozenset[str]]:
    """{product key: CPEs that sources put on it but that name another product} (catalog/identity.yaml)."""
    cfg = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) if IDENTITY_FILE.exists() else {}
    return {key: frozenset(cpes) for key, cpes in (cfg.get("cpe_apart") or {}).items()}


def canonical_product(supplier: str, product: str) -> str:
    sup = canonical_supplier(supplier)
    _, product_alias, supplier_names = _tables()
    raw = ACRONYM_PAREN.sub("", product or "")
    p = _plain(raw)
    for prefix in sorted(set(supplier_names.get(sup, [sup]) + [sup, _plain(supplier)]), key=len, reverse=True):
        if prefix and p.startswith(prefix + " ") and len(p) > len(prefix) + 1:
            p = p[len(prefix) + 1:]
            break
    p = re.sub(r"\s+software$", "", p).strip() or p
    own = product_alias.get(_plain(supplier), {})     # a supplier alias can have entries of its own
    return own.get(p) or product_alias.get(sup, {}).get(p, p) or _plain(product) or _apart(product, "all products")


def product_key(supplier: str, product: str) -> str:
    return f"{canonical_supplier(supplier).replace(' ', '-')}/{canonical_product(supplier, product).replace(' ', '-')}"


_FILLER = frozenset("all and for the with of on incl including variants family series firmware version versions product products installed".split())


def name_words(vendor: str, product: str) -> frozenset[str]:
    """What tells a product apart from the others of its vendor (a key's first half): the words and numbers of its name."""
    return frozenset(re.findall(r"[a-z]{2,}|\d+", product.lower())) - _FILLER - set(vendor.split("-"))


def product_aliases(key: str) -> list[str]:
    """The hand-written aliases (catalog/identity.yaml) of a product key, for search."""
    sup, _, prod = key.partition("/")
    sup, prod = sup.replace("-", " "), prod.replace("-", " ")
    _, product_alias, _ = _tables()
    return sorted(a for a, canon in product_alias.get(sup, {}).items() if canon == prod and a != prod)
