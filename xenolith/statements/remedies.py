"""What a CSAF remediation really offers, read from its text.

The category alone is not enough. CISA's advisories file "the vendor has not responded" and "locate control
systems behind firewalls" under vendor_fix, and most updates under mitigation. Red Hat files a sentence that
says there is no workaround under workaround. So each remediation is read, and one that names no update never
counts as a fix. The answers:

    fix       an update that is out
    clear     the product is not affected after all
    planned   an update that is only announced
    none      no update, or a vendor that did not answer
    never     the vendor says there will be no update
    advice    something that lowers the risk
    unclear   the text says something about updates, and leaves open whether one is out for this product
    ""        nothing a reader could act on: a pointer to another page, or "no workaround is known"

An advisory about several products often has one text for all of them. subjects.py tells which product each part
of it is about, and `offers` gives a product only what is said about it.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import date
from functools import lru_cache
from typing import Iterable

from .subjects import Part, Products

UNCLEAR = "the advisory does not say clearly whether an update is out for this product"


def _any(*patterns: str) -> re.Pattern:
    return re.compile("|".join(patterns), re.I)


_NUMBER = r"(?:\bv?\d+(?:\.\w+)+|\b(?:version|release|revision|firmware|update|patch|build|ver|frn|sp|kb)\s*\.?\s*[\w.-]*\d[\w.-]*|\b[vr]\.?\s?\d[\w.-]*)"
_UPDATE = r"(?:patch(?:es|\d\w*)?|hot-?fix\w*|updates?|upgrades?|fix(?:es)?|firmware|versions?|releases?|revisions?|service packs?)"
# "provides updates on vulnerability management", "a security bulletin": news, not software
_NEWS = r"(?!\s+(?:on|about|regarding|to (?:its|the|this|their) \w*\s?(?:advis|guid|notif|document|bulletin|recommend)))"
# From a verb to its object, without passing something else that vendors release.
_TO_IT = r"(?:(?!\b(?:article|rule|signature|advis|guid|document|information|instruct|notif|notice|indicator|bulletin|paper|mitigat|workaround|recommend|statement|steps?\b))[^.;])"
_NEWER = r"(?:latest|newest|current|new|newer|later|available|fix|fixed|patched|corrected|updated|recommended|respective|suitable|appropriate)"
_LATEST = rf"(?:the |an? |one of the )?{_NEWER}\s+(?:[\w./-]+\s+){{0,3}}?(?:versions?|releases?|firmware|software|builds?|revisions?|images?|files?|installers?|packages?|patch(?:es)?|updates?|drivers?|DLLs?|DTMs?)\b"
_GAP = r"(?:[^.;]|\.(?=\w))"
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b"
# What "recommends users update ..." has to go on with: the product or its software, not a password, a virus scanner or a browser. To
# "upgrade the device" can mean to buy a new one, and so does "upgrade to DeviceOn".
_ITS_OWN = (r"(?!(?:to|on|with|as)\b)(?!(?:[^.;\s]+\s+){0,6}?(?:passwords?|credentials?|certificates?|keys?|settings?|configurations?|rules?|polic\w+|signatures?|definitions?|anti-?\s?virus|anti-?\s?malware"
            r"|browsers?|vpns?|operating systems?|windows|documentation|advisor\w+|procedures?|regularly|periodically|third[- ]party|legacy|older)\b)(?:[^.;\s]+\s+){1,6}?(?:%s)\b(?!\s+to\s+(?!(?:(?:the|a|an)\s+)?(?:latest|newest|new|version|v?\d)))")
_FIX = _any(
    # "Update to V3.1.5 or later version", "upgrade ... to the latest version"
    rf"\b(?:updat|upgrad|migrat)\w*\b{_GAP}{{0,160}}?\b(?:to|with|using|via|by)\b[^;]{{0,80}}?(?:{_NUMBER}|\blatest\b|\bnewest\b|\b{_NEWER} (?:versions?|releases?|firmware|software|revisions?)\b|\bthe following (?:\w+ ){{0,3}}?(?:versions?|releases?|builds?|firmware|software))",
    # "Update to SE2022MP1 or later version"
    r"\b(?:updat|upgrad|migrat)\w*\b[^.;]{0,160}?\bto\b[^.;]{1,60}?\b(?:and|or)\s+(?:later|newer|above|higher|greater|up)\b",
    r"\b(?:should|must) be (?:updated|upgraded) (?:by|using|via|through|with)\b",
    # "install the hotfix", "apply these mitigation patches"; not "does not apply to those versions" or "after installation, upgrade ..."
    rf"\b(?<!\bnot )(?:(?:re)?install(?:s|ing)?|installation of|appl(?:y|ies|ied|ying)|download\w*|obtain\w*)\b(?!\s(?:\w+ ){{0,3}}(?:workaround|mitigations?\b(?! (?:patch|update|fix))|measure)|\s+to (?:reduc|mitigat|limit|minimi|lower)){_GAP}{{0,100}}?"
    r"\b(?:patch\w*|hot-?fix\w*|updates?|upgrades?|fix(?:es)?|firmware|service packs?|version \S*\d|frn \S*\d|v\d)",
    rf"\b(?:(?:re)?install(?:s|ing)?|installation of|appl(?:y|ies|ying)|download\w*|obtain\w*)\s+(?:and \w+ing\s+)?(?:the installer of )?{_LATEST}",
    # "Install Citrix NetScaler ADC 14.1-73.49 and later releases"
    rf"\b(?<!if you )(?:re)?install(?:ing)?\s+(?:[\w/-]+\s+){{1,6}}?{_NUMBER}{_GAP}{{0,30}}?\b(?:or|and) (?:later|newer|above|higher)\b",
    rf"\breplac\w*[^.;]{{1,80}}?\bwith (?:the |an? ){_NEWER}\s+(?:[\w.]+\s+)?(?:files?|versions?|DLLs?|firmware|images?)\b",
    r"\b(?:patch(?:es)?|hot-?fix(?:es)?|updates?|upgrades?|fix(?:es)?|firmware|new (?:version|release))\b[^.;]{0,60}?\b(?:must|should|can|could|need to|has to|have to|to) be (?:installed|applied|downloaded|obtained|requested)\b",
    r"\b[Ii]nstalling (?:this|the|these)\b[^.;]{0,60}?\bwill (?:resolve|fix|correct|address|remediate|eliminate)\b",
    # "use version 2.1 or later", "deploy the vendor's patch", "get the latest firmware"; not "use SNMP v3" or "use trusted software, software patches"
    rf"\b(?<!\bif )(?<!\bwhen )(?:use|by using|deploy(?:ing)?)\s+(?:and \w+ing\s+)?(?:{_LATEST}|the (?:updated|patched)\b|(?:the |only )?(?:[\w/-]+\s+){{0,3}}?{_NUMBER}[^.;]{{0,30}}?\b(?:or|and) (?:later|newer|above|higher|greater|up)\b)",
    r"\bdeploy(?:ing)?\s+(?:the|this|these|an?)\s+(?:[\w'’/-]+\s+){0,3}?(?:patch(?:es)?|hot-?fix(?:es)?|updates?|fix(?:es)?)\b",
    rf"\b(?:request|receive|get)(?:s|ing)?\s+(?:the installer of )?(?:{_LATEST}|(?:the|this|a|an|these)\s+(?:[\w./-]+\s+){{0,4}}?{_UPDATE}\b{_NEWS})",
    r"\bcontact\b[^.;]{2,90}?\bfor (?:the|a|an|this|these)\s+(?:\w+\s+){0,3}?(?:patch(?:es)?|hot-?fix(?:es)?|updates?|fix(?:es)?|firmware|upgrades?)\b(?! (?:paths?|schedule|plan|on|about|regarding|information))",
    # "has released version 2.1", "a patch is available", "is fixed in 4.2", "resolved with firmware 1.3"
    r"\b(?:has|have|had)\s+(?:(?!not\b|never\b)\w+\s+){0,2}?(?:corrected|fixed|patched|addressed|resolved|remediated|mitigated|repaired|updated(?! (?:its|the|this|their) \w*\s?(?:advis|guid|notif|document|bulletin|recommend)))\b",
    # what was released is the update, not "new Snort rules", "a knowledge base article" or "indicators of compromise"
    rf"\b(?:has|have|had)\s+(?:(?!not\b|never\b)\w+\s+){{0,2}}?(?:released|issued|published|posted|provided|developed|created|produced|made)\b"
    rf"(?:{_TO_IT}{{0,90}}?(?:\b(?:{_UPDATE}{_NEWS}|corrections?|solutions?|drivers?|software|builds?)\b|{_NUMBER})|[^.;]{{0,60}}?\band (?:(?:an?|the|free|new|product|software|security|maintenance) ){{0,3}}{_UPDATE}\b)",
    rf"\b(?:has|have|had)\s+(?:(?!not\b|never\b)\w+\s+){{0,2}}?(?:deployed|implemented)\b{_TO_IT}{{0,90}}?\b{_UPDATE}\b{_NEWS}",
    rf"\b(?:released|issued|published|posted|provides|offers|made)\s+(?:(?!no\b|not\b)\w+\s+){{0,3}}?(?:{_UPDATE}\b{_NEWS}|{_NEWER}\s+(?:[\w./-]+\s+){{0,2}}?(?:software|image|file|driver|DLL)\b)|\breleased\b{_TO_IT}{{0,60}}?{_NUMBER}",
    rf"\b(?:released|issued|published|provided)\b[^.;]{{0,60}}?\b(?:and|as well as) an? (?:\w+ )?{_UPDATE}\b",           # "a customer notification as well as a patch"
    rf"\b(?:began|begun|started|is|are|been) (?:deploying|rolling out|pushing|distributing|shipping|releasing)\b[^.;]{{0,60}}?\b{_UPDATE}\b",
    rf"\b(?<!affected )(?<!vulnerable )(?:{_UPDATE}\b{_NEWS}|updated (?:[\w.]+ )?(?:file|software|image|DLL|driver)s?\b){_GAP}{{0,80}}?\b(?:is|are|was|were|has been|have been)\s+(?:now\s+|already\s+|also\s+|currently\s+)?(?:available|released|fixed|provided|out|implemented|included|delivered|integrated)\b",
    rf"\b(?:fixed|resolved|corrected|remediated|addressed|patched|solved|eliminated|removed|closed|mitigated|not (?:affected|vulnerable|impacted))\b[^.;]{{0,60}}?\b(?:in|with|by|as of|from|since|starting)\b[^.;]{{0,60}}?(?:{_NUMBER}|\b(?:an?|the|all) (?:later|latest|newer|newest|subsequent)\b)",
    rf"{_NUMBER}[^.;]{{0,60}}?\b(?<!\bno )(?<!\bnot )(?:fix(?:es)?|resolves?|corrects?|address(?:es)?|mitigates?|remediates?|solves?|eliminates?|(?:contain|include)s? (?:a|the) (?:fix|patch|correction|remediation))\b",
    rf"\b(?:update|fix|patch|solution|remediation|downloads?) (?:for|to (?:resolve|fix|address|correct)) (?:this|the|these)\b[^.;:]{{0,40}}?\b(?:is|are|include)\b[^;]{{0,80}}?(?:{_NUMBER}|\bhot-?fix)",
    rf"\b(?:latest|newest|newer|new|current) versions?\b[^;]{{0,60}}?\bnot (?:affected|vulnerable|impacted)\b|{_NUMBER}{_GAP}{{0,160}}?\bno longer (?:exhibits?|contains?|affected|vulnerable)\b"
    r"|\bfixed if\b[^;]{0,90}?\binstalled\b",
    r"\bfixed (?:in|with|by)\b|\b(?:vulnerabilit(?:y|ies)|issue|flaw|problem|bug)s? (?:(?:is|are|was|were|has|have|been|already) ){0,3}(?:fixed|resolved|remediated|corrected|patched) (?:on|for|centrally)\b",
    # "CX-Server: Version 5.0.29.1", "Studio 5000 Logix Designer: V36.00, 35.01, 34.02", in a list under "has released"
    rf"^[^:]{{2,90}}:\s*{_NUMBER}(?:\s*\([^)]*\)|\s+(?:RU|SP|HF|CU|MU|update|patch|build|hot-?fix|rev|service pack)\s?\d\w*|\s*(?:,|\band\b|\bor\b)\s*v?\d+(?:\.\d+)+)*\W*$",
    # "Honeywell fixed the reported issues", "resolved these vulnerabilities"; "Moxa developed updates to address this vulnerability"
    r"\b(?:fixed|resolved|corrected|remediated|patched)\s+(?:the|this|these|all)\s+(?:\w+\s+){0,3}?(?:issues?|vulnerabilit(?:y|ies)|flaws?|problems?|bugs?)\b",
    rf"\b(?:developed|created|produced|prepared|delivered)\s+(?:(?!no\b|not\b)\w+\s+){{0,3}}?{_UPDATE}\s+(?:to|that|which)\s+(?:\w+\s+)?(?:address|fix|resolv|correct|remediat|remov|eliminat)\w*\b",
    # "update the affected products' firmware", "advises users to update products": what is updated is the product, not a password or the virus scanner
    rf"\b(?:recommend|advis|encourag|urg|ask|should|must|please)\w*\b[^.;]{{0,80}}?\b(?<!\bif )(?:updat(?:e|ing)\s+{_ITS_OWN % 'firmware|software|products?|devices?|systems?|installations?|gateways?|units?|controllers?|images?|modules?'}"
    rf"|upgrad(?:e|ing)\s+{_ITS_OWN % 'firmware|software|installations?|images?'})",
    rf"\b(?:the|this|these) (?:\w+ )?{_UPDATE} (?:removes?|fix(?:es)?|resolves?|corrects?|eliminates?|remediates?|closes?)\b|\bcapable of (?:being )?updat\w*\b[^.;]{{0,40}}?\bshould be updated\b",
    rf"\b(?:fixed|resolved|corrected|remediated|addressed|patched|solved|eliminated|removed|closed) (?:in|with|by) (?:the|an?) (?!following\b)(?:\w+ ){{0,2}}?{_UPDATE}\b",
    # "Version 2.11 available at:", "v1.8.4 Service Pack 01 (released November 2022)"
    rf"{_NUMBER}[^.;:(]{{0,30}}?(?:\(released\b[^)]*\)|\bavailable (?:at|from|on|here|for download)\b)",
    # "upgrade to PI Vision 2019", "update IO-1020 Micro ELD to 360", "update PanelView Plus 7 V14.103 firmware package"
    rf"\b(?:updat|upgrad)\w*\b[^.;]{{0,120}}?\bto\s+(?:(?!{_MONTH})[\w.+-]+\s+){{1,4}}20[0-3]\d\b(?![-/]\d)|\bupdat\w*\s[^.;]{{2,60}}?\sto\sv?\d{{2,4}}(?=\W*(?:$|[.;]\s))",
    rf"\bupdate\s[^.;]{{2,60}}?{_NUMBER}[^.;]{{0,40}}?\b(?:firmware )?(?:package|patch)\b",
    # "The updated DTM versions are as follows: Bullet DTM 1.00.1, Vector DTM 1.00.1"; "released the following mitigations/fixes"
    rf"\b(?:updated|fixed|patched|corrected)\b[^.;:]{{0,40}}?\b(?:versions?|releases?|firmware)\b[^.;:]{{0,30}}?\b(?:is|are)\b[^.;:]{{0,20}}:?[^;]{{0,80}}?{_NUMBER}",
    r"\breleased\b[^.;]{0,40}?\bmitigations?\s*(?:/|and|or)\s*(?:fix(?:es)?|patch(?:es)?|updates?)\b|\bor (?:use |install |apply )?the hot-?fix\b",
    # on the maker's own servers: "The vulnerability was closed in the portal on December 19", "the update has been deployed for all affected chargers"
    r"(?:^|(?<=[.;:]))(?![^.;:]*\b(?:until|once|when|after|if|whether)\b)[^.;:]*\b(?:(?:vulnerabilit(?:y|ies)|issues?|flaws?) (?:was|were|has been|have been) (?:already )?(?:patched|closed|fixed|resolved|remediated)"
    r"|(?:fix|patch|update)(?:e?s)? (?:has|have) been (?:deployed|applied|pushed)|(?:deployed|rolled out) (?:a|the) (?:\w+ )?(?:fix|patch|update)|this was deployed on)\b",
)
# What a vendor files under vendor_fix, in the few words that are enough there: "Update SINUMERIK Integrate Client", "The problem
# is corrected in RMC-100 version (2105457-046)", "Fixed on vendorside". Not "before starting FW update", or "patch information".
_TOLD = _any(
    r"(?:^|[.:;!•*#)\\-]\s*|\b(?:please|to|must|should|strongly|then|be)\s+)(?:updat|upgrad)(?:e|ed|ing)?\b(?!\s+(?:information|packages?|process|schedule)\b|\s+(?!to\b)\w{0,2}\s*[(:])",
    r"\b(?:and|or) (?:update|upgrade) (?:to|the|your|all)\b|\b(?:updat|upgrad)ing\b[^.;]{0,80}?\bto\b|\baktualisieren\b",
    r"\b(?:corrected|fixed|remediated|resolved|addressed|(?:is|are|was|were|been) closed)\b(?: [\w'’-]+){0,2}? (?:in|on|by|since|with|through)\b",
    rf"\b(?:includ|contain)\w* (?:an? |the |all )?(?:partial )?(?:fix(?:es)?|remediations?|corrections?|fixed version)\b|\b(?:fix(?:es)?|{_NUMBER}) available\b|\b(?:remediation|updated [^.;]{{0,60}}?) is available for\b",
    r"\bnon-?\s?(?:affected|vulnerable)(?: \w+)? versions?\b|\bupdated firmware\b|\bwith (?:a |the )?fixed firmware\b|\bsolves the (?:problem|issue|vulnerabilit)|\bfor the latest version\b",
    rf"\bdownload(?:ed|ing)?(?: and \w+)? (?:the|an?|this)\b|\b(?:pull|get|obtain)\b{_GAP}{{0,40}}?\b(?:images?|firmware|software)\b|\b(?:re)?install\w*\b[^.;]{{0,30}}?\b(?:latest|newest)\b",
    # Oracle's patches, and the names that Microsoft gives to Office's, Edge's and .NET's updates
    r"^Oracle customers with valid support contracts\b|^(?:Release Notes|Click to Run)$",
    # "FixTool_Aug2025", "SP1 CP B14081", and nothing more; "V10.4.4 or later version does not contain ptmcast.exe"
    rf"^\W*(?:[\w.-]+ ){{0,5}}?(?:fix ?tool\w*|(?:SP|CP|HF|KB|CU|RU|MR)\s?\d*)\b[^.;]{{0,30}}$|{_NUMBER} (?:or|and) (?:later|newer|above|higher)\b[^.;]{{0,40}}?\bdo(?:es)? not contain\b",
    # Microsoft's "10.0.14393.9688:Security Update:https://…", "6.3.9600.23470:Monthly Rollup:…", "0:6.6.157.1-1.azl3:Security Update:…",
    # "1.0.3:App Store:…", and "Security Update:…" or "-:Security Update:…" where no version is given
    r"^(?=[^:]*\d)(?:\d+:){0,2}[^:]{1,80}:\s?(?:(?:Security|Servicing|Cumulative|Standalone|Monthly|Stack) ?)*(?:Update|(?:Azure|Security )?Hotpatch(?: ?Update)?|Rollup|Security Only|IE Cumulative)\b",
    r"^(?:-:)?Security (?:Update|Only):$|^\d+(?:\.\d+)+:(?:App Store|GitHub|Source Code \([\w.]+\)):$",
)
# A link and at most a product's name: to a download, or to a page that may offer one.
_ONLY_A_LINK = re.compile(r"[^;:]{0,70}:?\s*https?://\S+(?:\s+\S*[/_%]\S*)*\W*")
_DOWNLOAD = re.compile(r"/downloads?\b|firmware|_FW|software", re.I)
_ERRATUM = re.compile(r"\baccess\.redhat\.com/errata/RH[SBE]A-\d{4}:\d+")
_UNAFFECTED = re.compile(r"\W*(?:this|the) products? (?:is|are) not (?:affected|vulnerable|impacted)\b", re.I)
# What is left of a text without its pointers may say something about updates, and still name none.
_ELSEWHERE = re.compile(r"(?:^|(?<=[.;]))[^.;]*\b(?:(?<!phoenix )contact|reach out to|refer to|consult|visit|see|follow the remediation|(?:additional|further|more) information)\b[^.;]*[.;]?", re.I)
_SPEAKS_OF_UPDATES = re.compile(r"\b(?:patch(?:es)?|updates?|upgrades?|fix(?:es|ed)?|firmware|remediations?|not affected)\b", re.I)
_CHECKS_A_FILE = re.compile(r"\b(?:validat|verif|check)\w* the (?:integrity|hash|signature|checksum)\b", re.I)
_WHERE = re.compile(rf"(?:{_NUMBER}|\b{_UPDATE}\b(?! of which))[^.;]{{0,60}}?\bcan be (?:obtained|downloaded|requested|ordered|found)\b", re.I)
_NEVER = _any(
    rf"\b(?:will|would|shall) (?:not|never)\b(?: [\w-]+){{0,4}}? (?:releas|issu|provid|develop|receiv|fix|patch|correct|remediat|get a|offer|produc|creat)\w*(?: [\w-]+){{0,5}}? (?:{_UPDATE}|(?:remediation|correction|solution|mitigation)s?)\b",
    r"\bwill (?:not|never) (?:be )?(?:fixed|patched|corrected|remediated|addressed|resolved|mitigated|updated|supported)\b|\bwon'?t (?:be )?fix",
    r"\b(?:no|without)(?: [\w-]+){0,2}? (?:plans?|intentions?)\b|\bn(?:ot|one) planned\b|\bno longer planned\b",
    r"\b(?:does|do|did|has|have)(?: not|n't)(?: currently| any| have| have any| a){0,2} (?:plan|intend(?!\w* for\b)|intention)\w*\b|\b(?:is|are)(?: not|n't)(?: currently)? plan(?:ning|ned)\b",
    rf"\bwill be no\b(?: [\w-]+){{0,3}}? (?:{_UPDATE}|remediation|correction|solution)\b",
    rf"\bno\b(?: [\w-]+){{0,4}}? (?:{_UPDATE}|remediation|correction|solution|mitigation)s?(?: [\w-]+){{0,4}}? (?:will|planned|scheduled|intended|be (?:released|provided|issued|developed|made))\b",
    r"\bdo(?:es)? not support (?:\w+ )?updates\b|\bnicht updatefähig\b|\bwill (?:not|never) (?:have|get|see|receive) (?:an?y? )?(?:\w+ )?(?:patch|update|fix)\w*",
    r"\bcannot be (?:fixed|patched|updated|upgraded|(?:mitigated|fixed|remediated|addressed) (?:with|by|through) an? (?:patch|update))\b(?! (?:by|to version|in the field|over|remotely|immediately|and (?:should|must|need)))",
)
_ENDED = _any(
    r"\bend[- ]of[- ](?:\w+[- ])?(?:life|service|support|sale|commercialization|maintenance)\b|\bEO[LS]\b|\bend of (?:its|their) \w+",
    r"\bdiscontinued\b|\bobsolete\b|\bout of support\b|\b(?:has|have) been retired\b|\blegacy products?\b",
    r"\bno longer(?: \w+){0,2}? (?:supported|maintained|sold|produced|manufactured|developed|updated)\b(?! by the (?:operating system|OS))",
)
_NONE = _any(
    r"\b(?:did|has|have|had|does) not (?:yet )?(?:respond|repl)\w*|\bunresponsive\b|\bno response\b|\bunable to (?:reach|contact)\b",
    r"\b(?:has|have) not (?:yet |currently )?(?:released|developed|issued|provided|published|produced|made|created|fixed|patched|addressed)\b",
    rf"\b(?:no|not a|not any|without a)\b(?: [\w-]+){{0,4}}? (?:{_UPDATE}|remedy|remediation|correction|solution|mitigation|counter-?measure)s?\b(?: \w+){{0,6}}? (?:available|exists?|known|identified|released|provided|published)\b",
    rf"\bthere (?:is|are)(?: \w+){{0,2}} no(?: [\w-]+){{0,3}} (?:{_UPDATE}|remediation|correction|solution|mitigation)s?\b",
    rf"\b(?:{_UPDATE}|remediation|solution|mitigation)s?\b(?: \w+){{0,3}}? (?:is|are) not (?:yet |currently )?(?:available|released|provided)\b|\b(?:not (?:be )?aware of|not indicate)\b[^.;]{{0,90}}\b{_UPDATE}\b[^.;]*",
    r"\bnot (?:yet|currently) (?:available|released|fixed|patched)\b|\bno fix(?:es)?\b(?! (?:needed|required|necessary))",
    r"(?<!workaround )(?<!mitigation )\bdoes not (?:\w+ )?(?:resolve|fix|address|correct|remediate|eliminate) (?:the|this|these|all|any)\b",
    r"\bnot (?:capable of|able to) (?:accept|receiv|tak)\w* (?:the|this|these|any) (?:\w+ )?(?:update|upgrade|patch|firmware)\w*",
)
# "Version 1.3.4, which includes fixes for most of these vulnerabilities, has been released": it does not say which
_FOR_MOST = re.compile(r"\b(?:fix|address|remediat|resolv|correct)\w*\b[^.;]{0,20}? (?:most|some|many|several) of (?:the|these|those)\b[^.;]{0,20}?\bvulnerabilit|\b(?:most|some|many|several) of (?:the|these|those) vulnerabilities (?:are|were|have been) (?:fixed|addressed|remediated|resolved|corrected)\b", re.I)
# "Customer can uninstall System Monitor application using installer available for download here": nothing newer takes its place
_TAKEN_OUT = re.compile(r"(?:^|(?<=[.;:]))(?![^.;]*(?:\bre-?install|\bnew(?:er)?\b|\blatest\b|\bupdat|\bupgrad|\bbefore\b|\binstall(?:ing)? (?:the|a|version)\b))[^.;]*\buninstall(?:ing)?\b[^.;]*[.;]?", re.I)
# "CVE-2020-14479 does not have a fix in place", not "users who do not have a fixed version"
_OPEN_FLAW = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|(?:this|the) (?:\w+ )?(?:vulnerability|issue|flaw)) (?:currently |still )?does not (?:currently |yet )?have an? (?:fix|patch|update)\b", re.I)
# Only new units come with it: "has released the fixed version, but updating the product to the fixed version is not available",
# "in order to update, a new hardware version is required", which CISA's copies also spell "if required", or cut off after "update"
_BARRED = re.compile(r"\b(?:updat|upgrad)\w* the (?:affected )?(?:products?|devices?) to the (?:fixed|enhanced|corrected) versions?\b[^.;]{0,60}? is not (?:available|possible)\b"
                     r"|\breleased (?:the )?fixed versions?\b[^.;]{0,30}?, but the products? cannot be updated\b|\bnot updat(?:e)?able in any version\b"
                     r"|\bin order to update(?:, a new hardware version i[sf] required\b|\W*$)", re.I)
_STILL_OPEN = re.compile(r"\bexploits? (?:is|are) still (?:successful|possible)\b|\bexploitation\b[^.;]{0,40}? remains possible\b|\b(?:versions?|updates?|products?|devices?) (?:remains?|(?:is|are) still) (?:vulnerable|exploitable)\b", re.I)
_PLANNED = _any(
    r"\b(?:is|are|was|were|being) (?:currently |also |actively )?(?:planned|scheduled|expected|targeted|working on|preparing|developing|in (?:the )?(?:progress|process|development|preparation))\b|\b(?:patch|fix|update) in progress\b",
    r"\b(?:planned|scheduled|expected|targeted|forecast|(?:to|will) be (?:available|released))\b[^.;]{0,20}?(?:\b(?:for|in|by|until|end of|from)\b[^.;]{0,14}?)?\b(?:Q[1-4]|H[12]|(?:early|mid|late)?[- ]?20[1-3]\d|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|spring|summer|autumn|fall|winter|next|future|(?:the )?(?:first|second|third|fourth) quarter)\w*",
    r"\b(?<!mitigation )(?<!action )plan(?:s|ning)? (?:to (?:releas|fix|provid|issu|address|updat|patch|correct|remediat)\w*|(?:an?|the) (?:\w+ )?(?:update|release|fix|patch|version)\b)|\btarget(?:ed|ing)? to release\b|\byet to be (?:released|published|available)\b",
    r"\bwill (?:soon |also |then |shortly )?(?:be (?:fixed|released|available|addressed|resolved|corrected|provided|published|integrated|included|implemented|patched|remediated|made available|updated (?:in|with))|releas|provid|publish|issu)\w*|\bwill (?:\w+ )?(?:receive|get) (?:an? |the )?(?:\w+ ){0,2}?(?:bug-?fix|fix|patch|update)\w*",
    r"\b(?:upcoming|forthcoming|future|next) (?:\w+ ){0,2}(?:version|release|update|firmware|patch|fix)(?:e?s)?\b|\bforecast release\b|\bunder development\b|\bin development\b",
    r"\bas soon as (?:it|they|the|a)\b[^.;]{0,60}\bavailable\b|\b(?:when|once|until)\b[^.;]{0,60}\b(?:becomes?|(?:is|are) made) available\b|\bwhen (?:the|an?|this|these|it|they)\b[^.;]{0,40}\b(?:is|are) (?:available|released)\b|\buntil (?:\w+ ){1,6}(?:is|are) available\b|\b(?:when|once) (?:made )?(?:available|released)\b|\bnot yet (?:released|available|scheduled)\b",
    r"\b(?:when|once|until|as soon as)\b[^.;]{0,40}? releases (?:the|its|an?|this|these)\b|\bas (?:\w+ ){1,5}(?:is|are|become) (?:released|available)\b|\bupon availability\b|\b(?:once|until) (?:the|a|an)\b[^.;]{0,40}\b(?:is|are|has been|have been) (?:released|delivered|provided|published)\b",
    r"\(pending\)",
)
# The update a text names is itself still to come: "Update to version 3.3.5 ... expected to be released in September".
_NOT_OUT = _any(
    rf"\b(?:{_UPDATE}\b|{_NUMBER})[^.;]{{0,90}}?\b(?:is|are|was|were) (?:currently |also )?(?:expected|scheduled|planned|targeted|not (?:yet |currently )?(?:available|released))\b",
    rf"\b(?:{_UPDATE}\b|{_NUMBER})[^.;]{{0,90}}?\bwill (?:soon |also |then |shortly )?be (?:available|released|provided|published|made available)\b",
    r"\b(?:until|as soon as|once|when) (?:it|they|the|a|an|this|these)\b[^.;]{0,60}\b(?:available|released|delivered)\b|\b(?:when|once) (?:made )?(?:available|released)\b|\bas (?:\w+ ){1,5}(?:is|are|become) (?:released|available)\b|\b(?:yet to be released|upon availability)\b"
    r"|\b(?:when|once|until|as soon as)\b[^.;]{0,40}? releases (?:the|its|an?|this|these)\b",
    r"\((?:planned|pending|expected|scheduled|available (?:in|from)|ETA)\b[^)]*\)",
)
_IN_BRACKETS = re.compile(r"\((?:planned|pending|expected|scheduled|available (?:in|from)|ETA)\b", re.I)
_OUT = re.compile(rf"\b(?:has|have) already (?:released|published|provided|issued)\b[^.;]{{0,30}}?\b{_UPDATE}\b|\bor (?:use |install |apply )?the hot-?fix\b"
                  rf"|\bshould install the updated version immediately\b|{_NUMBER} is (?:reported|confirmed) to (?:fix|address|resolve)\b", re.I)
# "This advisory will be updated as further details and/or software updates become available", a vendor's rule
# for old releases, and CISA's standard sentence that a VPN "should be updated to the most current version available".
_HOUSEKEEPING = re.compile(r"(?:^|(?<=[.;]))[^.;]*?\b(?:" + "|".join((
    r"(?:this|the|our) (?:advisory|document|page|notification|section|bulletin)\b[^.;]*\bwill be (?:updated|revised)|will (?:update|revise) (?:this|the|our) (?:advisory|document|page|notification|section|bulletin)",
    r"does not evaluate or patch|end[- ]of[- ]\w+ polic(?:y|ies)|check regularly for (?:\w+ )?updates",
    r"VPNs?\b[^.;]*\bupdated to the most \w+ version",
)) + r")\b[^.;]*[.;]?", re.I)
# Who cannot update, or has nothing to update to: what follows is for them. "Users not able to upgrade to one of the corrected versions".
_CANNOT = re.compile(
    r"\b(?:not able to|unable to|(?:cannot|can not|can't)(?! be\b)|do not wish to|(?:is|are) not (?:possible|feasible|ready) to)\b[^.;,]{0,40}?\b(?:updat|upgrad|patch|install|appl|implement|migrat)\w*\b[^.;,]*"
    r"|\b(?:cannot|can not|can't) be (?:\w+ )?(?:applied|installed|performed|implemented)\b[^.;,]*|\b(?:if|where|when) (?:the |an? |any )?(?:[\w-]+ ){1,4}(?:cannot|can not|can't) be (?:\w+ )?(?:updated|upgraded|patched)\b[^.;,]*"
    r"|\buntil (?:(?:the|an?|this|these) )?[^.;,]{0,40}?\bcan (?:be (?:applied|installed|performed|made|updated|upgraded|patched)|updat|upgrad|appl|install|patch)\w*\b[^.;,:]*"
    r"|\buntil (?:the|an?|this|these) [^.;,]{0,60}?\b(?:is|are|has been|have been) (?:fixed|resolved|remediated|patched|addressed|corrected|repaired)\b"
    r"|\b(?:do|does) not have an? (?:fix\w*|patch\w*|update\w*)(?: version)?\b|\bwithout (?:a|any) (?:fix|patch|update|fixed version)\b|(?:^|(?<=[.;]))[^.;]*(?<!newer, )(?<!later, )\bif (?:(?:one|it|they) (?:is|are) )?available\b[^.;]*", re.I)
# Rockwell Automation's standard sentence, also where the advisory does not say which versions those are.
_CORRECTED = re.compile(r"\bnot able to (?:upgrade|update) to one of the (?:corrected|fixed) versions\b", re.I)
_PROTOCOL = re.compile(r"\b(SNMP|TLS|SSL|SMB|HTTP|IP|CVSS|USB|NTLM|OAuth|SSH|DNP|WPA|Modbus|OPC)\s?-?v?(?:ersion)?\s?\d(?:\.\d)?\b", re.I)
_NO_WORKAROUND = _any(
    r"^\W*[^.;]{0,80}?\b(?:no|not|none|without)\b[^.;]{0,40}?\b(?:mitigat|workaround|work-around|criteria|practical|recommend)\w*",
    r"^\W*(?:none\b|n/?a\b|not (?:applicable|available)\b|there's no\b)",
    r"^\W*[^.;]{0,60}\b(?:mitigation|workaround)s? for this issue is \w+ ?\w* not available\b|^\W*[^.;]{0,60}\b(?:mitigation|workaround)s? (?:is|are) (?:not|un)\s?(?:\w+ ){0,2}(?:available|known)\b",
    r"\bhas not been able to identify a practical example\b|\bis not aware of a practical\b",
)
_ADVICE_AFTER = re.compile(r"\b(?:other than (?!updat|install|apply|upgrad)|except|apart from (?!apply|updat|install)|besides|although|instead|reduc|avoid|restrict|disabl|limit|block)\w*\b", re.I)
_POINTER = _any(
    r"^\W*for (?:more|additional|further|detailed)\b[^.;]{0,40}\binformation\b|^\W*(?:please )?(?:see|refer to|consult|read)\b|^\W*(?:additional|more|further) (?:information|details)\b",
    r"^\W*(?:please )?contact\b|^\W*users? (?:are|is) (?:encouraged|advised|invited) to contact\b|\bplease refer to .workarounds. section guidance\b",
    # "Users of the affected products are invited to contact Voltronic Power customer support for additional information", and nothing more
    r"^\W*(?:[^.;]{0,60} )?users?\b[^.;]{0,140}? (?:(?:are|is) (?:encouraged|advised|invited|welcome|urged|asked) to|should|can|may) (?:contact|reach out to)\b"
    r"(?![^.;]*\b(?:disconnect|restrict|disabl|block|isolat|limit|avoid|remov|replac|stop|discontinu|protect|reduc|mitigat|workaround|migrat)\w*)(?:[^.;]|(?<=\bCo)\.|(?<=\bLtd)\.|(?<=\bInc)\.|(?<=\bCorp)\.)*\W*$",
    r"^\W*(?:the|this) (?:[\w-]+ ){0,3}advisory is available\b[^.;]*\W*$|^\W*releases are subject to country[- ]specific regulations\b",             # Philips
    # "ZDI has published the PM Designer vulnerability. It is available at:", and nothing more
    r"^(?!.*\b(?:mitigat|workaround|counter-?measure|protect|reduc|patch|update|fix)\w*)\W*[^.;:]{2,60}? (?:has|have) (?:also )?(?:published|released|issued|posted)\b"
    r"[^.;:]{0,90}?\b(?:advisor(?:y|ies)|bulletins?|notifications?|alerts?|notices?|articles?|notes?|information|vulnerability)\b[^.;:]{0,120}[.:;]?\W*(?:(?:it|this|these|they)\b[^.;]{0,90}[.:;]?\W*)?$",
)
# Filed as a workaround and pointing to it: "See the security bulletin for a detailed mitigation procedure", or an article in Red Hat's knowledge base.
_LEADS_TO_ONE = re.compile(r"\b(?:mitigat\w+|workarounds?)\b|\baccess\.redhat\.com/(?:solutions|articles|kb)/\w", re.I)
_URL = re.compile(r"https?://\S+|\S+@\S+\.\w+")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_IN_REFERENCE = re.compile(r"\(\s*CVE-[^()]*\)", re.I)

_ITEM = re.compile(r"(?<=[.;])\s+(?=[A-Z(\[])|\s[•*-]\s+|[•*]\s*")
_ON_CONDITION = re.compile(r"\W*(?:if|when|for|on|in|with|using|users?|customers?|affected)\b", re.I)
_DOES_ELSE = re.compile(r"\b(?:[Cc]hang|[Dd]isabl|[Ee]nabl|supports?\b|supporting\b|featur|functions?\b|[Cc]onfigur(?:e|ing)\b|password|default|allow|requir|[Cc]ontact|refer|affect|vulnerab|restrict)")
# "The following models and versions support access restriction settings: AE-200J Ver.8.03 or later"
_HAS_FEATURE = re.compile(r"\b(?:versions?|models?|firmware|releases?|products?)\b[^.;:]{0,30}?\b(?:supports?|allows?|enables?|offers?)\b", re.I)
_AND_LATER = re.compile(r"(?:\b(?:versions?|releases?|firmware|revision|build|serial n(?:o|umber)|production date)\b[^;]{1,24}?|\d+(?:\.\w+)+\S*(?: \w+| \([^)]{1,30}\))?|\bv\d\w*),? \(?(?:and|or) (?:later|newer|above|higher|greater|up)\b", re.I)
# "NPort 5110 Version 2.7", "Modicon Quantum firmware v3.60": a line of a list under "has released these updates"
_RELEASE_ONLY = re.compile(rf"^(?!.*\b(?:prior|before|earlier|below|if|when|since|default|see|refer|us(?:e|ing))\b)[^;]{{0,110}}?\b(?:firmware|software|version|release|rev|revision|update)s?\b[^;]{{0,30}}?{_NUMBER}\W*$", re.I)
# "| 750-8202 | available |", "| SMARTRTU AXC IG | End of Q3 2023 |", "| AXL F BK S3 | FW >1.40, HW 05 | [Download](#) |"
_ROW = re.compile(r"\|\s*([^|]*?)\s*\|\s*$")
_FROM_VERSION = re.compile(r"\|\W*(?:FW|firmware|version|V)?\s*(?:>=?|≥)\s*v?\d[\w.]*(?:,?\s*HW\s*\d+)?\W*\|", re.I)
_ROW_SAYS = ((re.compile(r"available|released|out|yes|fixed|\w+[ -]update", re.I), "fix"), (re.compile(rf"\W*(?:{_NUMBER}|FW\s?\d+)\W*", re.I), "fix"),
             (re.compile(r"planned|scheduled|in progress|(?:planned |end of |early |mid |late )*(?:Q[1-4]|H[12]|20[2-3]\d)\W*(?:20[2-3]\d)?", re.I), "planned"),
             (re.compile(r"no fix.*|not available|none|EOL|end of life", re.I), "none"), (re.compile(r"(?:see|siehe) (?:the )?(?:mitigation|workaround)s?\W*", re.I), "advice"))


def _listed_release(text: str) -> bool:
    """A release given as an item of its own: "COGE5 Version r1h07_12.esw (and newer)", "Firmware versions "27" or later".
    "If using v17 or later, turn on the log" and "v32 or later: put the switch to Run" are advice for those who have it."""
    for item in _ITEM.split(text):
        *_, last = [None, *_AND_LATER.finditer(item)]
        if last and not _NOT_OUT.search(item):
            *heading, before = item[: last.start()].rsplit(": ", 1)
            rest = re.sub(r"\([^)]*\)", "", item[last.end():])
            if len(rest) < 45 and rest[:1] not in (":", ",") and not _ON_CONDITION.match(before) and not _DOES_ELSE.search(before) and not any(map(_HAS_FEATURE.search, heading)) \
                    and not re.search(r"\b(?:can|should|must|enabl|disabl|us(?:e|ing))\w*\b", rest, re.I):
                return True
    return False


# "Version 7.2.5.7 fixes all vulnerabilities above except CVE-2021-37160"
_BUT_NOT = re.compile(r"\b(?:except(?:ing)?(?: for)?|other than|apart from|excluding|but not)\s+(CVE-\d{4}-\d{4,}(?:(?:[\s,&]|and|or)+CVE-\d{4}-\d{4,})*)", re.I)


_IN_A_COMMAND = re.compile(r"\bgrep\s+(?:-\w+\s+)*['\"]?CVE-\d{4}-\d{4,}", re.I)


def _about(text: str, cve: str) -> str:
    """The part of a text about one CVE, when it answers for several: "A is fixed in 1.7.3. For B no fix is planned."."""
    text = _IN_A_COMMAND.sub("grep", text)
    sentences = re.split(r"(?<=[.;])\s+(?=[A-Z*(])|\s[*•]\s|\s-\s(?=CVE-)|\n\s*(?=[|\\])", text)
    named = []
    for n, s in enumerate(sentences):
        apart = _BUT_NOT.search(s)
        if apart:
            rest = s[: apart.start()] + s[apart.end():]
            excepted = cve in _CVE.findall(apart[1].upper())
            sentences[n], text = (f"There is no fix for {cve}." if _FIX.search(rest) else f"{cve} is an exception.") if excepted else rest, ""
        named.append({c.upper() for c in _CVE.findall(sentences[n])})
    if text and not any(cves and cve not in cves for cves in named):
        return text
    for n, (s, before) in enumerate(zip(sentences[1:], sentences), 1):       # the list that a sentence about another CVE introduces
        if not named[n] and named[n - 1] and cve not in named[n - 1] and "the following" in before and _listed_release(s):
            named[n] = named[n - 1]
    mine = [s for s, cves in zip(sentences, named) if cve in cves] or [s for s, cves in zip(sentences, named) if not cves]
    return "\n".join(mine)


@lru_cache(maxsize=None)
def remedy(category: str, text: str, cve: str = "", *, trusted: bool = True, whole: bool = True) -> str:
    """What one remediation offers for a CVE. `trusted` is False for a publisher that files every kind of advice
    under vendor_fix, and updates under mitigation. `whole` is False for a part of a vendor's text about several products."""
    if category == "no_fix_planned":
        return "never"
    told, link = category == "vendor_fix" and trusted, (text or "").strip()
    if told and cve and (says := left_out(text or "", cve)):
        return says
    if told and whole and (not link or _ERRATUM.search(link)):      # nothing is said against the vendor's own category; Red Hat's errata come out with the packages
        return "fix"
    trusted = trusted and whole
    corrected = not trusted and _CORRECTED.search(text or "")
    text = _about(text or "", cve) if cve else text or ""
    unfixed = _OPEN_FLAW.search(text)
    leads = _LEADS_TO_ONE.search(text or (link if _POINTER.search(link) else ""))            # 'Please refer to the "Mitigation" section of CVE-2018-16509'
    text = " ".join(_HOUSEKEEPING.sub(" ", _PROTOCOL.sub(r"\1", _URL.sub(" ", _IN_REFERENCE.sub(" ", text)))).split())
    if category == "workaround":
        if _NO_WORKAROUND.search(text) and not _ADVICE_AFTER.search(text):
            return ""
        return "" if not leads and (not text or _POINTER.search(text)) else "advice"
    text = " ".join(_CANNOT.sub(" ", text).split())
    if _TAKEN_OUT.search(text) and (told or not trusted):
        rest = " ".join(_TAKEN_OUT.sub(" ", text).split())
        return "fix" if rest and _FIX.search(rest) else "advice"
    main, *aside = re.split(r"\bNOTE\b\s*[-:]", text, maxsplit=1)
    if aside and _FIX.search(main) and category == "vendor_fix":        # "Fixed in 26.6. NOTE - support for the older system is expected later"
        text = main
    row = None if trusted else _ROW.search(text)
    if row and category in ("vendor_fix", "mitigation"):
        return next((says for cell, says in _ROW_SAYS if cell.fullmatch(row[1])), "fix" if _FROM_VERSION.search(text) or told and _TOLD.search(row[1]) else "")
    never, none = _NEVER.search(text), _NONE.search(text)
    said = _NONE.sub(lambda m: "\0" * len(m.group()), _NEVER.sub(lambda m: "\0" * len(m.group()), text))            # "has not released a patch" releases none
    planned = _PLANNED.search(said)
    if category == "none_available":
        return "never" if never and not planned else "planned" if planned else "none"
    if category == "mitigation" and not never and _NO_WORKAROUND.search(text):
        return "" if not text or _POINTER.search(text) or _NO_WORKAROUND.search(text) and not _ADVICE_AFTER.search(text) else "advice"
    if category not in ("vendor_fix", "mitigation"):
        return ""
    if unfixed or _BARRED.search(text):
        return "none"
    if _FOR_MOST.search(text) and not planned:
        return "unclear"
    if _STILL_OPEN.search(text):                          # "has produced version 1.8.69; however, exploits are still successful against it"
        return "planned" if planned else "none"
    fix = None
    if category == "vendor_fix" or not trusted:
        fix = _FIX.search(said) or (None if _POINTER.search(text) else _WHERE.search(said))
    if never:                       # a list for several products can name a fix for some and none for others
        return ("fix" if trusted else "none") if fix and fix.start() < never.start() else "never"
    if none and not fix:
        return "never" if _ENDED.search(text) else "planned" if planned else "none"
    if planned and not (fix and (_OUT.search(text) or fix.start() < planned.start() and not _NOT_OUT.search(text) and "upcoming" not in fix.group())):
        return "fix" if _IN_BRACKETS.search(text) and _listed_release(text) else "planned"       # "9.3.1 (expected in May) - 9.2.6 and above"
    if fix or category == "vendor_fix" and len(text) < 160 and re.search(rf"{_NUMBER}\W*$", text, re.I) \
            or not trusted and (_RELEASE_ONLY.search(text) or _listed_release(text)):
        return "fix"
    if _ENDED.search(text):
        return "never"
    if told and (_TOLD.search(said) or whole and _ONLY_A_LINK.fullmatch(link) and _DOWNLOAD.search(link)):
        return "fix"
    if told and whole:                                    # filed as a fix, and it names none
        rest = "" if _ONLY_A_LINK.fullmatch(link) else _ELSEWHERE.sub(" ", text)
        return "clear" if _UNAFFECTED.match(text) else "advice" if _CHECKS_A_FILE.search(text) or len(rest.split()) > 2 and not _SPEAKS_OF_UPDATES.search(rest) else "unclear"
    if corrected:
        return "unclear"
    return "" if _POINTER.search(text) or len(text.split()) < 4 else "advice"      # a pointer, or a product's name left on its own


# "Remediation is planned for future versions. In the meantime, ensure the following mitigations are in place"
_MEANWHILE = re.compile(r"\b(?:in the meantime|meanwhile|until (?:then|an?|the|it|this|these|such|remediation|fix(?:es)?|patch(?:es)?|updates?)\b|(?:following|these|below|apply|implement)\b[^.;]{0,30}\b(?:mitigation|measure|step|workaround|recommendation)s?|protective measures?|to (?:reduce|mitigate|minimi[sz]e) (?:the|any|this) (?:\w+ )?(?:risk|likelihood|exposure))\b", re.I)
_UNPATCHABLE = re.compile(r"\b(?:vulnerability|issue|flaw) cannot be (?:mitigated|fixed|remediated|addressed) (?:with|by|through) an? (?:patch|update)\b", re.I)
# CISA republishes some vendors' own CSAF files. In those the vendor chose the categories and the products.
_REPUBLISHED = re.compile(r"\b(?:republication|conver(?:sion|ted))\b[^.]*\bCSAF\b|\bverbatim republication\b", re.I)


def republished(doc: dict) -> bool:
    return any(_REPUBLISHED.search(str(n.get("text") or "")) for n in (doc.get("document") or {}).get("notes") or [])


@lru_cache(maxsize=None)
def _found(category: str, text: str, cve: str, trusted: bool, whole: bool = True) -> frozenset[str]:
    offer = remedy(category, text, cve if "CVE-" in text else "", trusted=trusted, whole=whole)
    return frozenset({offer, "advice"} if offer in ("planned", "never", "none") and _MEANWHILE.search(text) else {offer})


REFUSAL = {"never", "none"}
NO_FIX = REFUSAL | {"planned"}
VERDICTS = NO_FIX | {"fix"}
# How closely a text means a product: it is filed under some of the products, it names the product, its category says "no fix", it names the CVE.
GROUPED, NAMED, BY_CATEGORY, BY_CVE = 1, 2, 3, 6


def _told_apart(products: Products, part: Part, category: str, cve: str, trusted: bool) -> list[Part]:
    """The halves of a sentence that offers one thing to some products and another to others."""
    if part.names and len(part.names) > 1 and not part.others and not part.away:
        halves = products.clauses(part)
        found = [_found(category, half.text, cve, trusted, False) & VERDICTS for half in halves]
        if len(halves) > 1 and all(found) and found[0] != found[1]:
            return halves
    return [part]


def _by_product(out: dict[str, set[str]], entries: list[tuple[str, str, list[str]]], vuln: dict, products: Products, cve: str, loose: bool) -> None:
    """What an advisory with one text for several products, or one text for several CVEs, offers each product.
    What is said about a CVE or a product by name counts before what is said about all of them."""
    status = vuln.get("product_status") or {}
    affected = {pid for k in ("known_affected", "first_affected", "last_affected", "under_investigation") for pid in status.get(k) or []}
    released = {products.name.get(pid) for k in ("fixed", "first_fixed", "recommended") for pid in status.get(k) or []}
    said: dict[str, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))         # product_id -> how closely it is meant -> what is offered
    promised, granted, left = set(), set(), set()                                        # products with an update announced, or out, by name; those whose users are told to move on, or what to do instead
    beside: set[str] = set()                                                             # products that share a text with one that has a fix by name
    others = []
    blocks: list[tuple[list[str], list[tuple[str, str]]]] = []
    for category, text, pids in entries:                    # a coordinator's entries are the sentences of one text
        if not (loose and blocks and set(blocks[-1][0]) == set(pids)):
            blocks.append((pids, []))
        blocks[-1][1].append((category, _about(text, cve) if "CVE-" in text else text))
    for pids, texts in blocks:
        filed = (loose and set(pids) < affected) * GROUPED                               # under some of the products only
        mine = {products.name.get(pid) for pid in pids}
        if not loose and len(mine) == 1:                                                 # the vendor wrote it for one product
            for category, text in texts:
                for pid in pids:
                    said[pid][NAMED] |= _found(category, text, cve, True)
            continue
        by_sentence = len(products.names) > 1 or any("CVE-" in text for _, text in texts)
        parts = products.parts([text for _, text in texts]) if by_sentence else [Part(None, text, n) for n, (_, text) in enumerate(texts)]
        for part in [x for part in parts for x in _told_apart(products, part, texts[part.at][0], cve, not loose)]:
            category = texts[part.at][0]
            if part.names and not loose and not part.names & mine:                       # "the same fix as for the MSC800", filed under others
                part = part._replace(names=None)
            found = _found(category, part.text, cve, not loose, False)
            if "fix" in found and (rest := products.staying(part.text)) != " ".join(part.text.split()) and "fix" not in _found(category, rest, cve, not loose, False):
                found = frozenset({"never" if _ENDED.search(part.text) else "advice"})   # "A is phased out, upgrade to B 2.5"
            if "fix" in found and _STILL_OPEN.search(texts[part.at][1]):                 # "The fix closes one way in. Exploitation via the others remains possible."
                found = frozenset({"none"})
            if part.names is None and found & REFUSAL and products.stranger(part.text):
                continue
            if part.away:                                                                # "Migrate to B" fixes nothing in A
                found = frozenset("advice" if offer == "fix" else offer for offer in found)
                left.update(pid for pid in pids if products.name.get(pid) in part.names)
            closer = (cve in part.text.upper()) * BY_CVE + (loose and category in ("no_fix_planned", "none_available")) * BY_CATEGORY
            if part.others:
                others.append((pids, part.names or products.names, found, closer))
                continue
            if part.names is not None and "fix" in found:
                beside.update(pids)
            for pid in pids:
                if part.names is None:
                    said[pid][filed + closer] |= found
                elif products.name.get(pid) in part.names:
                    said[pid][NAMED + closer] |= found
                    if part.direct:
                        (promised if "planned" in found else granted if "fix" in found else left if "advice" in found and not loose else set()).add(pid)
    settled = {products.name.get(pid) for pid, by in said.items() if any(level and found & VERDICTS for level, found in by.items())}
    for pids, names, found, closer in others:
        for pid in pids:
            if products.name.get(pid) in names - settled:
                said[pid][NAMED + closer] |= found
    fixed = {products.name.get(pid) for pid, by in said.items() if any(level and "fix" in found for level, found in by.items())}
    by_category = {pid for category, _, pids in entries if category == "vendor_fix" for pid in pids} if not loose else set()
    for pid in {pid for *_, pids in entries for pid in pids}:
        name, by = products.name.get(pid), said[pid]
        out[pid] |= {offer for found in by.values() for offer in found if offer in ("advice", "")}
        level = max((level for level, found in by.items() if found & VERDICTS), default=0)
        found = by[level] & VERDICTS
        if level:
            out[pid] |= found - {"fix"} if pid in promised - granted and not found & REFUSAL else found
        elif name in released:
            out[pid].add("fix")
        elif "fix" in found and found & REFUSAL and len(products.names) > 1:             # for some of them, it does not say which: but the file's own list may
            out[pid] |= found & REFUSAL if released else {"unclear"}
        elif "fix" in found:
            out[pid].add("unclear" if fixed and (loose or found & NO_FIX) or loose and products.vendors > 1 else "fix")
        elif found:
            out[pid] |= found
        elif (pid in by_category or loose and pid in beside) and pid not in left:
            out[pid].add("fix" if loose and not (fixed or settled) else "unclear")
        elif any("unclear" in found for found in by.values()):
            out[pid].add("unclear")


_OPEN_ROW = re.compile("|".join(rf"\|\s*(?:{cell.pattern})\s*\|[ \t]*$" for cell, says in _ROW_SAYS if says != "fix"), re.I | re.M)
_MOVE_ON = re.compile(r"\bmigrat\w* from\b", re.I)


def _divides(category: str, text: str, cve: str) -> bool:
    """Whether a vendor's text about several products may offer them different things."""
    return bool(_found(category, text, cve, True) & NO_FIX or any(p.search(text) for p in (_NEVER, _NONE, _PLANNED, _OPEN_ROW, _MOVE_ON)))


# "fixes the reported vulnerabilities, except for CVE-2019-18340", "This does not include countermeasures for CVE-2020-26146", "partially
# remediates CVE-2023-30562", "For CVE-2021-40341, CVE-2021-40342, UNEM R16A has partial remediation", "CVE-2020-35567: None"
_LISTED = r"((?:CVE-\d{4}-\d{4,}(?:\s*(?:,|/|&|\band\b|\bor\b)\s*)*)+)"
_MENDED = r"(?:remed|fix|address|mitigat|correct|resol|patch)\w*"
_LEFT_OUT = _any(
    rf"\b(?:except(?: for)?|excluding|apart from|with the exception of|other than)\s+{_LISTED}",
    rf"\bpartial(?:ly)?\s+(?:\w+\s+){{0,2}}?{_MENDED}\s+(?:(?:for|of|against)\s+)?{_LISTED}",
    rf"\bfor {_LISTED}[^.;]{{0,60}}?\bpartial(?:ly)?\s+(?:\w+\s+){{0,2}}?{_MENDED}",
    rf"\b(?:do|does|did|is|are|was|were|has|have|will) not\s+(?:\w+\s+){{0,2}}?(?:includ|contain|cover|address|fix|resol|remediat|correct|mitigat|patch)\w*\s+(?:[\w-]+\s+){{0,5}}?{_LISTED}",
    rf"{_LISTED}\)?:?\s*(?:none\b|wird [^.;]*?\bnicht behoben|(?:is|are|was|were) (?:only partially|not (?:yet |currently |completely |fully )?){_MENDED}|(?:cannot|can not|will not) be {_MENDED}"
    r"|(?:remains?|(?:is|are) still) (?:open|unfixed|unpatched|exploitable))",
)
_FOR_GOOD = re.compile(r"\b(?:cannot|can not|will not) be\b", re.I)


def left_out(text: str, cve: str) -> str:
    """"never" or "none" where a text says that the update it names doesn't fix this CVE, or only in part; else ""."""
    said = [m.group() for m in _LEFT_OUT.finditer(text) if cve in " ".join(filter(None, m.groups())).upper()] if cve in text.upper() else ()
    return "never" if any(_FOR_GOOD.search(x) for x in said) else "none" if said else ""


BY_HAND = "x_offers"          # where sources.csaf.correct leaves what a person read in a text, and cisco.py what a table says: [(a pattern for product names, what they are offered), ...]


def offers(vuln: dict, groups: dict[str, list[str]], products: Products | None = None, *, loose: bool = False) -> dict[str, set[str]]:
    """product_id -> what its remediations offer, in the words of `remedy`.

    With `products`, a text is read part by part and a product gets what is said about it. `loose` is for a publisher
    that files every kind of text under any category and under all products of the advisory (CISA)."""
    cve = str(vuln.get("cve") or "").upper()
    entries = [(str(r.get("category") or ""), str(r.get("details") or ""), [*(r.get("product_ids") or []), *(p for g in r.get("group_ids") or [] for p in groups.get(g, []))])
               for r in vuln.get("remediations") or []]
    out: dict[str, set[str]] = defaultdict(set)
    if products is None or not loose and (len(products.names) < 2 or not any(_divides(c, t, cve) for c, t, _ in entries if c == "vendor_fix")):
        for category, text, pids in entries:
            for pid in pids:
                out[pid] |= _found(category, text, cve, not loose)
    else:
        _by_product(out, entries, vuln, products, cve, loose)
    for _, text, pids in entries if loose else ():             # what outweighs a release that is named elsewhere
        if _UNPATCHABLE.search(text):
            barred = set(out)
        elif m := _BARRED.search(_about(text, cve) if "CVE-" in text else text):
            sentence = m.string[m.string.rfind(".", 0, m.start()) + 1: m.end()]
            named = products.named(sentence)[0]
            barred = {pid for pid in pids if not named or products.name.get(pid) in named}
        else:
            continue
        for pid in barred:
            out[pid] = out[pid] - {"fix", "unclear"} | {"none"}
    for _, text, pids in entries:
        if (says := left_out(text, cve)) and (loose or says == "never"):        # a vendor's own entry about a first, partial fix leaves the next one alone
            for pid in pids:
                out[pid] = out[pid] - {"fix", "unclear"} | {says}
    for pattern, said in vuln.get(BY_HAND) or ():
        out.update((pid, set(said)) for pid, name in products.name.items() if re.fullmatch(pattern, name))
    return out


# ---------------------------------------------------------------- texts that name flaws by their kind

_KINDS = re.compile(r"\bremediat\w*\s+(CWE-\d+(?:(?:,? and|,)?\s+CWE-\d+)*)", re.I)


def by_weakness(doc: dict) -> dict:
    """An advisory without the texts that are about other flaws, where it names them by CWE number: Philips files "Version
    12.2.1.5 for Vue Motion remediates CWE-324" under all 16 CVEs."""
    vulns = doc.get("vulnerabilities") or []
    kinds = lambda r: {k.upper() for of_text in _KINDS.findall(str(r.get("details") or "")) for k in re.findall(r"CWE-\d+", of_text, re.I)}
    own = [str((v.get("cwe") or {}).get("id") or "") for v in vulns]
    if not {k for v in vulns for r in v.get("remediations") or [] for k in kinds(r)} & set(own):
        return doc
    return {**doc, "vulnerabilities": [{**v, "remediations": [r for r in v.get("remediations") or [] if not kinds(r) or kind in kinds(r)]} for v, kind in zip(vulns, own)]}


# ---------------------------------------------------------------- a "fixed" release that is still affected, or still to come

_AFFECTED = ("known_affected", "first_affected", "last_affected")
RELEASED = ("fixed", "first_fixed", "recommended")
_REFUSED = {"none_available", "no_fix_planned"}
_FROM, _UP_TO = re.compile(r">=\s*v?(\d[\w.]*)", re.I), re.compile(r"<(?!=)\s*v?(\d[\w.]*)", re.I)


def _pids(vuln: dict, kinds: Iterable[str]) -> list[str]:
    status = vuln.get("product_status") or {}
    return list(dict.fromkeys(pid for k in kinds for pid in status.get(k) or []))


def overruled(doc: dict, names: dict[str, dict], groups: dict[str, list[str]]) -> dict:
    """An advisory without the releases that it lists as "fixed" or "recommended", and that are no fix by its own word.

    CODESYS lists 4.24.0.0 as fixed, and files "The release of this version is planned for December 2026" under
    none_available. Mettler-Toledo recommends LabX 21.4.25, and lists the same release as affected."""
    of = lambda pid: (names[pid].get("vendor"), names[pid].get("product")) if pid in names else (None, pid)
    vulns = []
    for vuln in doc.get("vulnerabilities") or []:
        remediations = [{**r, "product_ids": [*(r.get("product_ids") or []), *(p for g in r.get("group_ids") or [] for p in groups.get(g, []))], "group_ids": []} for r in vuln.get("remediations") or []]
        told, affected, released = defaultdict(set), _pids(vuln, _AFFECTED), _pids(vuln, RELEASED)
        for r in remediations:
            for pid in r["product_ids"]:
                told[of(pid)].add(r.get("category"))
        refused = {product for product, categories in told.items() if categories & _REFUSED and "vendor_fix" not in categories}
        open_ = {(of(pid), (names.get(pid) or {}).get("version")) for pid in affected}
        advised = set((vuln.get("product_status") or {}).get("recommended") or [])
        gone = {pid for pid in released if of(pid) in refused or pid in advised and (pid in affected or (of(pid), (names.get(pid) or {}).get("version")) in open_)}
        if gone:
            waiting = {product: [pid for pid in affected if of(pid) == product] for product in map(of, gone)}
            for r in remediations:                         # what is filed under the release alone is for those who wait for it
                if r.get("category") in _REFUSED and set(r["product_ids"]) <= gone - set(affected):
                    r["product_ids"] = [pid for product in dict.fromkeys(map(of, r["product_ids"])) for pid in waiting[product]]
            status = {k: [pid for pid in pids or [] if k not in RELEASED or pid not in gone] for k, pids in vuln["product_status"].items()}
            vuln = {**vuln, "product_status": status, "remediations": remediations}
        vulns.append(vuln)
    return {**doc, "vulnerabilities": vulns}


def superseded(vuln: dict, offered: dict[str, set[str]], names: dict[str, dict]) -> dict[str, set[str]]:
    """What the remediations offer, where the version to update to has the same flaw, and no update: "<V1.5.0: Update to
    V1.5.0", and next to it ">=V1.5.0: Currently no fix is planned"."""
    ranges = {}                                            # product ID -> (product, first version, first version behind it)
    for pid in _pids(vuln, _AFFECTED):
        if pid in names and not names[pid].get("versions"):
            label = str(names[pid].get("version") or "").replace("_", " ")
            first, end = _FROM.search(label), _UP_TO.search(label)
            ranges[pid] = ((names[pid].get("vendor"), names[pid].get("product")), first and first[1].lower(), end and end[1].lower())
    begins = {(product, first): pid for pid, (product, first, _) in ranges.items() if first}
    out = dict(offered)
    for pid, (product, _, end) in ranges.items():
        passed = {pid}
        while end and (follows := begins.get((product, end))) and follows not in passed:
            passed.add(follows)
            end = ranges[follows][2]
        if len(passed) > 1 and not end and "fix" in offered.get(pid, ()) and offered.get(follows) and "fix" not in offered[follows]:
            out[pid] = offered[follows]
    return out


# "2.5.8.14 and above (ETA: First half of January 2027)", "AC 800M 6.1.1-3 is planned for Q2 2027"
_LATER = re.compile(r"\bv?(?P<release>\d+(?:\.\w+)+(?:-\d+)?)(?: (?:and|or) (?:above|later|newer|higher))?\s*"
                    r"(?:\((?:ETA|planned|expected|scheduled|available (?:in|from|on))\b[:\s]*(?P<when>[^)]*)\)"
                    r"|(?:is|are) (?:currently )?(?:planned|scheduled|expected|targeted)(?: to be \w+)? (?:for|in|by|to|on)\s+(?P<then>[^.;,)]{3,40}))", re.I)
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_PERIOD = re.compile(r"\bQ(?P<q>[1-4])\b|\b(?P<nth>first|second|third|fourth) quarter\b|\bH(?P<h>[12])\b|\b(?P<m>" + "|".join(_MONTHS) + r")[a-z]*\b", re.I)
LATE = 6                              # months that an announced day must lie back before it counts as kept, where the file was not revised since


def over_by(when: str, written: str) -> str:
    """The last day of a period such as "Q2 2027" or "First half of January 2027", or "" when it is long past, or names none."""
    period = _PERIOD.search(when)
    month = 12 if not period else int(period["q"]) * 3 if period["q"] else int(period["h"]) * 6 if period["h"] \
        else _MONTHS.index(period["m"].lower()[:3]) + 1 if period["m"] else ("first", "second", "third", "fourth").index(period["nth"].lower()) * 3 + 3
    year = re.search(r"\b20\d\d\b", when)
    return f"{year[0]}-{month:02}-31" if year else f"{int(written[:4]) + 1}-{written[5:7]}-31" if written else ""      # "ETA: TBD" holds for a year


def kept(due: str, today: str) -> str:
    """Whether an announced update is out by now: "planned" before its day, "unclear" for some months after it, then "fix"."""
    months = lambda day: int(day[:4]) * 12 + int(day[5:7])
    return "planned" if due >= today else "unclear" if due and months(today) - months(due) <= LATE else "fix"


def postponed(doc: dict, names: dict[str, dict], today: str = "") -> tuple[dict, dict[str, dict]]:
    """An advisory whose "fixed" list names releases that its own text only announces, with that put right.

    HPE lists "ALE 5.2.1" as fixed and writes "5.2.1 and above (ETA: TBD)". Such a release keeps its place beside others
    that are out, with the day; a product without any has a fix that is announced."""
    today = today or date.today().isoformat()
    doc = by_weakness(doc)
    document = doc.get("document") or {}
    written = str((document.get("tracking") or {}).get("current_release_date") or "")
    vulns, given = [], names
    for vuln in doc.get("vulnerabilities") or []:
        coming = {m["release"]: " ".join((m["when"] or m["then"] or "").split()) for r in vuln.get("remediations") or [] for m in _LATER.finditer(str(r.get("details") or ""))}
        coming = {release: when for release, when in coming.items() if kept(over_by(when, written), today) != "fix"}
        label = lambda pid: str((given.get(pid) or {}).get("version") or "")
        later = {pid: (release, when) for pid in _pids(vuln, RELEASED) for release, when in coming.items()
                 if re.search(rf"(?<![\w.]){re.escape(release)}(?![\w-]|\.\w)", label(pid))}
        if later:
            product = {pid: (info.get("vendor"), info.get("product")) for pid, info in names.items()}
            out = {product.get(pid) for pid in _pids(vuln, RELEASED) if pid not in later}
            names = names | {pid: {**names[pid], "version": f"{label(pid)} (announced{', ' + when if when else ''})", "versions": []} for pid, (_, when) in later.items()}
            none_yet = {product[pid]: (f"A fix is planned: {release} ({when})", kept(over_by(when, written), today)) for pid, (release, when) in later.items() if product[pid] not in out}
            waiting = {pid: none_yet[product[pid]][0] for pid in _pids(vuln, _AFFECTED) if product.get(pid) in none_yet}
            vuln = {**vuln, "product_status": {k: [pid for pid in pids or [] if not (pid in later and product[pid] in none_yet)] for k, pids in (vuln.get("product_status") or {}).items()},
                    "remediations": [*({**r, "product_ids": [pid for pid in r.get("product_ids") or [] if pid not in waiting]} if r.get("category") == "vendor_fix" else r for r in vuln.get("remediations") or []),
                                     *({"category": "none_available", "details": text, "product_ids": [pid]} for pid, text in waiting.items())],
                    BY_HAND: [(re.escape(name), frozenset({"unclear"})) for (_, name), (_, state) in none_yet.items() if state == "unclear"] + list(vuln.get(BY_HAND) or ())}
        vulns.append(vuln)
    return {**doc, "vulnerabilities": vulns}, names
