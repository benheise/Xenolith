# Presentations

Two decks carry the same evidence for two audiences.

| Deck | For | Files |
|---|---|---|
| **Are We Affected? Answer on Day One** (practitioner edition, v1.0, 14 slides, about 20 minutes) | Analysts, engineers and vulnerability management leads: what to do this week, the objections they will hear at work, and one slide to take to a manager | [`xenolith-practitioner.pptx`](xenolith-practitioner.pptx) · [`xenolith-practitioner.pdf`](xenolith-practitioner.pdf) |
| **Do You Know What's Inside?** (v2.0, 22 slides, about 40 minutes) | Vendors, buyers, regulators and security leaders: the history, the rules, who publishes and the policy asks | [`xenolith-sbom-transparency.pptx`](xenolith-sbom-transparency.pptx) · [`xenolith-sbom-transparency.pdf`](xenolith-sbom-transparency.pdf) |

The rest of this page describes the full deck.

| | |
|---|---|
| **Title** | Do You Know What's Inside? Why software transparency has to become the industry default, and an open census that starts now |
| **Author** | Ben Heise |
| **Version** | 2.0, 1 December 2026 |
| **Classification** | Public (TLP:CLEAR) |
| **Files** | [`xenolith-sbom-transparency.pptx`](xenolith-sbom-transparency.pptx) (editable, with speaker notes) · [`xenolith-sbom-transparency.pdf`](xenolith-sbom-transparency.pdf) (tagged PDF for reading and printing) |
| **Length** | 22 slides: about 40 minutes of talk, then questions |

A conference talk on why software transparency matters. It covers:

- the incidents that got us here (Heartbleed, Equifax, SolarWinds, Log4Shell, libwebp and xz utils);
- what an inventory would and would not have changed in each of them;
- how SBOM rules differ between sectors and why none requires publication;
- why a vendor's paperwork is hard to check against what actually ships;
- the companies that already publish SBOMs, VEX and CSAF advisories;
- six fair objections (attacker roadmap, quality, SolarWinds, IP, low use, presence is not exposure) and straight answers;
- two weeks of Java4Shell statements as the census recorded them;
- what Xenolith does about it, and a call to action for vendors, buyers and regulators.

Every figure is cited on its slide. The full source list is on slides 20 and 21, and the document control and notices are on slide 22. The figures about Xenolith's own scans come from [the scanner's design doc](https://github.com/benheise/xenolith-scanner/blob/main/docs/design.md#real-artifact-proofs-november-2026).

## Changing the deck

Edit the `.pptx` in PowerPoint. The deck uses a theme with named layouts and placeholders, so its colours and fonts can be changed in one place. After an edit:

1. Export a new PDF.
2. Raise the version on the title slide, in the footer and in the version history on slide 20.
3. Update this table.

Facts in the deck are current as of the version date.

## Version 2.0 (1 December 2026)

A red-team pass narrowed the claims and added the objections. The deck no longer says transparency is a competitive edge or that one root cause explains all six incidents: it says transparency shortens the response, does not prevent a supply-chain compromise, and only works when the record is accurate and used. It adds CISA's 2026 minimum elements, the EU CRA reporting duty now in force, BOD 26-04, ENISA's 2026 adoption survey, and the limits of the scanner's own test corpus.
