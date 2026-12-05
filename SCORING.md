# The Xenolith threat score

Every flaw on the watchlist gets one score from 0 to 100. A higher score means the flaw deserves
attention sooner. The Threats tab lists the 15 highest scores among flaws with a development in the
last 90 days.

The method is one file, [`xenolith/scoring.py`](xenolith/scoring.py). The site's
["How the score works"](https://benheise.github.io/Xenolith/#score) page prints its numbers from
that file's output, so this document, the page and the code describe the same thing. If you change
a weight, change it in `scoring.py`, update the tables here, and bump `VERSION`.

Method version: 1.2

## The four parts

| Part | Question | Points |
| --- | --- | --- |
| Exploitation | Is it being used in attacks, or likely to be? | 40 |
| Recency | How new is the latest development? | 25 |
| Reach | How many products carry it, and how many have no fix? | 20 |
| Severity | How bad is it if it lands, and how easily? | 15 |
| **Total** | | **100** |

| Band | Score |
| --- | --- |
| Critical | 75 to 100 |
| High | 55 to 74 |
| Medium | 35 to 54 |
| Low | 0 to 34 |

## Exploitation (40)

**In CISA KEV.** 35 points, because exploitation is confirmed. 5 more if the catalog marks the flaw
as used in ransomware attacks.

**Not in CISA KEV.** There is no confirmation, so the score uses a likelihood from 0 to 1 and
multiplies it by 28. An estimate never earns as much as a confirmed listing. The likelihood is the
highest of three numbers:

1. **A sourced report in the census.** It sets a floor:

   | Report | Likelihood floor | Points |
   | --- | --- | --- |
   | A vendor or responder reports attacks | 0.95 | 26.6 |
   | Exploit attempts seen | 0.80 | 22.4 |
   | Working exploit shown, no login needed | 0.60 | 16.8 |
   | Working exploit shown, login needed | 0.40 | 11.2 |

2. **EPSS.** FIRST.org's forecast of the chance of exploitation in the next 30 days.
3. **LEV.** An estimate of the chance the flaw has already been exploited (below).

One more case: a flaw outside KEV that CISA's own assessment marks as actively exploited, or that
an EU source puts on ENISA's exploited-vulnerabilities list, gets a likelihood of 1.0 (28 points).

## LEV, for flaws not in KEV

LEV (Likely Exploited Vulnerabilities) is a metric NIST proposed in
[CSWP 41](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.41.pdf) (May 2025). EPSS looks forward
30 days. LEV chains a flaw's EPSS history together to estimate the chance it has been exploited at
any point since it was first scored:

    LEV = 1 − Π (1 − EPSS(dᵢ) × weight(dᵢ))

- `dᵢ` are the first days of consecutive 30-day windows, starting the day the CVE first had an
  EPSS score and ending today.
- `weight` is 1 for a full window and days ÷ 30 for the last, unfinished one.
- A day with no published score is skipped.

This is the 30-day form in section 4.1 of the paper. `scoring.lev()` reproduces NIST's worked
example for CVE-2023-1730 (0.70 on 12 December 2024) to five decimal places; the test suite checks
it on every change.

**Read LEV as a ranking aid, not a finding.**

- It can only rise. An old flaw with a modest EPSS score drifts toward 100% whether or not anyone
  attacked it. Most pre-2024 watchlist CVEs outside KEV already sit above 95%.
- A change of EPSS model (March 2025, June 2026) re-scores history going forward and moves LEV.
- NIST has published no official LEV data or code, and no peer-reviewed study has validated it.

That is why a LEV-based score is capped at 28 points, below a KEV listing, and why every score
names the number that set its exploitation points.

## Recency (25)

The clock starts at the newest dated development:

- the day the flaw was added to CISA KEV
- the newest exploitation report in the census
- the day the CVE was published
- for a flaw not in KEV, the newest day in the last 30 on which its EPSS score rose by 10 points or more

| Age of the newest development | Points |
| --- | --- |
| 14 days or less | 25 |
| 14 to 60 days | falls in a straight line from 25 to 0 |
| More than 60 days | 0 |

This is how a flaw ages off the top 15: it loses recency points until newer flaws pass it. In a
quiet fortnight, flaws from earlier in the quarter fill the remaining places.

**The 90-day limit.** A flaw whose newest development is more than 90 days old leaves the Threats
list whatever its score, so Log4Shell does not sit beside this month's flaws. It keeps its score,
moves to "Next in line", and returns if something new happens, such as a KEV listing or a fresh
exploitation report. If fewer than 15 flaws qualify, the list is shorter. The limit is `LIST_DAYS`
in `scoring.py`.

## Reach (20)

Reach counts products in the census, so it measures how much of an enterprise estate could carry
the flaw.

- **Products with a vendor statement about the flaw:** up to 12 points, all of them at 1,000 products.
- **Products with no fix stated** (affected, or workaround only): up to 8 points, all of them at 100 products.

Both use a logarithmic scale: points = maximum × log(1 + products) ÷ log(1 + the full-marks number).

## Severity (15)

Severity combines CVSS with two answers CISA publishes for each CVE it assesses (the SSVC decision
points in its Vulnrichment programme). They are the same two answers that set federal deadlines
under BOD 26-04.

| Input | Points |
| --- | --- |
| CVSS base score ÷ 10 × 9 | up to 9 |
| CISA says an adversary can automate exploitation | 3 |
| CISA says exploitation gives total control | 3 |

When CISA has not assessed the CVE, severity is CVSS ÷ 10 × 15, so a missing assessment neither
helps nor hurts. A record with no CVSS score counts as CVSS 5.0.

## What is shown but not scored

- **CISA's Exploitation answer** (none, public proof of concept, active). KEV is the stronger
  signal and already earns the points; the answer is a point-in-time judgement that can go stale.
  The card says so when it disagrees with KEV.
- **BOD 26-04 deadlines.** `xenolith/bod.py` holds the directive's 16-row table. The census cannot
  know whether a reader's asset is internet-facing, so each card shows both deadlines. No default
  is applied when CISA has not assessed the CVE.
- **Public exploit code** (Metasploit, Nuclei, Exploit-DB). EPSS already counts public exploit
  code, so scoring it again would count the same evidence twice. It breaks ties.

## Groups of CVEs

Some entries cover several CVEs from one incident. Each CVE is scored on its own and the entry
takes its highest score.

Equal scores are ordered by: forensic triage required, then the shorter BOD 26-04 deadline for an
internet-facing asset, then public exploit code, then the higher EPSS score, then the higher total
before rounding, then the newer development.

## What the list shows

- **Top 15:** the 15 highest scores among flaws with a development in the last 90 days.
- **Next in line:** the 10 highest scores outside that list: flaws passed by newer ones, flaws past
  the 90-day limit, and flaws with no exploitation report yet.

## What the score does not know

- Your environment: whether you run the product, whether it faces the internet, what controls sit in front of it.
- Flaws outside the watchlist. Only flaws in components and vendor engines shared by many products, and exploited flaws in widely deployed open-source servers such as WordPress, are scored. A flaw exploited before it has a CVE (Cacti's 4HTTP2SHELL, for one) can't be scored until it gets one; it waits in `catalog/candidates.yaml`.
- Unreported attacks. KEV, vendor statements and EPSS all lag real activity.

## Running it

The daily workflow runs these in order; the same commands work in a clone.

    python -m xenolith epss     # today's EPSS, recent EPSS jumps, and the EPSS history LEV needs
    python -m xenolith kev      # which watchlist CVEs are in CISA KEV
    python -m xenolith enrich   # CISA SSVC, KEV detail, exploit availability, EU exploited list, CWE names
    python -m xenolith build    # scores every CVE, ranks the entries, writes docs/data

    python -m xenolith score                    # the current top 15 and next 10, with each part
    python -m xenolith score CVE-2026-114938    # one CVE's parts and what set them

**Scoring a new vulnerability.** Add its CVE to an incident under the component in
`catalog/components.yaml`, then run the four commands above. The first run fetches its EPSS
history (one request per 30-day window); later runs fetch only new windows. Nothing is scored by
hand.

**Where the data lives.**

| File | Holds |
| --- | --- |
| `data/spine/epss.json` | today's EPSS scores, and `jumps`: the day of each recent jump |
| `data/spine/epss_daily.json` | the daily EPSS score of every watchlist CVE for the newest 90 days, one CVE per line; `python -m xenolith epss` adds each day |
| `data/spine/epss_history.json` | per CVE outside KEV: first scored day and the EPSS score at each window start |
| `data/spine/kev_watchlist.json` | KEV listing dates and ransomware flags |
| `data/spine/enrich.json` | per CVE: CISA SSVC, the Vulnrichment repository's copy, KEV due date and forensic triage, exploit entries, EU listing, CWE; and when each source was last reached |
| `data/history/changes.jsonl` | append-only log of what changed for each CVE |
| `docs/data/epss_series.json` | the same daily scores for the site's trend chart, plus `wide`: days on which a quarter or more of the CVEs moved by a point or more |
| `docs/data/cves.csv` | one row per CVE with every score and flag |
| `docs/data/vex/<component>.cdx.json` | the component's vendor statements as CycloneDX 1.6 VEX |
| `docs/data/cves.json` | each CVE's score under `sc`: total `t`, parts `x` `r` `p` `s`, `basis`, `lev`, newest development `dev` |
| `docs/data/meta.json` | `threats` (top 15), `earlier` (next 10), `scoring` (the weights the site prints) |

## Why 1.2, and what was tested

Method 1.2 (1 December 2026) changed severity and added the CISA and EU exploitation case. Against
1.1 on that day's data: 14 of the top 15 entries were the same, no entry moved more than two
places, and splitting the six CISA points 2/4 or 4/2 instead of 3/3 gave the same 15 entries.
CISA had assessed 439 of the 448 watchlist CVEs (all 393 in KEV, 46 of 55 outside it).

**Backtest (1 December 2026).** For the 113 watchlist CVEs added to KEV since July 2024, the
assessment CISA had published before the listing was rebuilt from the Vulnrichment repository's
history. 63 had one; 50 were first assessed on or after the day they were listed.

- CISA's Exploitation answer before listing was "none" for 54 of the 63, "public proof of
  concept" for 8 and "active" for 1. Today all 63 say "active". This is why Exploitation is
  shown and not scored: it follows a KEV listing more than it predicts one.
- Automatable and Technical Impact changed afterwards for 6 of the 63.
- The severity change itself does not predict a KEV listing any better. Using only what was known
  before listing, a to-be-listed CVE out-scored a never-listed watchlist CVE on severity 51.6% of
  the time under 1.1 and 48.7% under 1.2. Both are a coin toss, and the samples are small (63 and 46).

So 1.2's severity is not justified by prediction. It is kept because it lines severity up with the
two answers that set federal deadlines, and it barely moves the ranking. `scoring.score(method="1.1")`
still computes the old method, and switching back is one constant (`VERSION`).

## Also on each card, never scored

- **SSVC decision.** `xenolith/ssvc_tree.py` holds CISA's 36-row tree. The card shows the decision
  (Track, Track*, Attend, Act) for each level of mission and well-being impact, because that level
  depends on the reader's organisation. A KEV-listed CVE is read as actively exploited.
- **Sightings.** Counts from CIRCL's Vulnerability-Lookup for the CVEs on the Threats tab only
  (about 75 requests a day, under CIRCL's published limit of 20 a minute). Sightings are
  unverified reports; honeypot hits are attempts. CIRCL states no licence for sightings, so only
  counts are shown, with a link back.

## Enrichment sources and their terms

Checked 1 December 2026. Every source is free and needs no login.

| Source | Used for | Terms |
| --- | --- | --- |
| CVE records (CVEProject/cvelistV5) | CISA's SSVC assessment, CWE, tagged links, CVSS | CVE Program terms of use |
| cisagov/vulnrichment | cross-check of the SSVC assessment | CC0 |
| cisagov/kev-data | KEV listing, due date, required action, forensic triage | U.S. government work |
| FIRST.org EPSS | scores and history | free to use, credit FIRST |
| rapid7/metasploit-framework | module index | BSD-3-Clause |
| projectdiscovery/nuclei-templates | template index | MIT |
| Exploit-DB | entry index (IDs only) | GPL-2.0 |
| ENISA EUVD | whether an EU source lists a CVE as exploited, with ID and date | ENISA's legal notice allows reproduction when the source is acknowledged; each card names and links EUVD |
| MITRE CWE | weakness names | MITRE's CWE terms of use |
| CIRCL Vulnerability-Lookup | sighting counts for the Threats-tab CVEs | no licence stated for sightings; API policy of 20 requests a minute, identify the client, do not enumerate. Counts only, linked back |

The change log was seeded on 1 December 2026 from the cards published since 21 November
(`tools/backfill_history.py`); entries before that date cover EPSS bands and exploitation reports only.

EPSS history comes from the FIRST.org API, with FIRST's daily score files as the fallback for days
the API has no answer for.
