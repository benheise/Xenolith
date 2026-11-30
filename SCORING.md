# The Xenolith threat score

Every flaw on the watchlist gets one score from 0 to 100. A higher score means the flaw deserves
attention sooner. The Threats tab lists the 15 highest scores among flaws with a development in the
last 90 days.

The method is one file, [`xenolith/scoring.py`](xenolith/scoring.py). The site's
["How the score works"](https://benheise.github.io/Xenolith/#score) page prints its numbers from
that file's output, so this document, the page and the code describe the same thing. If you change
a weight, change it in `scoring.py`, update the tables here, and bump `VERSION`.

Method version: 1.1

## The four parts

| Part | Question | Points |
| --- | --- | --- |
| Exploitation | Is it being used in attacks, or likely to be? | 40 |
| Recency | How new is the latest development? | 25 |
| Reach | How many products carry it, and how many have no fix? | 20 |
| Severity | How bad is it if it lands? | 15 |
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

The CVSS base score from the CVE record ÷ 10 × 15. A record with no CVSS score gets 7.5.

## Groups of CVEs

Some entries cover several CVEs from one incident. Each CVE is scored on its own and the entry
takes its highest score. Ties go to the higher total before rounding, then the newer development,
then the wider reach.

## What the list shows

- **Top 15:** the 15 highest scores among flaws with a development in the last 90 days.
- **Next in line:** the 10 highest scores outside that list: flaws passed by newer ones, flaws past
  the 90-day limit, and flaws with no exploitation report yet.

## What the score does not know

- Your environment: whether you run the product, whether it faces the internet, what controls sit in front of it.
- Flaws outside the watchlist. Only flaws in components and vendor engines shared by many products are scored.
- Unreported attacks. KEV, vendor statements and EPSS all lag real activity.

## Running it

The daily workflow runs these in order; the same commands work in a clone.

    python -m xenolith epss     # today's EPSS, recent EPSS jumps, and the EPSS history LEV needs
    python -m xenolith kev      # which watchlist CVEs are in CISA KEV
    python -m xenolith build    # scores every CVE, ranks the entries, writes docs/data

    python -m xenolith score                    # the current top 15 and next 10, with each part
    python -m xenolith score CVE-2026-114938    # one CVE's parts and what set them

**Scoring a new vulnerability.** Add its CVE to an incident under the component in
`catalog/components.yaml`, then run the three commands above. The first run fetches its EPSS
history (one request per 30-day window); later runs fetch only new windows. Nothing is scored by
hand.

**Where the data lives.**

| File | Holds |
| --- | --- |
| `data/spine/epss.json` | today's EPSS scores, and `jumps`: the day of each recent jump |
| `data/spine/epss_history.json` | per CVE outside KEV: first scored day and the EPSS score at each window start |
| `data/spine/kev_watchlist.json` | KEV listing dates and ransomware flags |
| `docs/data/cves.json` | each CVE's score under `sc`: total `t`, parts `x` `r` `p` `s`, `basis`, `lev`, newest development `dev` |
| `docs/data/meta.json` | `threats` (top 15), `earlier` (next 10), `scoring` (the weights the site prints) |

EPSS history comes from the FIRST.org API, with FIRST's daily score files as the fallback for days
the API has no answer for.
