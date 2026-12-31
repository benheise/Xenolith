# The Xenolith threat score

Every flaw on the watchlist and every flaw in CISA KEV gets one score from 0 to 100. A higher score means
the flaw deserves attention sooner. The Threats tab lists the 15 highest scores among those with a
development in the last 90 days.

The method is one file, [`xenolith/scoring.py`](xenolith/scoring.py). The site's
["How the score works"](https://benheise.github.io/Xenolith/#score) page prints its numbers from
that file's output, so this document, the page and the code describe the same thing. If you change
a weight, change it in `scoring.py`, update the tables here, and bump `VERSION`.

Method version: 1.4

## The four parts

| Part | Question | Points |
| --- | --- | --- |
| Exploitation | Is it being used in attacks, or likely to be? | 40 |
| Recency | How new is the latest development? | 25 |
| Reach | How many products have a statement on it, and how many have no fix? | 20 |
| Severity | How bad is it if it lands, and how easily? | 15 |
| **Total** | | **100** |

Each part is rounded to one decimal place, and the total to a whole number with halves rounded up
(74.5 shows as 75).

| Band | Score |
| --- | --- |
| Critical | 75 to 100 |
| High | 55 to 74 |
| Medium | 35 to 54 |
| Low | 0 to 34 |

## Exploitation (40)

**Confirmed exploitation.** Any one of these confirms that attackers are using the flaw:

- a listing in CISA KEV;
- a named vendor, CERT or incident responder reporting attacks, or VulnCheck's list of exploited flaws (Ben's decision, 31 December
  2026), recorded in the census as an `exploited` statement with its source. A CVE record of VulnCheck's own that carries its mark for
  exploited flaws counts in the CVE lookup without a statement;
- CISA's own assessment of the CVE (SSVC Exploitation) saying `active`;
- an EU source putting it on ENISA's exploited-vulnerabilities list.

A confirmed flaw gets **30 points for good**, plus **up to 5 for current activity**:

| Sign of activity | Activity |
| --- | --- |
| Today's EPSS score of 10% or more | full |
| Today's EPSS score below 10% | EPSS ÷ 0.10 (EPSS 1% earns a tenth) |
| A confirmation or exploitation report dated in the last 90 days | full |
| An exploitation sighting (CIRCL) in the last 30 days | full |

A KEV listing marked as used in ransomware attacks gets 5 more. So a listing from years ago that
nobody seems to attack any more slips by at most 5 points, to 30, and never reaches the level of
an estimate (28 at most). Log4Shell, still at EPSS 99.99%, keeps all 40.

CISA's assessment date changes whenever CISA edits the record, so it counts as activity only for a
flaw outside KEV, where the assessment is the confirmation itself.

**Not confirmed.** The score uses a likelihood from 0 to 1 and multiplies it by 28. The
likelihood is the highest of these:

1. **Evidence that sets a floor.**

   | Evidence | Likelihood floor | Points |
   | --- | --- | --- |
   | A public Metasploit exploit module or Nuclei template, for a flaw that needs no login (CVSS `PR:N`) and that CISA says can be automated | 1.00 | 28.0 |
   | Exploit attempts seen (census statement) | 0.80 | 22.4 |
   | An exploit sold commercially, for a flaw that needs no login | 0.75 | 21.0 |
   | Working exploit shown, no login needed (census statement) | 0.60 | 16.8 |
   | Working exploit shown, login needed (census statement) | 0.40 | 11.2 |

2. **EPSS.** FIRST.org's forecast of the chance of exploitation in the next 30 days.
3. **LEV over the last 90 days** (below).

A public weapon that anyone can point at an exposed service without logging in, and that CISA
says can be run at scale, is as close to exploitation as evidence gets short of a report. A
commercial exploit means a seller has a working attack and paying customers hold it, usually before
any public code. Sold exploits are recorded by hand in
[`catalog/exploits.yaml`](catalog/exploits.yaml), one entry per seller, with the seller's own
announcement as the source; `login: true` or `false` overrides the CVE's CVSS vector when the
seller says which. `python -m xenolith community` checks the file.

## LEV, for flaws that are not confirmed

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

**The score uses LEV over the last 90 days.** LEV since first scoring can only rise: an old flaw
with a modest EPSS score drifts toward 100% whether or not anyone attacked it, and on 6 December
2026 the median watchlist CVE outside a confirmation sat at 98.7%. `scoring.lev_recent()` applies
the same formula to the windows that start in the last 90 days, so it falls when EPSS falls (median
44.1% on the same day). Cards show both numbers.

**Read LEV as a ranking aid, not a finding.**

- A change of EPSS model (March 2025, June 2026) re-scores history going forward and moves LEV.
- NIST has published no official LEV data or code, and no peer-reviewed study has validated it.

That is why a LEV-based score is capped at 28 points, below a confirmation, and why every score
names the number that set its exploitation points.

## Recency (25)

The clock starts at the newest dated development:

- the day the flaw was added to CISA KEV
- the newest exploitation report in the census
- the day the CVE was published
- the newest day a commercial exploit went on sale (`catalog/exploits.yaml`)
- for a flaw outside KEV, the day CISA assessed it as actively exploited or an EU source listed it
- for a flaw that is not confirmed, the newest day in the stored 90 on which its EPSS score rose by
  10 points or more in a day **and** went above every score it had in the 90 days before (for a
  rise near the start of the stored 90 days, the days before it come from the LEV history, one
  score per 30 days). A score
  that falls and recovers is not a development: FIRST's scores for about 110 watchlist CVEs dropped
  on 25 and 26 November 2026 and returned to the same values on 1 December, which the old rule read
  as jumps.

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

Reach counts products in the census, so it measures how much of an enterprise estate had to ask
the question.

- **Products with a statement about the flaw:** up to 12 points, all of them at 1,000 products.
  A statement is any verdict from a vendor or an incident tracker, **including "not affected"**:
  just under half of the counted product and CVE pairs are products that say they are not
  affected. The number shows how widely the component is embedded, not how many products are
  vulnerable. For a flaw in CISA KEV the product that CISA names counts as one, too, whether or not
  its vendor has a statement, and one it stays where CISA names several. Products only listed as running on a host component (IIS, ASP.NET) are
  not counted.
- **Products with no fix stated** (affected, or workaround only): up to 8 points, all of them at 100
  products. The product that CISA names is one of them where CISA says that its support has ended.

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

- **CISA's Exploitation answer**, except `active`, which is a confirmation (above). "Public proof
  of concept" is shown, not scored; the answer is a point-in-time judgement that can go stale. The
  card says so when it disagrees with KEV.
- **BOD 26-04 deadlines.** `xenolith/bod.py` holds the directive's 16-row table. The census cannot
  know whether a reader's asset is internet-facing, so each card shows both deadlines. No default
  is applied when CISA has not assessed the CVE.
- **Public exploit code** (Metasploit, Nuclei, Exploit-DB), apart from the floor above. EPSS
  already counts public exploit code, so scoring it again would count the same evidence twice. It
  breaks ties.

**Labels.** Each product is labelled edge, server, endpoint, library or device (`catalog/roles.yaml`), and the pages can filter by
it. A label is a judgement about where the product usually sits. It gives no points: whether *your* copy faces the internet is
something the census can't know.

**What to do.** A flaw's page has the steps before the patch (the vendor's workaround), the patch, and what is left to do after it
(look for a break-in, change credentials). They come from the CVE record's own words or from an advisory somebody has read
(`catalog/steps.yaml`).

## Groups of CVEs

Some entries cover several CVEs from one incident. Each CVE is scored on its own and the entry
takes its highest score.

Equal scores are ordered by: forensic triage required, then the shorter BOD 26-04 deadline for an
internet-facing asset, then public exploit code, then the higher EPSS score, then the higher total
before rounding, then the newer development.

## What the list shows

- **Top 15:** the 15 highest scores among flaws with a development in the last 90 days.
- **Next in line:** one list under the top 15, by the same score, each flaw once (Ben's decision, 31 December 2026). It holds two kinds:
  - the 10 highest scores outside the top 15: flaws passed by newer ones, flaws past the 90-day limit, and flaws with no exploitation
    report yet;
  - up to 15 flaws outside the top 15 that were confirmed as exploited 15 to 90 days ago (CISA KEV's date, or outside KEV the first
    report that says so), picked by the score without its recency points. Recency falls because the news gets old, not because systems
    are patched: Verizon's 2026 report puts the median time to patch a KEV flaw at 43 days, so half take longer. The list says nothing
    about any one product's customers.

  It is `docs/data/next.json` and `.csv`; the limits are at the top of `xenolith/views.py` and in `EARLIER_LIMIT` in `xenolith/build.py`.

Every flaw in CISA KEV competes, also one that the watchlist's rules leave out (`catalog/kev_rest.yaml`): home and phone
products, retired software, flaws rated below 7.0. The card says so when nobody has reviewed its entry yet.

## The backtest

`tools/backtest.py` replays the score over past dates (Ben's request, 31 December 2026). On the first Monday of each month from April 2025
to November 2026 it ranks every published CVE that was not in CISA KEV that day, about 318,000, with what was known that day, and counts
how many of those that CISA listed in the next 30 days stood near the top. CISA listed 510 in those windows. Half of them (251) had not
even been published on the day, and 9 had no EPSS score yet, so 250 listings of 234 flaws are in the test.

| Order | in the top 15 | top 100 | top 1,000 |
|---|---|---|---|
| **The score** | 4 | 14 | 38 |
| EPSS | 1 | 5 | 17 |
| CVSS, then EPSS | 0 | 6 | 16 |
| Public exploit first, then EPSS | 1 | 6 | 18 |
| Published in the last 90 days, by EPSS | 6 | 19 | 47 |
| Published in the last 90 days, by CVSS | 3 | 13 | 37 |

**What it shows**

- **As a forecast for flaws nobody has confirmed, the score is better than EPSS or CVSS alone.** Over 1,000 places it finds 15% of the coming
  listings against 7% and 6%; the lead over EPSS is 3 to 14 points (95% interval).
- **It is no better than a simple rule, and probably a little worse.** Taking the flaws of the last 90 days in the order of EPSS finds more at
  every depth. Over 1,000 places the score is 0 to 7 points behind; in the top 100 the difference could be chance.
- **Nobody foresees most of KEV.** All the orders tried here together had 48 of the 250 in their top 100s.
- **The top 15 is a list of what is known to be attacked, not a forecast.** Rebuilt for each week, 85% of its places went to flaws that were in KEV
  already. Of the 571 flaws CISA listed, 463 stood in it on a Monday after their listing and 8 on a Monday before it.
- **The weights are not proven.** With 40/25/15 for exploitation, recency and severity as they are, 9 of 38 other divisions find more over
  1,000 places in both years; 20/25/35 and 20/30/30 find 56 instead of 38, but 3 instead of 4 in the top 15. That is the best of 38 tries
  on 250 listings, and it is only about unconfirmed flaws, so it changes nothing by itself. 20/25/35 now runs beside the score: see "The
  second weights" below.
- **The present top 15 doesn't hang on the exact weights.** Moving any one of the four by a quarter keeps 11 to 15 of it; reach matters most.
- **What the older flaws in "Next in line" are for:** in an average week 59 flaws had been listed 15 to 90 days before, and 56 of them were not in the top 15.

**What it can't show**

- **How well the score orders flaws already confirmed**, which is most of the top 15 and what the score is mainly for. No public source says
  which of them were attacked most afterwards.
- **Whether reach helps.** Which products the census covers was decided later, often because of an attack, so reach is 0 in the replay. The
  watchlist's statements, sightings, sold exploits, the EU's list and the ransomware mark are left out too.
- **The site's own ranking.** The site ranks the watchlist and KEV, about 2,050 flaws that somebody picked; the replay ranks everything.
- **Attacks that CISA didn't list.** KEV stands for "exploited" here. EPSS forecasts attacks of any kind, so the test is unfair to it. Over 90
  days EPSS even found more than the score in 2025 (14 against 6 in the top 100).
- **Fine differences.** 2025 has 9 days and 85 listings, 2026 has 11 days and 165, and EPSS changed its model twice.
- **The vendors' CVSS scores and the publication dates of the day.** They are today's. The rest is dated: EPSS (Mondays, so a "jump" is a week's rise and not a
  day's), KEV, Metasploit modules and Nuclei templates (the day they reached the main branch). Old flaws with an EPSS under 3% and no exploit get a
  short form of the score that is up to three points too high or low.

**Two traps for the next one who tests this.** Both make the score look several times better than it is:

- *CISA's assessments (SSVC) can't be dated by their own timestamp.* When a flaw enters KEV, "none" or "poc" becomes "active", often under a
  date before the listing: 105 of the flaws listed in 2025 and 2026.
- *CISA's CVSS scores arrive with the assessment*, for old flaws often on the day of the KEV listing.

Believing today's records in both, the score finds 14 in the top 15 and 68 in the top 1,000. The replay takes the assessments from the history of CISA's
repository and holds back CISA's CVSS until there is one. The same goes for any claim that "automatable with total impact" foretells
exploitation.

**Running it.** It needs numpy and about five minutes on four cores; the full result is `data/history/backtest_2026-12.json`. `--epss` is a folder of FIRST's
daily files, one for each Monday (`YYYY-MM-DD.csv.gz`). `--cves` is a table without a header made from the CVE list: ID, publication date, CNA, CVSS
score, whose it is (`c` the CNA, `a` CISA), vector, CISA's three answers and their date. `--msf` and `--nuclei` are
`git log --first-parent -m --no-renames --format=@%cI --name-only --diff-filter=A` over the two projects. `--ssvc` is JSON: for each flaw in KEV, the versions
in CISA's vulnrichment repository from before the listing, as `[commit day, exploitation, automatable, technical impact, timestamp]`.

## The second weights

Since 31 December 2026 a second division of the points runs in the background (Ben's request): 20 for exploitation, 25 for recency, 20 for
reach and 35 for severity, against the score's 40, 25, 20 and 15. The backtest above picked it out of 38, so it needs a test on flaws
that nobody knew about when it was picked. It changes no score, no list and no page.

Every 30 days `python -m xenolith shadow` ranks every published CVE that CISA KEV doesn't list, in four orders: the score, the second
weights, EPSS, and EPSS among the flaws of the last 90 days. The first 1,000 of each go into `data/history/second_weights.json`. Thirty
days later it notes where CISA's new listings stood in each. The order is on file first, so nothing can leak back into it.

**What would count, written down before the first result.** One look, at the snapshot that brings the listings to 200, which takes about 15
months at 13 a month. The second weights are worth putting to Ben if they then have more of the listings in their top 1,000, by a margin
whose 95% interval (paired, resampled by listing) leaves out zero, and no fewer in the top 100 and the top 15. Anything else leaves the
score as it is and ends the comparison. Looking every month until it works would find a winner by chance about one time in ten. If
the weights, the method or the rules of `shadow.py` change on the way, the count starts again.

**What it can't show.** Reach is left out on both sides, as in the backtest. "No login needed" is read from CISA's "automatable", and EPSS
once a week, not daily. And like the backtest it is about flaws that nobody has confirmed: it says nothing on how to order those that are
already attacked, which is most of the top 15. On the first day the two top 1,000s shared 362 flaws.

## What the score does not know

- Your environment: whether you run the product, whether it faces the internet, what controls sit in front of it.
- Flaws outside the watchlist and CISA KEV, unless you look one up (next section). A flaw exploited before it has a CVE is tracked under its advisory ID, with the advisory's own CVSS score and no EPSS or KEV data (Cacti's 4HTTP2SHELL, `GHSA-5X85-G4VC-GQ53`, for one); a flaw with neither a CVE nor a public advisory waits in `catalog/candidates.yaml`.
- Unreported attacks. KEV, vendor statements and EPSS all lag real activity.

## Looking up any CVE

The site's [CVE lookup](https://benheise.github.io/Xenolith/#lookup) scores any published CVE. A watchlist
CVE shows its census page and stored score. Any other CVE is scored in the visitor's browser with the
same method, from the same kinds of source, with these differences:

- **Reach is not measured.** It counts the watchlist's reviewed statements, and a CVE off the watchlist has
  none, so its 20 points stay at 0 and the page gives the range the score could fall in. The page does list
  what vendors say about the CVE, but those feeds cover a few vendors in depth and most not at all, so a count
  of them would measure who publishes, not how far the flaw reaches. Don't rank a looked-up score against a
  census score without allowing for that.
- **No census reports and no sold exploits.** Those are recorded only for watchlist CVEs.
- **LEV over 90 days only.** LEV since first scoring is not worked out; the score never uses it.
- **KEV has a second source.** The listing comes from the site's daily copy, or from the KEV entry CISA
  writes into the CVE record when the record has it first.
- **Exploitation sightings (CIRCL)** are read for the one CVE asked about, and count as activity under the
  rule above.
- **CISA's own repository fills a gap.** When the CVE record carries no assessment and cisagov/vulnrichment
  does, the lookup uses it and says so. When the two differ the score follows the record, as in the census,
  and the page says so first if either one reads "active".
- **A source that doesn't load, or can't be read, is never read as "no".** The page names it. It gives no score
  when the KEV check is missing, or when EPSS or a readable CISA assessment is missing for a flaw nobody has
  confirmed. For a confirmed flaw it widens the range by the activity points it could not check.

What the browser reads live: the CVE record (with CISA's Vulnrichment assessment), the
cisagov/vulnrichment copy, EPSS from FIRST.org and sighting counts from CIRCL. Those services see the
request. KEV, Metasploit, Nuclei and the EU list come from `docs/data/lookup/<year>.json`, which the daily
`enrich` step refreshes for every CVE.

**Exploit evidence.** The page answers for Metasploit and Exploit-DB separately: found, not found, or not
checked. Metasploit's index is BSD-3-Clause and is in the daily files. Exploit-DB's index is GPL-2.0, so no
copy of it is kept for the lookup: its entries are found one CVE at a time, from the sightings CIRCL records
for exploit-db.com and from links in the CVE record. In a sample of 16 CVEs with an entry (23 December 2026)
that found all 6 with an entry since June 2025 and 7 of the 10 older ones, so "no entry found" comes with a link to
Exploit-DB's own search. As in the census, a Metasploit exploit module can set the "public weapon" floor and
an Exploit-DB entry is shown, not scored.

The browser's copy of the arithmetic is the `lookup-logic` block in `docs/index.html`. It takes its weights
from this file's code (`scoring.method()`, in `docs/data/meta.json`), and `tests/test_lookup.py` runs it
beside `scoring.py` on thousands of made-up flaws and fails when any answer differs.

## Running it

The daily workflow runs these in order; the same commands work in a clone.

    python -m xenolith kev --fill   # CISA KEV: which CVEs are in it, and a place in the census for those the watchlist lacks
    python -m xenolith epss         # today's EPSS, jumps to new 90-day highs, and the EPSS history LEV needs
    python -m xenolith enrich       # CISA SSVC, KEV detail, exploit availability, EU exploited list, CWE names
    python -m xenolith build        # scores every CVE, ranks the entries, writes docs/data

    python -m xenolith score                    # the current top 15 and next 10, with each part
    python -m xenolith score CVE-2026-114938    # one CVE's parts and what set them

**Scoring a new vulnerability.** Add its CVE to an incident under the component in
`catalog/components.yaml`, then run the four commands above. The first run fetches its EPSS
history (one request per 30-day window); later runs fetch only new windows. Nothing is scored by
hand.

**Where the data lives.**

| File | Holds |
| --- | --- |
| `data/spine/epss.json` | today's EPSS scores; `jumps`, the day of each recent jump (method 1.2); and `highs`, the newest jump to a new 90-day high (1.3) |
| `catalog/exploits.yaml` | exploits sold commercially: CVE, seller, date, the seller's announcement, and whether a login is needed |
| `data/spine/epss_daily.json` | the daily EPSS score of every watchlist CVE for the newest 90 days, one CVE per line; `python -m xenolith epss` adds each day (the store began on 31 October 2026 and was filled back to 90 days on 15 December with `tools/backfill_epss_daily.py`) |
| `data/spine/epss_history.json` | per CVE outside KEV: first scored day and the EPSS score at each window start |
| `data/spine/kev_watchlist.json` | KEV listing dates and ransomware flags |
| `data/spine/enrich.json` | per CVE: CISA SSVC, the Vulnrichment repository's copy, KEV due date and forensic triage, exploit entries, EU listing, CWE; and when each source was last reached |
| `data/spine/lookup.json` | for every CVE with one: its KEV entry, Metasploit modules, Nuclei template and EU listing, for the CVE lookup |
| `docs/data/lookup/<year>.json` | the same, split by CVE year for the site |
| `data/history/changes.jsonl` | append-only log of what changed for each CVE, and of flaws entering, leaving or moving in the top 15 |
| `data/history/ranks.json` | the top 15 of each of the last 35 days (the list of that day's last build), so the site can say what moved since the day before; filled back from git history on 18 December 2026 with `tools/backfill_ranks.py` |
| `docs/data/epss_series.json` | the same daily scores for the site's trend chart, plus `wide`: days on which a quarter or more of the CVEs moved by a point or more |
| `docs/data/cves.csv` | one row per CVE with every score and flag, including what set the exploitation points, LEV over 90 days, activity and sold exploits. `products_in_reach` is the number that the score counts: the products with a vendor's statement, and the one that CISA names |
| `docs/data/vex/<component>.cdx.json` | the component's vendor statements as CycloneDX 1.6 VEX |
| `docs/data/cves.json` | each CVE's score under `sc`: total `t`, parts `x` `r` `p` `s`, `basis`, `lev` and `lev90`, activity `act` and what showed it `actk`, ransomware `rw`, newest development `dev`; sold exploits under `xs` |
| `docs/data/meta.json` | `threats` (top 15, each with what its table row and detail pane print), `earlier` (the 10 highest scores after them), `next` (the list under the top 15), `scoring` (the weights the site prints), `kpi` (the four figures above the table), `since` (the earlier day the list is compared with, and what left it), `counts.scored_cves` (how many CVEs are scored; the page prints this total from here alone) |
| `docs/data/changes.json` | the last 30 days of the change log, as the site's What changed page shows it |
| `docs/data/feed.xml`, `docs/data/feed.json` | the last seven days of log entries, and never fewer than the newest 60, as Atom and JSON Feed 1.1, one entry per event; each JSON entry carries the flaw's score, parts, evidence, KEV and due dates, EPSS and product counts under `_xenolith` |
| `docs/data/top15.json`, `docs/data/top15.csv` | the ranked list as flat records, with CISA KEV's field names (`cveID`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`) where the meaning is the same |
| `docs/data/next.json`, `next.csv` | The list under the top 15: a position in the list, CVE, score, how and since when it is known to be exploited |

## Why 1.4, and what it changed

Method 1.4 (25 December 2026) keeps every weight and puts all of CISA KEV on the same footing. The refresh had added the
430 flaws that the watchlist's rules leave out the day before, with a score but no place in either list. Ben reviewed them
and asked for them to compete fairly.

1. **All of KEV is ranked.**
2. **The product that CISA names counts in reach** for every flaw in KEV. Until then it had depended on how CISA's listing had
   been entered, so of two flaws with the same facts one could be 1.2 points behind, or 2.4 where the product's support has
   ended. It counts as one product where the entry names two or three.

Against 1.3 on that day's data (2,018 scored CVEs): 1,477 scores unchanged, 536 higher, by 2.4 points at most before
rounding, and five one point lower because CISA's entry had counted as two or three products. Of the 536, 370 are among the
430 and 166 among the other 1,437 flaws in KEV; nothing changed outside KEV. Both lists kept their entries. Tomcat's CVE-2023-45648 rose from 80 to 81 points and from 7th to 5th place. The highest of the 430
was Argo CD's CVE-2024-37152 with 73 points, and the last place in the top 15 had 77.

## Why 1.3, and what was tested

Method 1.3 (6 December 2026) made five changes, each answering a way the score could hold a flaw
up or down for the wrong reason:

1. **LEV over the last 90 days.** Full LEV only rises, so it gave most old flaws outside KEV the
   full 28 points for ever.
2. **EPSS jumps count only at a new 90-day high,** so a dip and recovery in FIRST's data is not
   news.
3. **KEV points split 30 + up to 5 for activity,** so a listing nobody attacks any more slips a
   little, without an age penalty that would bury Log4Shell.
4. **Any authoritative confirmation earns the KEV points.** A CERT or vendor reporting attacks
   is as much a confirmation as CISA's catalog, which only lists what it can act on.
5. **Exploit availability sets a floor** for flaws with no confirmation, including commercially
   sold exploits that never become public (Java4Shell is the first entry).

Against 1.2 on that day's data (511 scored CVEs): 391 scores unchanged, 116 lower and 4 higher.

- **Top 15:** 9 entries stayed. The six that left were all there on EPSS recovery days and full
  LEV: OpenSSL's CMS overflow (85 to 58), SnakeYAML, Expat 2.4.5, curl SOCKS5, regreSSHion and
  net-snmp's snmptrapd. In came Check Point Multiple Products, a Chromium use-after-free, GeoServer's
  November WFS flaws, SAP NetWeaver, Struts S2-066/067 and vCenter's vmdir bypass (60 to 71, the
  one "public weapon" floor).
- **KEV:** 81 of 446 listings lost 1 to 5 points; 358 had full activity, nearly all from an EPSS
  score of 10% or more.
- **Raised:** Java4Shell 74 to 75 (sold exploit), Roundcube CVE-2026-48842 38 to 46 (a CERT
  report, now a confirmation), commons-collections CVE-2015-7501 46 to 53 (EU list).
- **EPSS developments:** 56 CVEs have a jump to a new 90-day high in the stored days, against 167
  jumps under the old rule.

`scoring.score(method="1.2")` still computes the old method, and switching back is one constant
(`VERSION`).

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
  counts are shown, with a link back. One exception is scored: an *exploitation* sighting in the
  last 30 days counts as current activity for a flaw that is already confirmed (Exploitation,
  above). It can move such a flaw by 5 points at most, and because sightings are looked up only
  for flaws already on the Threats tab, it can only help a flaw stay there, never reach it.

- **What vendors say, release by release** (`data/statements/`), beyond the statements that Reach counts.
- **Who uses it, and detection rules** (`data/signals/`): groups, campaigns and ransomware that a public report
  ties to the CVE, and Suricata, Sigma, Splunk, YARA, CrowdSec and other rules that name it. A named group isn't
  counted as confirmation, because the sources collect reports of very different strength; the report is linked.
- **Libraries** (`data/libraries/`): the open source packages the CVE is in and the products that list an affected
  version. A listed version is a lead, not a statement, so it adds nothing to Reach.

## Enrichment sources and their terms

The sources behind the last three items above are in [DATA_LICENSE.md](DATA_LICENSE.md). Checked 1 December 2026. Every source is free and needs no login.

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
(`tools/backfill_history.py`); entries before that date cover EPSS and exploitation reports only.

### What the log counts as a change

Daily drift is not logged. An entry is written for: a KEV listing; a new or changed CISA assessment; a
changed BOD 26-04 deadline; new public exploit code; an EU listing; a changed CVSS score; a new
exploitation report; a threat score moving to another band; an EPSS score moving by ten points or more
between two builds (the size of move the score itself counts as a development); and a flaw entering or
leaving the top 15, or moving three or more places in it since the newest earlier day's list.

Until 18 December 2026 the log recorded EPSS by four bands this project drew itself (under 1%, 1 to 10%,
10 to 50%, over 50%). EPSS publishes a probability and a percentile and no bands, so the site no longer
prints them. The old entries keep their words. Each also carries the two scores it was written from
(`was` and `now`, added once on 18 December from the daily EPSS series by `tools/annotate_epss_entries.py`:
the day the named score arrived, against the nearest earlier score in the band the entry names). What the
site and the feeds show is worked out from them at build time (`history.present`): an old entry that was
a ten-point move is restated as that move, and the others are not shown. A feed entry's ID is made from
the logged words, so restating an entry does not make a reader show it again.

The log is append-only with one exception. A day's top 15 is the list of that day's last build, so a
later build on the same day replaces the day's rank lines (`history.set_ranks`) and nothing else. The
feed ID of a rank event is its first word (Entered, Left, Rose, Fell), so it stays one entry if the
rank changes during the day.

EPSS history comes from the FIRST.org API, with FIRST's daily score files as the fallback for days
the API has no answer for.
