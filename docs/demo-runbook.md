# ReTrust live demo

> **At a booth, run it locally.** The hosted free-tier instance cold-starts in
> about 30 seconds and serves one request at a time; conference Wi-Fi makes
> both worse. `retrust snapshot --restore` plus `retrust serve` needs no
> network at all, and the numbers are identical because the data is pinned.


## Start the local workspace

From the repository directory:

```bash
python3 -m retrust.cli doctor
python3 -m retrust.cli serve
```

Open **http://127.0.0.1:8765/demo** for the guided walkthrough, or start on the
home page at **http://127.0.0.1:8765/**. The browser uses the same scoring code
as the CLI. Its assessments need no network once the inputs are on disk.

## An eight-minute presentation

### 1. The question (30 seconds)

“Which industrial device should go on this purchase order, and what evidence
would change our decision?” Show the home page. The counts come from the
loaded database, rather than a slide or a fixed example.

### 2. Identify the hardware (one minute)

Start typing a name such as `hik` to show the suggestions, then search for
`6ES7518-4AX00-1AB0`. Open the result and add the firmware version
under **Your site**. Explain that the order number is
a procurement identifier and the firmware narrows the affected ranges.

If a product is not found, the page offers close matches and a form to enter it by hand.
A conflicting product name is refused rather than silently ignored.

### 3. Explain the evidence (one minute)

On `/demo`, step 2 is **Check the Siemens SIMATIC IPC477E Pro** -- open that.
(The ABB AC 800M below is reached from step 3's **Open the example comparison**,
or from the CLI line in this step; `/demo` has no ABB example of its own.)
Walk through the four scored parts -- exposure
safety, available fixes, vendor security practices and certification evidence --
and point out that attack activity and issue severity are shown beside them but
feed exposure rather than scoring twice. Evidence completeness is reported
separately and never scored. Higher scores are better; low
coverage still needs review. A missing firmware version leaves all known
affected versions in scope.

On the published evidence alone the verdict stays provisional, and the open
questions are listed with it (the browser and the CLI share the scoring code):

```bash
python3 -m retrust.cli score --vendor ABB --product 'AC 800M'
```

```
  ABB AC 800M
  VERIFY  ·  a range from about 70 to the high 80s

  WHAT TO CHECK NEXT ─────────────────────────────────────────────────────────
  - Answer "Attack reachability (A)" and "Exploitation prerequisites" --
  confirm with the network owner (CVE-2020-8472, CVE-2020-8473, CVE-2020-8478
  and 7 more)
  - Answer "Credible operational impact (H)" -- confirm with operations or
  safety (CVE-2020-8472, CVE-2020-8473, CVE-2020-8478 and 7 more)
  - Answer "Is the firmware you are getting already fixed?" -- and give the
  exact firmware version (CVE-2020-8472, CVE-2020-8473, CVE-2020-8478 and 7
  more)
  - Answer "Network exposure" -- a route in from outside lowers the
  score, and the answer is needed before a verdict is given
```

Network context (isolated, IT–OT or Internet–OT) is required before a banded
verdict is possible. Isolated and OT-only give the same range, because isolation is
not a discount. IT–OT, vendor remote access and Internet–OT lower the score of a
product with network-reachable flaws, in that order, and Internet–OT rules out
PREFER.
Reachability is read from each weakness's own CVSS attack vector and narrowed
only by what the operator has verified. Reporting the affected service as
reachable settles a network or adjacent flaw; for a local or physical one it
does not establish the hands-on access that flaw also demands, so the question
stays open and is asked again. The prerequisites answer covers every vector.
Consequence and remediation close the rest. Answer them all and the verdict
bands:

```bash
python3 -m retrust.cli score --vendor ABB --product 'AC 800M' \
  --network-exposure it_ot --interface exposed --consequence control \
  --prerequisites satisfiable --remediation affected
```

```
  ABB AC 800M
  CONDITIONAL  ·  in the low 70s
```

with this note attached:

```
  NOTE: This CONDITIONAL rests on operator assertions ReTrust cannot verify:
  attack reachability: Reachable; exploitation prerequisites: Satisfied or not
  required; operational consequence: Major loss of process control; firmware
  remediation: Confirmed affected — not remediated. On the published evidence
  alone this product is VERIFY, [range]/100. Retain supporting evidence for
  each answer before procurement.
```

Then run the same answers against Moxa EDS-405A: AVOID, in the mid 20s. Moxa has
shipped every fix (patch availability 100) and still lands far lower, because its
flaws are worse -- CVSS 9.8s that need no login, against ABB's local ones.
A complete patch record cannot buy back dangerous flaws.

Presenter note: that attribution note is the feature, not an apology -- read
it aloud. The tool reaches a verdict only on the operator's answers, says
which answers, and keeps the published-evidence range in view. The same
questions appear under **Your site** on the result page.

### 4. Show a blocker, and firmware that clears it (one minute)

```bash
python3 -m retrust.cli score --vendor Siemens \
  --product 'SIMATIC HMI MTP1000 Unified Comfort Panel' --version 20.0
```

AVOID, shown as **Blocked** in the browser with the reason beside it: a flaw in this firmware is in CISA's list of known exploited
vulnerabilities, so no score can rescue it. Run it again with
`--version 21.0.2.1`. The blocker is gone, and the result asks for the site
answers instead. The product did not change; the firmware on the order did.

### 5. Plan a purchase (two minutes)

Open **Plan a purchase** and choose **Try the example plant**, or run:

```bash
python3 -m retrust.cli plan examples/plant.csv --clauses
```

Seven purchase lines, five vendors, 49 devices. Start with the
firmware column: that is what to write in the order. Then show the shared flaws:
each column is one published flaw, and some cross vendors because they use the
same library. Say that this list was chosen to show it: in random lists most
shared flaws are within one vendor. Say what it does not show: a shared flaw is not proof that one
attack path reaches every device.

### 6. Compare products (one minute)

Open the guided demo's comparison. Order number, vendor, model, and firmware each have their
own field; edit the shortlist without learning command syntax. Known-exploited
vulnerabilities can trigger an AVOID gate regardless of the weighted score.
The ranking runs PREFER, CONDITIONAL, VERIFY, AVOID: a disqualified product
never outranks one that still needs checks.

The supplied demo includes different equipment classes to show different
assessment outcomes. It is **not a list of functionally interchangeable
products**. Use equivalent candidates for an actual procurement decision.

### 7. Take the result away (one minute)

On a comparison, use **Download report**, **Download spreadsheet (CSV)** or
**Download data (JSON)** to retain the full shortlist and its original
queries. The report includes evidence and provenance; CSV is ready for spreadsheet
review. Downloads recompute against the current local index.

On an assessment, use **Download report** for a self-contained HTML document
or **Download data (JSON)** for the structured evidence. A verdict reached through
operator answers carries them into the record: JSON and CSV exports include an
"assertions" field, so the file shows what was asserted rather than verified.
Open the **Supplier questions** tab for a plain message to copy to the supplier,
or download it as a text file.

### 8. State the limits (30 seconds)

The tool evaluates public evidence. It does not certify safety, scan a plant,
or establish that a product without advisories is secure. Unresolved products
are VERIFY across the full range, headlined by its low end. Version ranges
that cannot be decided stay in scope.

The product round-trip benchmark checks that the originating advisory appears
among the matches. It does not count every spurious match. The version metric
measures parsing coverage, not correctness against independent firmware labels.
Keep these distinctions in the presentation.

## Before presenting

- Run `python3 -m pytest -q` and `python3 -m retrust.cli doctor`. On the
  shipped snapshot doctor reports every feed ok -- KEV, EPSS, EPSS history,
  screening lists and certifications were all refreshed on 24 December 2026, so
  there is no staleness warning to explain away and nothing to refresh. Still
  run it: it is the one command that tells you what the next verdict rests on,
  and feeds age, so check it again on the day.
- Exercise the examples using the exact snapshot you will present; verdicts
  and counts may change after a data refresh.
- If you script the checks, know the exit codes: a plain-terminal `score`
  exits 2 on VERIFY, while the default with `--json` is 0. An
  explicit `--fail-on` wins identically in both modes.
- If doctor does report a stale feed by then, refresh before the event, then
  verify the corpus with `python3 -m retrust.cli verify` and review its
  signature status. On this snapshot it reports 4,066 verified, 0 failed. Add
  `--strict` to make "not established" (no keyring, no shipped digest) a
  failure rather than a silent pass, so a signer you have not actually
  confirmed cannot slip through before the event.
- Save a snapshot with `python3 -m retrust.cli snapshot` and keep a known-good
  copy separately. A snapshot holds data; preserve any custom scoring config too.
- Keep the default loopback bind. The browser server has no authentication.
- Test projector resolution and browser zoom on the presentation machine.

## What changed in this version

Enough to know if you last presented an earlier build.

- **A fixed firmware is scored, not floored (RT8).** A firmware version outside
  every published affected range means no recorded CVE applies, so exposure is
  100 and the patch and vendor record are still scored. RT7 gave it the
  evidence-free range and headlined its floor, below the vulnerable release it
  replaces. The verdict band now also reads the score as displayed, so a page
  can no longer print "AVOID 60.0".
- **Bounds instead of a single number (RT4).** An assessment with open
  questions reports a range and the verdict VERIFY, not a point score. The
  range is the conservative and optimistic endpoints of the unresolved inputs,
  so a presenter can say what is known and what is assumed without guessing.
- **A banded verdict names what it rests on.** PREFER, CONDITIONAL and AVOID
  are only reached once the operator has answered, and the result lists those
  assertions and restates the evidence-only range beside them. Read that note
  aloud; it is the feature.
- **Empty findings are a full-range VERIFY.** A product that resolved but carries no
  advisory findings, with only a vendor certificate behind it, used to score
  well enough to come out PREFER. Absence of evidence is no longer treated as
  evidence.
- **The selected firmware is checked.** A published patch alone does not clear
  a KEV blocker. Affected or unresolved firmware still reads AVOID, including
  the Siemens MTP1000 panel at firmware 20.0. Show the
  assessor the fixed firmware version and supporting evidence; do not present
  vendor patch availability as proof that this device is fixed.
- **A claimed fix has to name a firmware.** `--remediation applied` and
  `not_affected` clear firmware applicability only when a version was supplied
  *and* the tool's own range check does not contradict the claim. Where it
  does, the claim remains unresolved and the contradiction is listed as a check.
  A hard gate can still force AVOID:

  ```
  - The firmware you gave is inside the affected range published for
  CVE-2014-0160, which contradicts "Fix verified present on this firmware".
  Re-check the version, or ask the vendor to confirm the fix in writing
  ```

  Previously the claim was honoured whenever the range check had *decided* --
  which means "this firmware IS affected" -- so the proof of affectedness
  licensed the claim of patchedness, and the product above read PREFER 99.2
  with internet exposure, safety consequence and confirmed affectedness all
  declared. It now reads VERIFY with a wide range.
- **Ranking puts AVOID below VERIFY.** A disqualified part cannot outrank one
  that merely still needs checks: PREFER, CONDITIONAL, VERIFY, AVOID, NOT
  ASSESSED.
- **CVE tables disclose truncation.** A report showing ten of a thousand
  findings says so and says how they were ranked -- exploitation probability,
  then severity. It no longer offers the JSON export as the complete list,
  because the export caps at the same ten; it says the export carries the same
  selection and records how many were left out. Sending a buyer to a file
  described as exhaustive that is not was the worse failure of the two.
- **Reachability reads the flaw's own attack vector.** A verified-exposed
  interface now settles reachability only for a remotely reachable flaw
  (network or adjacent). For a local or physical flaw the network answer does
  not establish the execution or physical contact it also needs, so the
  question stays open; the prerequisites answer still settles any vector, and a
  verified block still rules a flaw out. Previously a flaw needing hands on the
  cabinet resolved to fully reachable on the network answer alone.
- **An Internet-facing device scores lower (RT9).** Direct Internet raises the
  threat on network-reachable flaws, rules out PREFER, and means AVOID while a
  critical no-login flaw is open. Vendor remote access and an IT–OT link lower the
  score by less. Isolated and OT-only are context, and
  the pillar table says so in the influence column.
- **An upgrade no longer lowers the score (RT9).** Patch and vendor evidence is
  read from the product's whole record; only exposure depends on the firmware.
- **All data refreshed 24 December 2026.** 4,066 advisories (newest published 17
  December), KEV 1,867 entries and EPSS 12,845 scores (both published 23
  December), 70 history snapshots and 12,814 LEV estimates. Since 3 November the
  corpus gained 72 advisories and 113 products changed verdict. Siemens SIMATIC
  S7-1500 at firmware 3.1.6 is no longer gated: on 15 December the notice behind
  that gate gained a fix for the S7-1500 TM MFP module (from version 1.1.1), so it
  now reads VERIFY. Use the MTP1000 panel at firmware 20.0 to show a gate.

Earlier reliability work still stands: remediation is indexed by affected
product including CSAF product-group scopes, so a fix for another variant does
not raise this one's score; a family assessment keeps the least repairable
applicable status; and ingestion validates a temporary database before
replacing the live index, so a bad feed or an interrupted build leaves the
working index alone. Remediation scopes follow the
[OASIS CSAF 2.0 schema](https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json).
An ordinary ingest clears EPSS history and LEV estimates; reload those when
using the exploitation-history demonstration.

## Documentation and benchmark snapshot

The [PDF overview](ReTrust-Guide.pdf) and the [benchmark report](benchmark-report.md)
were refreshed on 24 December 2026 from the data fetched that day, under RT9. The
command timings and the [tool comparison](tool-comparison.md) are from 28 September
2026 and were not repeated. The raw results are in `docs/benchmarks/`.
