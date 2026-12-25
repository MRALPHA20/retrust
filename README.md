# ReTrust

**Cybersecurity evidence for OT hardware procurement.**

[![Tests](https://github.com/MRALPHA20/retrust/actions/workflows/tests.yml/badge.svg)](https://github.com/MRALPHA20/retrust/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-success)](pyproject.toml)

ReTrust assesses industrial controllers, switches and other operational
technology (OT) products using public security advisories. Identify a product
by manufacturer order number or vendor/model, add firmware and operating
conditions, then review its score, recommendation and supporting evidence.

[Live demo](https://retrust-preview.vercel.app) ·
[What's new](#whats-new) ·
[Documentation](docs/README.md) ·
[Scoring methodology](docs/explainers/scoring.html) ·
[Demo runbook](docs/demo-runbook.md) ·
[Contributing](CONTRIBUTING.md)

![ReTrust in the browser: three products compared, one of them blocked](docs/assets/workspace-comparison.png)

## Why it exists

Industrial equipment often stays in service for many years, and a buyer can only
choose a different product before the order is placed. The advisories that would
inform that choice are public, but they are spread over several sources and written per
flaw, not per product. ReTrust gathers them, narrows them to the exact order
number and firmware, and shows what stands against a product, what an update
fixes and what to ask the supplier.

## What you can do

- Search products and manufacturer order numbers.
- Assess a product or compare a procurement shortlist.
- Plan a purchase: the firmware to order for each product on a list, and the
  flaws those products share.
- Review vulnerabilities, fixes, exploitation signals and supplier restrictions.
- Prepare supplier questions and export HTML, JSON, CSV or VEX evidence.
- Use the browser, command line or interactive terminal menu.

## What's new

- **Plan a purchase.** Give it a whole purchase list and it returns the firmware
  to order for each product and the flaws the products share.
- **Scoring model RT9.** How the equipment is connected now counts: direct
  Internet, vendor remote access and an office network each lower the score.
- **A simpler website.** Four pages, in white or dark, with product names
  suggested as you type.
- **Reasons in plain words.** A product that must not be bought shows "Blocked"
  and the reason, not a number.

The [changelog](CHANGELOG.md) has the full list.

## Quick start

Requires **Python 3.10+** and Git. The application has no third-party runtime
dependencies. Initial setup downloads public sources; subsequent local
assessments can run offline using that snapshot.

```bash
git clone https://github.com/MRALPHA20/retrust.git
cd retrust
python3 -m retrust.cli setup
python3 -m retrust.cli serve
```

Open **http://127.0.0.1:8765/**. Search for a product, open it,
and supply the firmware and operating conditions you can verify.

For the terminal:

```bash
# Find a product or order number.
python3 -m retrust.cli search S7-1500

# Assess a specific product and firmware.
python3 -m retrust.cli score --order-number 6ES7518-4AX00-1AB0 --version 3.1.6

# Plan a purchase from a list: firmware to order, and shared flaws.
python3 -m retrust.cli plan examples/plant.csv

# Open the interactive menu.
python3 -m retrust.cli shell
```

Missing material inputs produce **VERIFY** and a provisional score range.
See the [command reference](docs/commands.md) for comparisons, exports and
installation of the shorter `retrust` command.

## Plan a purchase

`retrust plan` reads a purchase list and gives you two things:

- **The firmware to order for each product.** This is the earliest version that
  fixes every known flaw a firmware update can fix, written the way the vendor
  writes it.
- **The flaws your products share.** Different vendors often use the same
  libraries, so one flaw can affect several products on the list.

Add `quantity` and `zone` columns to a CSV or JSON list, or paste rows into
**Plan a purchase** in the browser. `--clauses` drafts the order wording. Targets
come from published ranges, so they mean that no indexed advisory applies, not
that a version has no flaws.

## How assessment works

1. Resolve the product and narrow the advisory scope using its firmware.
2. Check mandatory blockers, including applicable known-exploited weaknesses
   and configured supplier restrictions.
3. Calculate exposure and combine it with patch, vendor and certification
   evidence. Show the inputs, gaps and reasons behind the recommendation.

The current **RT9** model uses:

```text
Z = T × I × A × H × U
R = min(1, Z1 + 0.20 Z2 + 0.10 Z3)
E = 100 × (1 − R)
S = E^0.60 × P^0.20 × V^0.15 × C^0.05
```

`T` is the threat index: the strongest of KEV, LEV and EPSS, floored for the
equipment's service life by how the flaw is reached (wormable .50, other network
.30, local .15, physical .05). `I` is technical severity (CVSS base / 10), `A`
attack reachability, `H` credible operational impact, and `U` unresolved
applicability. The top three review units determine exposure. The other pillars
are patch capability (`P`), vendor practices (`V`) and certification evidence
(`C`). Equipment directly on the internet is scored harder: the floor rises to
.90 and .60 for flaws that can be attacked over the network, and the verdict
cannot be PREFER, or anything but AVOID while a critical no-login flaw is open.
Vendor remote access (.70 and .45) and an IT–OT connection (.60 and .40) raise it
by less. Isolated and OT-only networks do not move the score; verified
reachability determines `A`. A missing patch, vendor or certification pillar keeps its
weight and contributes a neutral score of 50.

Default bands are **PREFER ≥80**, **CONDITIONAL 60–<80** and **AVOID <60**.
Mandatory blockers override the numeric band. Unresolved material evidence
produces **VERIFY**. A product with no usable evidence -- unidentified, or
named in advisories with no affected CVE -- is VERIFY across the full range,
with its conservative low end as the headline. A named firmware outside every
published affected range is different: the advisories say none of their CVEs
applies, so exposure is 100 and the patch and vendor record are still scored.
The verdict band reads the score as displayed, to one decimal.
Read the [full scoring explanation](docs/explainers/scoring.html) for unknown
inputs, grouping, floors, missing pillars and policy caps.

## Evidence and limits

Scores support a procurement review; they are not probabilities of compromise
or a certification. Source coverage, firmware matching and declared operating
conditions affect the result. The [benchmark report](docs/benchmark-report.md)
records measurements, their dates and their limits; the
[tool comparison](docs/tool-comparison.md) describes complementary capabilities.

A local installation processes assessments on your machine. The hosted demo
processes queries on its server and uses the advisory data of the date shown at
the foot of each page. A second copy runs on Render from this repository and may
take time to wake on the free plan; see [Render deployment](docs/render-deployment.md)
for configuration, concurrency and build verification. Its
[formula validation](https://retrust-q2tr.onrender.com/formula-check.json)
reports checks against the deployed code and loaded data.

## Documentation

| Read | For |
| --- | --- |
| [User guide](docs/user-guide.html) | Browser and terminal workflows |
| [Commands](docs/commands.md) | CLI reference, exports and the `retrust` command |
| [Technical manual](docs/manual.md) | Matching, evidence handling, architecture and security |
| [Scoring methodology](docs/explainers/scoring.html) | The RT9 model with worked examples |
| [Benchmark report](docs/benchmark-report.md) | Measurements, dates and limits |
| [Tool comparison](docs/tool-comparison.md) | Scope alongside other security tools |
| [Demo runbook](docs/demo-runbook.md) | An eight-minute presentation walkthrough |
| [Render deployment](docs/render-deployment.md) | Hosting, concurrency and release verification |

## Security

The server answers GET and HEAD only, writes nothing, runs no subprocess and
HTML-escapes every value it renders. Pages load nothing from any other origin and
carry one small script, which suggests product names as they are typed. Every
response has a `default-src 'none'` content security policy that allows only that
script, by its hash, and every page works without it. It is intended for a local workstation and has no
authentication; do not expose it to an untrusted network. Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `retrust/` | Application, scoring engine, CLI and web interface |
| `tests/` | Automated regression tests and fixtures |
| `docs/` | Guides, methodology, benchmarks and presentation material |
| `examples/` | Sample candidate lists, bills of materials and buyer queries |
| `scripts/` | Deployment build and real-data smoke checks |
| `tools/` | Documentation builders, screenshot capture and benchmark utilities |
| `.github/` | Test workflow and contribution templates |

Downloaded sources, local databases, reports and caches are ignored by Git.
See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, checks and file placement,
and [CHANGELOG.md](CHANGELOG.md) for notable changes.

Apache-2.0 — see [LICENSE](LICENSE).
