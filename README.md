# ReTrust

**Check industrial equipment for known security flaws before you buy it.**

[![Tests](https://github.com/MRALPHA20/retrust/actions/workflows/tests.yml/badge.svg)](https://github.com/MRALPHA20/retrust/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-success)](pyproject.toml)

ReTrust is for people who buy controllers, switches and other operational
technology (OT). Give it a product, an order number or a whole purchase list. It
reads the public security advisories and tells you what is wrong with each
product, which firmware to order and what to ask the supplier.

**[Try it in the browser](https://retrust-preview.vercel.app)** ·
[Quick start](#quick-start) ·
[How purchase planning works](docs/purchase-planning.md) ·
[How the score works](docs/scoring.md) ·
[All documentation](docs/README.md)

![A purchase plan: seven products, the firmware to order for each, and how many flaws that firmware removes](docs/assets/plan-firmware.png)

## Why it exists

Industrial equipment stays in service for many years, and the easiest time to
choose something safer is before the order is placed. The information needed for
that choice is public, but it is written one advisory at a time. A buyer has a
product and a price, not a list of advisories.

ReTrust turns it round. It starts from the product on the quote, finds the
advisories that apply to that order number and firmware, and shows the evidence
behind each result.

## Plan a purchase

A plant is bought as a list, not one product at a time. ReTrust answers two
questions about that list.

**1. Which firmware should the order ask for?**
An advisory says which versions are affected. ReTrust reads all of them together
for one product and finds the earliest version that fixes every flaw an update
can fix. If some flaws stay open, it says how many and why.

**2. Which flaws do the products share?**
Different vendors often build on the same software libraries, so products from
several vendors can carry the same flaw.

The example list has 7 products and 49 devices from 5 vendors. One published
flaw, CVE-2021-3712, affects 19 of those 49 devices. With the suggested firmware,
no two products on the list share a flaw any more.

![Flaws shared between products, with "cleared" where the suggested firmware removes them](docs/assets/plan-shared-flaws.png)

Run the same example yourself:

```bash
python3 -m retrust.cli plan examples/plant.csv            # the plan
python3 -m retrust.cli plan examples/plant.csv --clauses  # plus wording for the order
```

[Purchase planning](docs/purchase-planning.md) explains the list format, the full
result, how each version is worked out and what the plan cannot tell you.

## Check one product

Every result starts with one verdict and the reason for it.

| Verdict | Meaning |
| --- | --- |
| **PREFER** | Score of 80 or more. The evidence supports buying it. |
| **CONDITIONAL** | 60 to below 80. Buy it only after dealing with the listed problems. |
| **AVOID** | Below 60, or blocked by a rule that no score can cancel. |
| **VERIFY** | Something important is still unknown. ReTrust shows a range and what to check. |

If attackers already use a flaw that this firmware does not fix, the product is
shown as **Blocked**, with the flaw and its source:

![A blocked product, with the known-exploited flaw that caused it](docs/assets/check-product.png)

You can then add what only you know, such as whether the device faces the
internet, and the score changes with your answers. From the same page you can see
alternatives, past notices and questions to send the supplier.

## Compare products

Put up to 12 products side by side, best result first, and download the
comparison as a report, a spreadsheet or JSON.

![Three products compared, each with a verdict, a score and the main reason](docs/assets/compare-products.png)

## Quick start

You need **Python 3.10 or later** and Git. ReTrust uses no other packages.

```bash
git clone https://github.com/MRALPHA20/retrust.git
cd retrust
python3 -m retrust.cli setup    # downloads the public data, once
python3 -m retrust.cli serve    # then open http://127.0.0.1:8765/
```

After setup it works offline, and nothing you enter leaves your computer.

The same checks work in the terminal:

```bash
python3 -m retrust.cli search S7-1500
python3 -m retrust.cli score --order-number 6ES7518-4AX00-1AB0 --version 3.1.6
python3 -m retrust.cli shell    # a menu, if you prefer one
```

The [command reference](docs/commands.md) covers comparisons, exports and the
shorter `retrust` command.

## How the score works

1. Find the product and keep only the advisories that apply to its firmware.
2. Check the blockers, such as a flaw attackers already use.
3. Measure exposure: how likely each flaw is to be used, how serious it is,
   whether an attacker can reach it and what it would do to the process.
4. Combine exposure (60%) with patch availability (20%), vendor practice (15%)
   and certification evidence (5%).

The number of flaws is never scored on its own. A vendor that reports its flaws
openly should not lose to one that stays silent. The full formula, with every
constant, is in [How the score works](docs/scoring.md).

## Where the data comes from

| Source | Used for |
| --- | --- |
| CISA industrial control system advisories (CSAF) | Affected products, versions and fixes |
| CISA Known Exploited Vulnerabilities (KEV) | Flaws already used in attacks |
| EPSS | The estimated chance of a flaw being used in the next 30 days |
| ISASecure and Common Criteria lists | Security certificates |
| US sanctions and FCC lists | Restricted suppliers |

On 24 December 2026 that came to 4,066 advisories covering 12,869
vulnerabilities. Every page and report shows the date of its data.

## Limits

- A score supports a decision. It is not a certificate or the chance of being
  attacked.
- ReTrust knows only what has been published. No known flaws does not mean no
  flaws.
- It does not scan your network or test the equipment. Answers about your site
  are yours, and are recorded in the report as yours.
- The weights are design choices, not proven constants. The
  [benchmark report](docs/benchmark-report.md) says what was measured and what
  was not.

## Documentation

| Read | For |
| --- | --- |
| [Purchase planning](docs/purchase-planning.md) | List format, results, method and limits |
| [How the score works](docs/scoring.md) | The formula and the rules for each verdict |
| [Commands](docs/commands.md) | Every command, export and option |
| [Technical manual](docs/manual.md) | Matching, evidence handling, design and security |
| [Benchmark report](docs/benchmark-report.md) | Measurements, dates and limits |
| [Tool comparison](docs/tool-comparison.md) | How it fits beside other security tools |
| [Demo runbook](docs/demo-runbook.md) | An eight-minute walkthrough |
| [Changelog](CHANGELOG.md) | What changed |

## Project layout

| Path | Contents |
| --- | --- |
| `retrust/` | The application: matching, scoring, planner, commands and website |
| `tests/` | Automated tests and their sample data |
| `docs/` | Guides, method and measurements |
| `examples/` | Sample purchase lists and parts lists |
| `scripts/`, `tools/` | Build, check and document scripts |

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, tests and where changes belong.
Please report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.
The website is read-only and has no sign-in, so run it on your own computer
and not on an untrusted network.

Licensed under [Apache-2.0](LICENSE).
