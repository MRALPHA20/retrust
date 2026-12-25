# ReTrust benchmark report

Measured 24 December 2026 under the RT9 scoring model. Command timings are older
and marked as such. These are internal measurements, not independent accuracy
validation or a comparison against competing tools.

## Data snapshot

Every figure below comes from this snapshot, which the assessments record as their provenance:

| Source | Content | Published |
|---|---|---|
| CISA OT advisories (CSAF 2.0) | 4,066 advisories, 30,435 product entries, 850 vendors, 12,869 CVEs | newest 2026-12-17 |
| CISA KEV | 1,867 entries, 125 of them in this corpus | 2026-12-23 |
| FIRST EPSS | 12,845 scores | 2026-12-23 |
| FIRST EPSS history | 70 daily snapshots | to 2026-12-14 |
| LEV estimates | 12,814 CVEs with enough history to estimate | 2026-12-24 |

## Resolution and range coverage

| Measurement | Result |
|---|---:|
| Ranges decided | 28,633 / 30,133 (95.02%) |
| Coverage after excluding 559 serial/revision/date-dependent ranges | 28,633 / 29,574 (96.82%) |
| Unhandled ranges | 941 |
| Source-advisory recovery precision | 3,988 / 3,994 answered (99.85%) |
| Source-advisory recovery recall | 3,988 / 4,000 attempted (99.70%) |
| Authored buyer queries | 20 / 21 (95.24%) |

The deterministic round-trip sample comes from the same corpus used by the resolver. Queries remove parenthetical text and punctuation, lowercase names and retain their first four words. **The original order number is also supplied when available.** Success means the originating advisory is among the returned matches. Extra incorrect matches are not separately penalized. Six answered queries missed their source and six abstained.

By method: order number 1,372/1,372; normalized name 2,576/2,582; token subset 40/40. The small authored buyer set is not an independent holdout; its known miss is “Belden RS switches,” which abstains. Range coverage measures parser decisions, not correctness against independently labeled affected firmware. Confidence values are heuristic, not calibrated probabilities.

## Identifier coverage

CPE occurs on 60 entries (0.20%). Declared order numbers occur on 8,933 (29.35%); recovered numbers add 1,365 (4.48%), totaling 10,298 (33.84%). Declared order numbers are about 149 times more available than CPE **in this corpus**. This does not measure scanners' identifier coverage, fingerprinting accuracy or performance.

## Runtime

| Local command | Median | P95 |
|---|---:|---:|
| Search S7-1500 | 158.94 ms | 182.89 ms |
| Assess ABB AC 800M | 504.63 ms | 542.52 ms |
| Assess Siemens by order number | 507.79 ms | 530.17 ms |
| Compare ABB/Moxa, 300 samples | 544.69 ms | 570.74 ms |

Twenty serial fresh CLI processes per case, after one warm-up; warm OS cache; stdout discarded; wall time includes startup. P95 uses nearest rank. Shared Linux 6.18.12 development machine, AMD Ryzen 5 5500U, 12 logical CPUs, Python 3.13.9; 43,016,192-byte database (the 28 September 2026 snapshot; timings have not been repeated on the current data). These are neither concurrent-load measurements nor cross-tool benchmarks. Commands and environment are retained in [latency.json](benchmarks/latency.json).

## Historical diagnostic

At the 2022-01-01 cutoff, 5,848 products were scored from the advisories published before it, then compared with what was disclosed afterwards. With 1,000 seeded permutations:

| Comparison | Spearman rho |
|---|---:|
| Score versus later CVE count, all products | +0.101 (p=0.001) |
| Same, within vendor (3,822 products, 21 vendors) | +0.120 (p=0.001) |
| Same, within vendor, excluding Siemens | -0.242 |
| Score versus CVE count before the cutoff | -0.498 |
| CVE count before versus after the cutoff | +0.186 |

The associations with later disclosure are weak and their direction differs between vendors (13 negative, 8 positive), so they do not show that the score predicts anything. Siemens bundles hundreds of upstream CVEs into single advisories and dominates any count-based outcome. The stronger link to earlier CVEs is expected: a product with more serious published flaws scores lower. 25 products were gated AVOID at the cutoff, and 5,823 of the 5,848 assessments would need verification; the correlations use their conservative low ends, not completed assessments. Only two products across two vendors qualify for the later-KEV outcome, too few to say anything about exploitation.

This does not validate prediction of compromise. The current run covers one cutoff; the historical multi-cutoff figures have not been rerun for this release. Current evidence support and future risk prediction are different claims.

## Reproduce

```sh
python3 -m retrust.cli eval --sample 4000 --json evaluation.json
python3 -m retrust.cli backtest --cutoff 2022-01-01 --permutations 1000 --json backtest.json
python3 tools/benchmark_latency.py --output latency.json
python3 -m pytest -q
bash scripts/smoke.sh
```

The latest functionality verification, 24 December 2026, recorded 1,222 passing automated tests and 97 of 98 passing real-data smoke checks (the other needs the certification lists, which the test machine could not download), including regression guards against injection, SSRF and decompression-bomb inputs. Full benchmark evidence: [evaluation JSON](benchmarks/evaluation.json), [evaluation text](benchmarks/evaluation.txt), [backtest JSON](benchmarks/backtest.json), [backtest text](benchmarks/backtest.txt). They are the raw output of the 24 December runs, and the commands above reproduce them.

Database SHA-256: `5f91b733a6964219f41666eae71942b98a149382e6cd0f2db2e71e916f0cc1c9`.

Next validation should use independently labeled product/version pairs, count extra returned matches, evaluate abstention quality and involve procurement users. Source freshness and corpus composition can change every result.
