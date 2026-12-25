# How the score works

This page describes scoring model **RT9**. A score goes from 0 to 100 and a
higher score is better. It supports a buying decision. It is not the chance of
being attacked.

## The order of the checks

1. Find the product and keep only the advisories that apply to its firmware.
2. Check the **blockers**. A blocker gives AVOID, whatever the score.
3. Measure **exposure** from the three flaws that matter most.
4. Combine exposure with the patch, vendor and certification evidence.
5. If something important is unknown, show a range and give **VERIFY**.

## Verdicts

| Verdict | Score |
| --- | --- |
| PREFER | 80 or more |
| CONDITIONAL | 60 to below 80 |
| AVOID | below 60, or blocked |
| VERIFY | a range, because an important answer is missing |

The verdict uses the score as shown, to one decimal place.

The blockers are:

- a flaw that attackers already use, ransomware included, unless this firmware is
  shown to fix it;
- a critical flaw that is likely to be attacked and has no fix;
- a supplier on a US sanctions, export-control or FCC list.

Flaws reported only in software bundled with the product are listed for review
and do not block it.

A published fix does not lift the block. The firmware that contains it has to be
the one being bought. Built-in passwords that cannot be removed do not block a
product, but it cannot be PREFER.

## The formula

```text
Z = T × I × A × H × U                       one flaw
R = min(1, Z1 + 0.20 Z2 + 0.10 Z3)          the three largest
E = 100 × (1 − R)                           exposure, higher is safer
S = E^0.60 × P^0.20 × V^0.15 × C^0.05       the score
```

### For each flaw

| Part | Question | Value |
| --- | --- | --- |
| **T** threat | How likely is it to be used? | The highest of KEV, LEV, EPSS and the floor below |
| **I** severity | How serious is it? | CVSS base score divided by 10 |
| **A** access | Can an attacker reach it? | 1 if yes, 0 if every path is checked and blocked, a range if unknown |
| **H** harm | What would it do to the process? | Safety 1, loss of control 0.8, recoverable stop 0.5, minor 0.2, none 0 |
| **U** unfixed | Is this firmware affected? | 1 if affected and not fixed, 0 if verified fixed or not affected, a range if unknown |

KEV is the list of flaws already used in attacks. EPSS estimates the chance of
use in the next 30 days. LEV estimates whether a flaw has been used in the past.

### The threat floor

EPSS looks 30 days ahead, but a controller stays in service for years. So T never
goes below a floor, set by how the flaw is reached and how the equipment is
connected:

| How the flaw is reached | Isolated or OT only | Office network connected | Vendor remote access | Directly on the internet |
| --- | ---: | ---: | ---: | ---: |
| Over the network, no login and no user action | 0.50 | 0.60 | 0.70 | 0.90 |
| Over the network, any other | 0.30 | 0.40 | 0.45 | 0.60 |
| From a neighbouring network | 0.30 | 0.30 | 0.30 | 0.30 |
| On the device itself | 0.15 | 0.15 | 0.15 | 0.15 |
| By physical access | 0.05 | 0.05 | 0.05 | 0.05 |

Equipment directly on the internet also cannot be PREFER, and stays at AVOID
while a critical flaw that needs no login is open. If the connection is not
known, the low end of the range assumes the internet. An isolated network gives
no bonus, because a laptop inside the plant can still reach the device.

### For the product

| Part | Weight | Evidence |
| --- | ---: | --- |
| **E** exposure | 0.60 | The three largest flaws, from the formula above |
| **P** patches | 0.20 | Whether the vendor publishes fixes, over the product's whole record |
| **V** vendor | 0.15 | Whether the vendor publishes its own advisories, and how complete they are |
| **C** certificates | 0.05 | IEC 62443 (ISASecure) and Common Criteria |

The parts are multiplied, so good patches cannot hide dangerous exposure. If P, V
or C is missing it counts as a neutral 50.

## A worked example

One flaw has T 0.6, I 1, A 1, H 0.8 and U 1, so Z = 0.48. The next two are 0.20
and 0.10.

```text
R = 0.48 + 0.20 × 0.20 + 0.10 × 0.10 = 0.53
E = 100 × (1 − 0.53) = 47
```

With P 70, V 80 and C 60, the score is 55.8. That is below 60, so the verdict is
AVOID.

## When something is unknown

An unknown answer is never guessed. It becomes a range from the worst case to the
best case, the verdict is VERIFY, and the result lists what to check. A product
with no usable evidence is VERIFY over the full range, with the low end shown
first.

If the firmware is outside every published affected range, no known flaw applies
and exposure is 100. The patch and vendor evidence still count.

## What is a choice and what is measured

The weights, the harm values, the floors and the verdict limits are design
choices. They have not been proven to predict attacks. An automatic check
recalculates every indexed product and stops a deployment if the arithmetic is
wrong. That shows the formula is applied correctly, not that it is right.

More detail:

- [Technical manual](manual.md), for matching, grouping and every rule
- [Scoring PDF](ReTrust-Scoring-Explained.pdf), to print
- [Benchmark report](benchmark-report.md), for what has been measured
