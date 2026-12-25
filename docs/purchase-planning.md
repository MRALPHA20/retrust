# Purchase planning

`retrust plan` takes the list of equipment you are about to buy and answers two
questions about it:

1. Which firmware should the order ask for, for each product?
2. Which known flaws do the products share?

It also drafts the wording for the order. In the browser this is the
**Plan a purchase** page, where **Try the example plant** opens the example used
below.

- [The list](#the-list)
- [The plan](#the-plan)
- [How the firmware is worked out](#how-the-firmware-is-worked-out)
- [Flaws your products share](#flaws-your-products-share)
- [Wording for the order](#wording-for-the-order)
- [What the plan cannot tell you](#what-the-plan-cannot-tell-you)

## The list

A CSV or JSON file, or rows pasted into the page. This is
[examples/plant.csv](../examples/plant.csv):

```csv
quantity,vendor,product,firmware,order_number,zone,network_exposure
4,Siemens,,3.0.1,6ES7518-4AX00-1AB0,Mixing line,
12,Schneider Electric,Modicon M340,,,Packing line,
14,Siemens,,4.1.3,6GK5308-2FL10-2AA3,Plant backbone,
6,Mitsubishi Electric,CC-Link IE TSN Industrial Managed Switch,,,Mixing line,
2,Siemens,,,6GK5615-0AA00-2AA2,Remote site link,internet_ot
3,Hitachi Energy,RTU500 series CMU Firmware,,,Substation,
8,Moxa,EDS-405A,,,Packing line,
```

| Column | What to put in it |
| --- | --- |
| `vendor` and `product` | The names on the quote |
| `order_number` | The manufacturer's order number. It can replace the product name |
| `firmware` | The version on the quote, if you have it |
| `quantity` | Number of units. Blank means 1 |
| `zone` | Where it goes, in your own words. Optional |
| `network_exposure` | How it is connected: `isolated`, `ot_only`, `remote_vendor`, `it_ot` or `internet_ot`. Optional |

Common names from a purchasing export also work, such as `manufacturer`, `qty`,
`part number` and `location`. A list can hold up to 200 lines. If a product is
not found, the plan says so on its line and carries on with the rest.

## The plan

```bash
python3 -m retrust.cli plan examples/plant.csv
```

![The plan in the browser: firmware to order for each line, flaws now and flaws left](assets/plan-firmware.png)

These are the results for the example with data fetched on 24 December 2026:

| Line | Product | Units | Order firmware | Flaws now | Flaws left | Why some are left |
| ---: | --- | ---: | --- | ---: | ---: | --- |
| 1 | Siemens S7-1500 CPU 1518-4 PN/DP MFP, now 3.0.1 | 4 | 3.1.6 or later | 26 | 16 | Published as affecting every version |
| 2 | Schneider Electric Modicon M340 | 12 | SV3.70 or later | 48 | 17 | 16 affect every version, 1 needs a person to read it |
| 3 | Siemens SCALANCE X308-2, now 4.1.3 | 14 | 4.1.9 or later | 17 | 3 | Published as affecting every version |
| 4 | Mitsubishi Electric CC-Link IE TSN switch | 6 | Later than 03 | 4 | 2 | No fixed version published |
| 5 | Siemens SCALANCE S615 | 2 | 8.3 or later | 116 | 2 | Published as affecting every version |
| 6 | Hitachi Energy RTU500 CMU firmware | 3 | 13.9.2 or later | 65 | 1 | Published against an older release |
| 7 | Moxa EDS-405A | 8 | Later than 3.8 | 10 | 0 | |

Read line 5 like this: 116 known flaws are published against this router. Ask
for firmware 8.3 or later and 2 of them remain, because the vendor says those 2
affect every version. Those are the ones to ask the supplier about.

When no firmware is given, "flaws now" counts every flaw published against the
product.

## How the firmware is worked out

An advisory says which versions are affected, for example "all versions before
3.1.6". A product can have dozens of advisories, each with its own range.

For each product ReTrust:

1. Collects the affected range of every known flaw.
2. Finds, for each flaw, the point after which that range no longer applies.
3. Takes the latest of those points. From there on, none of the flaws that an
   update can fix still applies.
4. Writes the version the way the vendor writes it, so the supplier can look it
   up. That is why the Modicon line says `SV3.70`.

The answer has to hold for later versions too. If a newer branch is affected
again, the target moves past it.

"Later than 3.8" means the advisory says 3.8 and earlier are affected and that a
fix exists, but does not name the fixed version. Ask the supplier which one it
is.

Some flaws cannot be cleared by asking for a version. ReTrust counts them and
gives the reason:

| Reason | What to do |
| --- | --- |
| Published as affecting every version | Ask the supplier how to protect it and when a fix is planned |
| No fixed version published | Ask the same |
| Affected versions need a person to read them | Open the advisory. Its wording is not a plain version range |
| Published against an older release | Ask the supplier to confirm the new release is not affected |

Versions are compared only within one product. A firmware number on a switch
says nothing about a controller.

## Flaws your products share

A flaw in a common software library can be present in products from several
vendors. If it is attacked, all of them need attention at the same time.

![The shared flaws table: one column per flaw, "cleared" where the suggested firmware removes it](assets/plan-shared-flaws.png)

In the example, before any firmware is changed:

| Flaw | Devices | Vendors |
| --- | ---: | ---: |
| CVE-2021-3712 | 19 of 49 | 2 |
| CVE-2024-3596 and 2 more | 16 of 49 | 1 |
| CVE-2022-4304 | 13 of 49 | 3 |
| CVE-2022-0778 | 11 of 49 | 3 |
| CVE-2022-1292 | 8 of 49 | 2 |
| CVE-2023-0286 | 7 of 49 | 2 |

With the suggested firmware, no flaw is left on two lines at once. One of them,
CVE-2022-4304, is still open on the Mitsubishi switch alone.

This list was picked to show sharing between vendors. On an ordinary list, most
shared flaws are between products of the same vendor.

## Wording for the order

```bash
python3 -m retrust.cli plan examples/plant.csv --clauses
```

This adds draft sentences for each line. For line 7:

> 7a. The supplier shall deliver the Moxa EDS-405A with firmware later than 3.8,
> and confirm in writing the version installed on delivery and that it is not
> affected by CVE-2019-6557, CVE-2019-6524, CVE-2019-6522 and 7 more listed in
> the attached assessment.
>
> 7b. The supplier shall notify the buyer within [number] days of any new
> security advisory that affects the Moxa EDS-405A, and provide security updates
> for at least [number] years from delivery.

When some flaws stay open, another sentence asks the supplier to state whether
the product is affected, how to protect it and when a fix is planned.

It is a draft for whoever writes the contract. Fill in each `[number]` first.

To keep the plan or attach it to the order:

```bash
python3 -m retrust.cli plan examples/plant.csv --clauses --html plan.html
python3 -m retrust.cli plan examples/plant.csv --json plan.json
```

## What the plan cannot tell you

- The firmware comes from published ranges. It means no advisory ReTrust knows of
  applies from that version, not that the version has no flaws.
- A shared flaw means the same published weakness is in each product. It does not
  prove that one attack could reach all of them.
- It does not check that the version suits your machine, your project files or
  your safety approval. Ask the engineer who will run it.
- Data changes. Run the plan again before the order is signed.

The code is in [retrust/plan.py](../retrust/plan.py) and its tests are in
[tests/test_plan.py](../tests/test_plan.py).
