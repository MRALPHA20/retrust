# Changelog

Notable changes to the ReTrust software are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Scoring-model versions (RT6, RT9 and so on) are versioned separately and
described in [How the score works](docs/scoring.md). A score
carries its model version, so results stay comparable across software releases.
This file records the software.

## [Unreleased]

### Added

- Guides that read on GitHub: [purchase planning](docs/purchase-planning.md) with
  a full example, and [how the score works](docs/scoring.md). The front page is
  shorter and has pictures of the current website.
- `retrust plan` and the **Plan a purchase** page: the firmware to order for each
  product on a purchase list, the published flaws those products share, and draft
  wording for the order. Mistyped product names now get suggestions. Lists accept `quantity` and `zone` columns.
- Product boxes suggest manufacturers and models while a name is typed. This is
  the one script on the pages. The content security policy allows it by its hash
  and every page works without it.
- A white and a dark version of every page, white unless the reader switches.
- An issue-template config so GitHub offers private vulnerability reporting
  before a blank issue, as `SECURITY.md` asks, plus a link to the
  documentation index.

### Changed

- The website is simpler. The menu has four pages instead of eleven and always
  fits the window, so it no longer jumps back to its top after a click. A
  product's alternatives, supplier questions and past notices are tabs on its own
  page and keep the answers given. The result page shows the verdict, two site
  questions and what is left to check, with the working in one fold. Every earlier address still works.
- Scoring model RT9. Equipment declared directly on the Internet scores lower,
  cannot be PREFER, and stays at AVOID while a critical no-login flaw is open;
  vendor remote access and an IT–OT connection lower the score by less. RT8
  scored them all like an isolated network. Left blank, the low end of the
  range assumes direct Internet. Patch and vendor evidence is measured
  on the product's whole advisory record, so firmware that only removes flaws no
  longer scores worse. Weights and bands are unchanged.
- An AVOID that comes from a purchase blocker shows "Blocked" and the reason in
  place of a number, on the website and in its reports.
- Supplier screening names the two companies the FCC added in 2026, and the
  built-in IEC 62443 entries follow the current Siemens certificate and Rockwell list.
- `retrust doctor` reports the data inside a restored snapshot instead of calling
  its feeds missing.
- Package metadata names the authors as the LICENSE copyright line does,
  rather than publishing contributors' personal addresses, and declares the
  Python versions, environments and audiences the project supports.

## [0.1.0] - 2026-10-30

First release. The software is feature-complete for procurement review.
Version 0 signals that the command-line surface, the HTTP routes and the export
schemas may still change without a major-version bump.

### Added

- Product assessment from public advisory evidence, resolving a candidate by
  manufacturer order number or vendor and model, narrowing scope by firmware,
  and producing a verdict with the inputs and gaps behind it.
- The RT8 scoring model: concentrated exposure over the top three review units,
  combined with patch capability, vendor practice and certification evidence.
  Mandatory blockers override the numeric band and unresolved material evidence
  produces VERIFY rather than a lower score.
- Three interfaces over one scoring engine: a read-only local web workspace, a
  command line, and an interactive terminal menu.
- Evidence exports in HTML, JSON, CSV and VEX, plus generated supplier
  questions and a reproducible assessment vector recording the scoring version,
  declared context and data snapshot.
- Shortlist comparison, alternatives, advisory timeline, vendor profile,
  response priority and exploitation-estimate views.
- Data acquisition from CISA OT CSAF advisories, KEV and EPSS, with digest and
  signature verification as a separate explicit step that reports origin and
  content independently.
- An independent all-product formula validator that Render runs on every build
  against freshly fetched data, refusing the deployment if any product fails.
- Reproducible evaluation and backtest commands, with retained measurements and
  their limits in the benchmark report.
- `SECURITY.md` with the private reporting channel, scope and the server's
  design assumptions. `CODE_OF_CONDUCT.md` and this changelog.

### Security

- The server answers GET and HEAD only, reads no request body, writes nothing,
  runs no subprocess and never uses a request path as a filename. Every value
  reaching a page is HTML-escaped.
- Pages carry no JavaScript and load nothing from any origin, under a
  `default-src 'none'` content security policy, with no caching and no framing.
- On a loopback bind the `Host` header must name the machine, which refuses
  DNS-rebinding attempts to read the local index.
- Regression tests cover injection, server-side request forgery and
  decompression-bomb inputs.

### Notes on the history

A "Control Room" interface redesign was built on a branch, merged and then
reverted before this release. The commits remain in the history, so a reader
browsing the log will find an interface that is deliberately not in the tree.
The shipped interface is the one documented here and shown in the README.

Earlier development history predates this changelog and is recorded in the Git
log.

[Unreleased]: https://github.com/MRALPHA20/retrust/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/MRALPHA20/retrust/releases/tag/v0.1.0
