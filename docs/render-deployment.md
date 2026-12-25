# Deploy ReTrust on Render

The repository includes a `render.yaml` Blueprint for a free Python web service
in Singapore. Render needs permission to read
the repository; the deployed application is reachable at its assigned HTTPS URL.

## Create the service

1. Sign in to Render and choose **New > Blueprint**.
2. Select the ReTrust repository and the branch containing `render.yaml`.
3. Review the free service and deploy it.
4. Wait for the build and `/healthz` check to pass, then open the service URL.

For a manually configured web service, use:

| Setting | Value |
| --- | --- |
| Runtime | Python 3.13 |
| Build command | `bash scripts/render-build.sh` |
| Start command | `python -u -m retrust.cli serve --host 0.0.0.0 --port "$PORT"` |
| Health check | `/healthz` |
| Instance | Free |
| Environment | `RETRUST_HOSTED=1`, `RETRUST_BUILD_LEV_HISTORY=1`, `PYTHONUNBUFFERED=1` |

## Data and updates

The build downloads public advisory and supporting sources, builds SQLite,
and loads historical EPSS for the exploitation-estimate page. Initial builds
can take several minutes. Set `RETRUST_BUILD_LEV_HISTORY=0` to skip the history;
that page will then explain that its required data is missing.

The data is part of the deployment. Requests only read it, and downloads are
made in memory, so a restart needs no persistent disk.

`render.yaml` tracks `main`, so every push to `main` rebuilds the service. The
build fetches all the public data again and can take a while on the free plan.
Hosted figures can therefore differ from the ones in these guides. The dates are
at the foot of every page.

```bash
make deploy      # run the tests, then push main
make live        # compare the live build with the local one
```

If a push changes nothing live, look at **Settings > Build & Deploy > Branch** in
Render. The setting there wins over the file. For a presentation, a local copy
is safer: same numbers and no waiting for the service to wake.

New deployments return the deployed Git commit in the `X-ReTrust-Revision`
HTTP response header (from Render's `RENDER_GIT_COMMIT`). Compare that header
on `/healthz` with `git rev-parse HEAD` to verify the exact code revision.

The app has no accounts or saved procurement projects. Hosted assessments are
processed on Render, and requests pass through Render's infrastructure. Run
the local version for confidential procurement inputs. The hosted UI labels
its processing location explicitly.

## Limits and checks

The free service sleeps after 15 idle minutes and can take about a minute to
wake. Open it before a presentation. The server uses eight concurrent request
workers by default. Each request opens its own read-only advisory and screening
database connections and closes them in the same worker. It admits at most
16 active or queued requests at that setting; excess requests receive HTTP 503
with `Retry-After: 2`. Two extra request handlers serve health checks and prompt busy responses while all eight calculation slots are occupied. The TCP listen backlog is 64. `--workers` accepts 1–32;
worker count alone does not increase the instance's CPU or memory allocation.

Identical alternatives and exploitation-history page requests share one computation
and immutable HTML in memory. The cache holds at most 16 entries and 2 MiB,
keyed by complete input snapshot, date, page and product/firmware arguments.
Assessment results, comparison exports and operator answers are not cached.
The history page computes its corpus fraction with SQL rather than loading
all estimates for each visitor. Browsers still receive Cache-Control: no-store.

Weight sensitivity measures the evidence once and varies only the exponents,
so comparison reports do not rerun the complete vulnerability analysis 300
times per candidate. Concurrent-load verification should include scoring,
comparison downloads and health requests together, with no retries concealing
5xx failures. Record the tested user count and latency; free-instance capacity
is finite even though independent readers prevent requests from blocking each
other behind one shared SQLite connection.

The hosted surface is strictly read-only: the server answers GET requests only
and routes each one through an explicit table of read pages -- search, scoring,
comparison, the advisory views and `/healthz`. None of the commands that fetch
from the network or change state (`provider`, `setup`, `refresh`, `snapshot`,
`ingest`) is wired into it; that work runs only on the command line, so the
public URL cannot be driven to fetch a URL or alter the index.

After deployment check search, an order-number assessment, comparison, all
three comparison downloads, the advisory timeline and exploitation estimates.
`/healthz` must return `ok`. No project data directory, local scoring override,
credentials, generated reports or chat transcript is included in Git commits.

References: [Render web services](https://render.com/docs/web-services),
[Blueprint configuration](https://render.com/docs/blueprint-spec),
[free instance limits](https://render.com/docs/free).

## Formula verification on every deployment

After loading current advisory and exploitation data, the build runs
python -m retrust.formula_check. It recalculates every indexed vendor/model
under five scenarios: reachable, minor impact, verified blocked, unknown inputs,
and an unverified fix claim. Expected factor products, top-three concentration,
exposure safety, geometric score, caps and verdict precedence are checked
independently. Any arithmetic mismatch stops deployment.

The result is available at /formula-check.json and is tied to the source build
and complete input fingerprint. An unresolved product remains unscored and is
counted explicitly; passing the check does not establish predictive accuracy.
Assessment and comparison requests always recalculate their results from the
submitted inputs. The public-page cache covers only alternatives and history.

Firmware-specific alternatives pages recalculate their subject assessment but
share the same public candidate-list computation when the canonical family,
exclusions, scoring configuration and source snapshot agree. Candidate lists
contain no operator assertions or selected firmware. They use the same bounded
cache; each page receives separate decoded records.

Repeated firmware-range comparisons reuse at most 2,048 deterministic tri-state
results, keyed by both the exact advisory range and supplied firmware. True,
False and Unknown remain distinct. This avoids reparsing the same range across
hundreds of model variants; changed inputs are evaluated separately. It does
not cache assessment scores or operator answers.
The immutable parsed firmware and range representations also have independent
2,048-entry limits. Their keys include the exact source text, so changing a
version or advisory range cannot reuse a decision made for different inputs.
