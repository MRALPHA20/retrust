"""Score a whole list of candidates in one run.

The interactive commands answer "should we buy this?". This one answers the
question a procurement team actually arrives with: "here are the ninety items
on next quarter's bill of materials -- which ones need a human to look at?"

Input is a CSV or JSON list with whatever a requisition already holds:

    vendor,product,version,order_number
    Siemens,SIMATIC S7-1500,3.1.6,
    ,,,6ES7518-4AX00-1AB0
    Schneider Electric,Modicon M340,,

Output is machine-readable, and the exit code reflects the worst verdict found,
so this drops into CI or a procurement pipeline as a gate rather than something
somebody has to read and interpret.
"""

import csv
import io
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path

from . import identity

# Accepted column names, so a real requisition export needs less reshaping.
COLUMN_ALIASES = {
    "vendor": {"vendor", "manufacturer", "supplier", "make", "brand"},
    "product": {"product", "model", "name", "description", "item", "part"},
    "version": {"version", "firmware", "fw", "firmware_version", "revision"},
    "order_number": {"order_number", "order no", "orderno", "mlfb", "part_number",
                     "partnumber", "part no", "catalog", "catalogue", "sku",
                     "article", "article_number"},
}

# Site evidence uses the same vocabulary as the single-product assessment.
OWNER_FIELDS = ('network_exposure', 'assessment_type', 'consequence', 'interface',
                'prerequisites', 'remediation')
COLUMN_ALIASES.update({name: {name} for name in OWNER_FIELDS})

# What `retrust plan` needs beyond the product: how many, and where they go.
PLAN_FIELDS = ('quantity', 'zone')
COLUMN_ALIASES.update(quantity={"quantity", "qty", "count", "units", "number of units"},
                      zone={"zone", "area", "site", "location", "cell", "plant area"})

# Bumped whenever the JSON shape changes in a way a consumer would notice.
SCHEMA_VERSION = 3

# Exit codes, so a pipeline can branch without parsing output.
EXIT_OK = 0
EXIT_AVOID = 1
EXIT_UNASSESSED = 2


def _normalize_column(name):
    """Fold spaces, hyphens and underscores together so "Part Number",
    "part-number" and "part_number" all land on the same key."""
    return "_".join((name or "").strip().lower().replace("-", " ")
                    .replace("_", " ").split())


def _canonical(name):
    key = _normalize_column(name)
    for canonical, aliases in COLUMN_ALIASES.items():
        if key in {_normalize_column(a) for a in aliases}:
            return canonical
    return None


def read_candidates(path):
    """Read a candidate list from CSV or JSON. Returns a list of dicts."""
    source = Path(path)
    if not source.exists():
        raise SystemExit(f"{source} does not exist")

    text = source.read_text(encoding="utf-8-sig")
    rows = []

    if source.suffix.lower() == ".json" or text.lstrip().startswith(("[", "{")):
        try:
            document = json.loads(text)
        except ValueError as error:
            raise SystemExit(f"{source} is not valid JSON: {error}")

        if not isinstance(document, (dict, list)):
            raise SystemExit(f"{source}: expected a JSON candidate list or object")

        # A CycloneDX SBOM is the list a buyer is most likely to already have:
        # the hardware components of a system they are being sold, exported by
        # the integrator's own tooling. Its components map straight onto
        # candidates, so `retrust batch bom.json` works without reshaping.
        if isinstance(document, dict) and (
                document.get("bomFormat") == "CycloneDX"
                or ("components" in document and "specVersion" in document)):
            return _cyclonedx_candidates(source, document)

        raw = document if isinstance(document, list) else document.get("candidates", [])
        if not isinstance(raw, list):
            raise SystemExit(f"{source}: candidates must be a JSON list")
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            # Accept the same column names the CSV path does, and coerce values
            # rather than assuming strings -- a spreadsheet exported to JSON
            # yields bare numbers for model codes.
            row = {k: None for k in QUERY_FIELDS}
            for name, value in entry.items():
                key = _canonical(name)
                if key and value is not None and str(value).strip():
                    row[key] = str(value).strip()
            if any(value for key, value in row.items() if key not in PLAN_FIELDS):
                _validate_context(row, source)
                rows.append(row)
    else:
        rows = _csv_candidates(text, source)

    if not rows:
        raise SystemExit(f"{source} contained no candidates")
    return rows


def parse_pasted(text, source="Your list"):
    """Candidates from text pasted out of a spreadsheet, comma or tab separated.

    A header row is optional. Without one the columns are taken in the order the
    form shows them.
    """
    lines = [line for line in (text or "").splitlines() if line.strip(" ,\t")]
    if not lines:
        return []
    delimiter = "\t" if "\t" in lines[0] else ","
    first = next(csv.reader([lines[0]], delimiter=delimiter))
    if not any(_canonical(name) for name in first):
        lines.insert(0, delimiter.join(PASTED_COLUMNS))
    return _csv_candidates("\n".join(lines), source, delimiter)


PASTED_COLUMNS = ("quantity", "vendor", "product", "firmware", "order_number", "zone")


def _csv_candidates(text, source, delimiter=","):
    rows = []
    reader = csv.DictReader(text.splitlines(), delimiter=delimiter)
    if not reader.fieldnames:
        raise SystemExit(f"{source} has no header row")
    mapping = {name: _canonical(name) for name in reader.fieldnames}
    if not any(mapping.values()):
        raise SystemExit(
            f"{source}: no recognised columns. Expected some of: "
            + ", ".join(sorted(COLUMN_ALIASES)))
    for entry in reader:
        row = {k: None for k in QUERY_FIELDS}
        for name, value in entry.items():
            if (key := mapping.get(name)) and value and value.strip():
                row[key] = value.strip()
        if any(value for key, value in row.items() if key not in PLAN_FIELDS):
            _validate_context(row, source)
            rows.append(row)
    return rows


def _validate_context(row, source):
    from . import score
    tables = dict(network_exposure=score.NETWORK_EXPOSURES,
                  assessment_type=score.ASSESSMENT_TYPES, consequence=score.CONSEQUENCES,
                  interface=score.INTERFACES, prerequisites=score.PREREQUISITES,
                  remediation=score.REMEDIATIONS)
    if row.get('network_exposure') == 'unknown':
        row['network_exposure'] = None
    for field, table in tables.items():
        value = row.get(field)
        if value is not None and value not in table:
            raise SystemExit(f'{source}: invalid {field}: {value!r}. '
                             f'Expected one of: {", ".join(table)}')


def _cyclonedx_candidates(source, document):
    """Candidates from a CycloneDX SBOM's component list.

    Fields per the spec: `supplier.name` (or `manufacturer.name`, or the
    looser `publisher`) is the vendor, `name` the product, `version` itself.
    An `mpn` -- manufacturer part number -- is exactly what this tool calls an
    order number, so it is carried when present. Software-only components
    still resolve where a vendor publishes advisories for them; the ones that
    match nothing surface as "needs review" like any other unresolved row.
    """
    rows = []
    for component in document.get("components") or []:
        if not isinstance(component, dict):
            continue
        supplier = component.get("supplier") or component.get("manufacturer") or {}
        vendor = (supplier.get("name") if isinstance(supplier, dict) else None) \
            or component.get("publisher")
        row = {
            "vendor": str(vendor).strip() if vendor else None,
            "product": str(component.get("name") or "").strip() or None,
            "version": str(component.get("version") or "").strip() or None,
            "order_number": str(component.get("mpn") or "").strip() or None,
        }
        if row["product"] or row["order_number"]:
            rows.append(row)
    if not rows:
        raise SystemExit(f"{source} is a CycloneDX SBOM with no usable "
                         "components: none carries a name or an mpn")
    return rows


QUERY_FIELDS = ("vendor", "product", "version", "order_number")


def to_record(assessment, resolution, stability=None, query=None):
    """Flatten one assessment into a row a spreadsheet or pipeline can read."""
    record = {
        # What was asked for, kept so a stored result can be re-run against a
        # newer index months later. `retrust diff` reads exactly this back; the
        # product label below is what we resolved to, which is not the same
        # thing and cannot be re-queried.
        "query": {field: (query or {}).get(field) or None
                  for field in QUERY_FIELDS},
        "product": assessment.product,
        "verdict": assessment.verdict,
        "score": assessment.score,
        "score_min": assessment.score_min,
        "score_max": assessment.score_max,
        "exposure_min": assessment.exposure_min,
        "exposure_max": assessment.exposure_max,
        "provisional": assessment.provisional,
        "verification": list(assessment.verification),
        "cves": assessment.findings_count
                if assessment.score is not None and assessment.resolved else None,
        "undecided": assessment.undecided_count,
        "confidence": assessment.confidence,
        "network_exposure": assessment.network_exposure,
        "assessment_type": assessment.assessment_type,
        "consequence": assessment.consequence,
        "interface": assessment.interface,
        "prerequisites": assessment.prerequisites,
        "assertions": list(assessment.assertions),
        "remediation": assessment.remediation,
        # The highest single z. Exposure clips at 0, so this is what still
        # separates two products the score has flattened together.
        "worst_flaw": None if assessment.worst_risk is None
                      else round(assessment.worst_risk, 3),
        "vector": assessment.vector,
        "model_version": assessment.vector.split('/')[0] if assessment.vector else None,
        "source_build": identity.build_fingerprint(),
        "data_fingerprint": assessment.vector.rsplit('/DS:', 1)[-1]
                            if '/DS:' in assessment.vector else None,
        "resolved_by": resolution.method if resolution.resolved else None,
        "match_confidence": resolution.confidence if resolution.resolved else None,
        "matched_products": len(resolution.matches),
        "reason": "" if resolution.resolved else resolution.reason,
        "gates": [g["gate"] for g in assessment.gates],
        "gate_detail": "; ".join(g["detail"] for g in assessment.gates),
        # Cautions are first-class evidence (a bundled KEV), not a gate -- a
        # consumer that reads gates but not cautions would miss confirmed
        # exploitation, so they ride in every record shape alongside them.
        "cautions": [c["caution"] for c in getattr(assessment, "cautions", ())],
        "caution_detail": "; ".join(
            c["detail"] for c in getattr(assessment, "cautions", ())),
        "first_party_cves": getattr(assessment, "first_party_count", 0),
        "third_party_cves": getattr(assessment, "third_party_count", 0),
        "pillars": {p.name: round(p.score, 1) for p in assessment.pillars
                    if p.scored or p.name == "Evidence quality"},
    }
    if stability is not None:
        record["robust"] = None if stability.gated or not stability.samples else round(stability.agreement, 3)
        record["stability_samples"] = stability.samples
        record["gated"] = stability.gated
    return record


def to_detail(assessment, resolution, findings=(), stability=None,
              top_cves=10, top_matches=10, query=None):
    """One assessment with its full evidence, for `score --json`.

    A superset of to_record: every field there appears here with the same name
    and meaning, so a consumer can read either output with one parser. The
    extras are the things a single-product view can afford to carry -- the
    evidence line behind each pillar, the citation behind each gate, and the
    most significant CVEs.
    """
    record = to_record(assessment, resolution, stability, query)

    record["pillars"] = [
        {"name": p.name, "score": round(p.score, 1) if p.scored else None,
         "coverage": round(p.coverage, 3), "evidence": list(p.evidence),
         "scored": p.scored and p.name != "Evidence quality"}
        for p in assessment.pillars
    ]
    record["gates"] = [dict(g) for g in assessment.gates]
    record["notes"] = list(assessment.notes)
    record["paths"] = assessment.paths

    if resolution.resolved:
        record["matches"] = [
            {"advisory": m.advisory_id, "vendor": m.vendor, "product": m.name,
             "version_range": m.version_range, "method": m.method}
            for m in resolution.matches[:top_matches]
        ]
        record["matches_truncated"] = max(0, len(resolution.matches) - top_matches)

    ranked = sorted(findings, key=lambda f: (-(f.epss or 0), -(f.cvss or 0)))
    record["findings"] = [
        {"cve": f.cve, "advisory": f.advisory_id, "cvss": f.cvss, "cwe": f.cwe,
         "epss": f.epss, "in_kev": f.in_kev, "ransomware": f.ransomware,
         "remediation": f.remediation, "version_range": f.version_range,
         "version_decided": f.decided}
        for f in ranked[:top_cves]
    ]
    record["findings_truncated"] = max(0, len(ranked) - top_cves)
    return record


def envelope(results, meta=None):
    """Wrap results with the metadata every JSON output carries."""
    return {"generated_by": "retrust", "schema": SCHEMA_VERSION,
            **(meta or {}), "source_build": identity.build_fingerprint(), "results": results}


def dumps(payload):
    """Serialise, handling the dataclasses and sets that findings carry."""
    return json.dumps(payload, indent=2, default=_plain)


def exit_code(records, fail_on="avoid"):
    """Worst-case exit status, so this can gate a pipeline.

    fail_on="avoid"      non-zero only when something is disqualified
    fail_on="unassessed" also non-zero when anything could not be assessed
    fail_on="never"      always zero; just report
    """
    if fail_on == "never":
        return EXIT_OK
    verdicts = {r["verdict"] for r in records}
    if "AVOID" in verdicts:
        return EXIT_AVOID
    if fail_on == "unassessed" and verdicts.intersection({"NOT ASSESSED", "VERIFY"}):
        return EXIT_UNASSESSED
    return EXIT_OK


def write_json(records, path, meta=None):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(dumps(envelope(records, meta)), encoding="utf-8")
    return path


def _excel_safe(value):
    """Neutralise spreadsheet formula injection.

    Product names, gate labels and reasons come from advisory data, and this
    CSV is written to be opened in a spreadsheet by procurement. A cell that
    begins with = + - @ or a tab is executed as a formula there, so one
    hostile advisory could put =HYPERLINK(...) in front of a buyer. The
    standard defence is a leading apostrophe, which spreadsheets read as
    "text follows" and do not display.
    """
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def dumps_csv(records, include_queries=False):
    """Render spreadsheet-safe CSV in memory, optionally retaining input fields."""
    pillar_names = sorted({name for r in records for name in r.get("pillars", {})})
    columns = ["product", "verdict", "score", "score_min", "score_max", "exposure_min", "exposure_max", "provisional", "verification", "cves", "undecided", "confidence",
               "robust", "resolved_by", "match_confidence", "gates", "reason",
               "assessment_type", "network_exposure", "consequence",
               "interface", "prerequisites", "remediation", "assertions",
               "worst_flaw",
               "vector", "model_version", "source_build", "data_fingerprint"]
    columns += [f"pillar_{n.lower().replace(' ', '_')}" for n in pillar_names]
    if include_queries:
        columns += [f"query_{field}" for field in QUERY_FIELDS]

    with io.StringIO(newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            row = dict(record)
            row["verification"] = "; ".join(record.get("verification") or [])
            row["gates"] = "; ".join(record.get("gates") or [])
            # Same join as its neighbours: without it the cell rendered a
            # Python list repr into a file that exists to be read by a
            # spreadsheet.
            row["assertions"] = "; ".join(record.get("assertions") or [])
            for name in pillar_names:
                row[f"pillar_{name.lower().replace(' ', '_')}"] = \
                    record.get("pillars", {}).get(name)
            if include_queries:
                row.update({f"query_{field}": record.get("query", {}).get(field)
                            for field in QUERY_FIELDS})
            writer.writerow({k: _excel_safe(v) for k, v in row.items()})
        return handle.getvalue()


def write_csv(records, path):
    """Flat CSV: nested pillars become one column each."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        handle.write(dumps_csv(records))
    return path


def _plain(value):
    """JSON fallback for dataclasses and sets."""
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return str(value)
