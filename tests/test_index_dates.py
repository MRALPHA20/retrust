"""The index says how old each publisher's data was, not only when it was fetched."""
import json

from retrust import index


def _rows(path):
    with index.connect(path) as connection:
        return {row["source"]: row["detail"] for row in index.provenance(connection)}


def test_each_feed_records_the_publishers_own_date(tmp_path):
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"dateReleased": "2026-12-23T16:00:05.1Z", "vulnerabilities": [
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-23"}]}))
    epss = tmp_path / "epss.csv"
    epss.write_text("#model_version:v2026.06.15,score_date:2026-12-22T12:00:20Z\n"
                    "cve,epss,percentile\nCVE-2026-0001,0.5,0.9\n")
    history = tmp_path / "epss_scores-2026-11-14.csv"
    history.write_text("cve,epss,percentile\nCVE-2026-0001,0.4,0.9\n")
    database = str(tmp_path / "r.db")
    connection = index.connect(database)
    connection.execute("INSERT INTO affected (advisory_id, product_id, cve) VALUES ('A','P','CVE-2026-0001')")
    connection.commit()
    index.load_exploitation(connection, str(kev), str(epss))
    index.load_epss_history(connection, [str(history)])
    connection.close()
    rows = _rows(database)
    assert rows["CISA KEV"] == "1 entries, published 2026-12-23"
    assert rows["FIRST EPSS"] == "1 scores, published 2026-12-22"
    assert rows["FIRST EPSS history"].endswith("newest 2026-11-14")


def test_lists_are_recorded_only_when_they_arrived(tmp_path):
    database = str(tmp_path / "r.db")
    index.record_lists(database, {"isasecure": 3})
    assert not (tmp_path / "r.db").exists()
    index.connect(database).close()
    index.record_lists(database, {"isasecure": "failed: 403"}, None)
    assert _rows(database) == {}
    index.record_lists(database, {"isasecure": 1200, "common_criteria": "failed"}, 25000)
    assert _rows(database) == {"Certification lists": "isasecure 1,200",
                               "US Consolidated Screening List": "25,000 names"}
