import os, csv, io, json, datetime, boto3, yaml

s3 = boto3.client("s3")
gd = boto3.client("guardduty")

BUCKET = os.environ["REPORT_BUCKET"]
MOBJ = os.environ.get("MAPPINGS_OBJECT","gd_iso_map.yaml")

def load_map():
    o = s3.get_object(Bucket=BUCKET, Key=MOBJ)
    return yaml.safe_load(o["Body"]).get("guardduty_to_iso", {})

def get_detector():
    ids = gd.list_detectors().get("DetectorIds", [])
    if not ids:
        raise RuntimeError("No GuardDuty detector found. Enable GuardDuty in this region.")
    return ids[0]

def fetch_findings(detector_id, hours=24):
    start = (datetime.datetime.utcnow()-datetime.timedelta(hours=hours)).isoformat()+"Z"
    flt = {"Criterion":{"updatedAt":{"Gte": start}}}
    ids = gd.list_findings(DetectorId=detector_id, FindingCriteria=flt).get("FindingIds", [])
    if not ids:
        return []
    return gd.get_findings(DetectorId=detector_id, FindingIds=ids).get("Findings", [])

def handler(event, ctx):
    mapping = load_map()
    det = get_detector()
    findings = fetch_findings(det)

    rows = []
    for f in findings:
        ftype = f.get("Type","")
        sev = f.get("Severity", 0)
        title = f.get("Title","")
        m = mapping.get(ftype, {})
        annex = ";".join(m.get("annex_a", []))
        rem = m.get("remediation","Isolate resource, investigate credentials & network, and apply hardening.")
        rows.append({
          "finding_type": ftype, "severity": sev, "title": title,
          "iso_annex_a": annex, "remediation": rem, "resource": json.dumps(f.get("Resource",{}))
        })

    today = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    prefix = f"risk-control-matrix/{today}"

    s3.put_object(Bucket=BUCKET, Key=f"{prefix}/findings.json", Body=json.dumps(findings, indent=2).encode())

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["finding_type","severity","title","iso_annex_a","remediation","resource"])
    w.writeheader(); w.writerows(rows)
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}/risk_control_matrix.csv", Body=buf.getvalue())
    return {"findings": len(rows), "s3_prefix": prefix}