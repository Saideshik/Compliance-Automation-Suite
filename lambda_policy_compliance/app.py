import os, csv, json, io, datetime, boto3, yaml

s3 = boto3.client("s3")
config = boto3.client("config")
ct = boto3.client("cloudtrail")

BUCKET = os.environ["REPORT_BUCKET"]
MAPPINGS_OBJ = os.environ.get("MAPPINGS_OBJECT", "mappings.yaml")

def load_mappings():
    obj = s3.get_object(Bucket=BUCKET, Key=MAPPINGS_OBJ)
    return yaml.safe_load(obj["Body"])

def fetch_config_results():
    paginator = config.get_paginator("list_compliance_by_config_rule")
    out = []
    for page in paginator.paginate():
        out.extend(page.get("ComplianceByConfigRules", []))
    return out

def fetch_cloudtrail_events(hours=24):
    start = datetime.datetime.utcnow() - datetime.timedelta(hours=hours)
    # CloudTrail LookupEvents requires UTC-aware datetime; boto3 handles naive as UTC.
    resp = ct.lookup_events(StartTime=start)
    return resp.get("Events", [])

def handler(event, context):
    mappings = load_mappings()
    config_data = fetch_config_results()
    trail_events = fetch_cloudtrail_events()

    rows = []
    for r in config_data:
        rule = r["ConfigRuleName"]
        st = r["Compliance"]["ComplianceType"]
        m = mappings.get("aws_config_to_frameworks", {}).get(rule, {})
        nist = m.get("nist_csf", [])
        cis = m.get("cis", [])
        rows.append({
            "source":"AWS_CONFIG","control":rule,"status":st,
            "nist": ";".join(nist), "cis": ";".join(cis)
        })

    for e in trail_events:
        name = e.get("EventName","")
        m = mappings.get("cloudtrail_to_frameworks", {}).get(name)
        if not m: 
            continue
        rows.append({
            "source":"CLOUDTRAIL","control":name,"status":"OBSERVED",
            "nist":";".join(m.get("nist_csf",[])), "cis":";".join(m.get("cis",[]))
        })

    today = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    prefix = f"compliance/{today}"
    csv_buf = io.StringIO()
    w = csv.DictWriter(csv_buf, fieldnames=["source","control","status","nist","cis"])
    w.writeheader(); w.writerows(rows)
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}/report.csv", Body=csv_buf.getvalue())
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}/report.json", Body=json.dumps(rows, indent=2).encode())

    return {"written": len(rows), "s3_prefix": prefix}