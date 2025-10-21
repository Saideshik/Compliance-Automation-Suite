# Compliance Automation Suite

Two deployable AWS Lambda projects + a Streamlit dashboard to automate policy compliance reporting and build an ISO 27001 Annex A risk-control matrix mapped to GuardDuty findings.

## Projects

1) **Policy Compliance Automation Framework**
   - Maps AWS Config and CloudTrail evidence to NIST CSF & CIS Controls.
   - Writes daily reports to S3 as CSV & JSON.
   - Optional Slack/SNS notification hook + DynamoDB for history.

2) **Risk-Control Matrix (ISO 27001 Annex A × GuardDuty)**
   - Queries GuardDuty findings and maps each finding type to relevant Annex A controls.
   - Outputs a CSV matrix with remediation guidance + raw findings JSON to S3.

3) **Dashboard (Streamlit)**
   - Reads the generated JSON/CSV from S3 locally (or after download) and visualizes coverage, drift, and top findings.

---

## Quick Start

### Prereqs
- AWS account with Config, CloudTrail, GuardDuty enabled
- IAM role for Lambda with these permissions (minimum):
  - `config:List*`, `cloudtrail:LookupEvents`
  - `guardduty:List*`, `guardduty:Get*`
  - `s3:GetObject`, `s3:PutObject`
  - `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`

### Deploy (each Lambda)
1. Create an S3 bucket, e.g., `your-bucket-here`.
2. Upload mapping files from `mappings/` to your bucket root.
3. Zip the lambda folder (`lambda_policy_compliance` or `lambda_gd_iso_matrix`) and upload as Lambda code.
4. **Lambda env vars:**
   - `REPORT_BUCKET=your-bucket-here`
   - For policy compliance: `MAPPINGS_OBJECT=mappings.yaml`
   - For GuardDuty matrix: `MAPPINGS_OBJECT=gd_iso_map.yaml`
5. Create an EventBridge rule:
   - Policy compliance: `rate(24 hours)`
   - GuardDuty matrix: `rate(6 hours)`

### Local Dev / Test
- Python 3.10+
- `pip install -r lambda_policy_compliance/requirements.txt`
- `pip install -r lambda_gd_iso_matrix/requirements.txt`
- Set AWS credentials in environment or via `aws configure`.

### Streamlit Dashboard
- `pip install -r dashboard/requirements.txt`
- `streamlit run dashboard/app.py`
- The dashboard reads local CSV/JSON exports placed under `./sample_data` by default; you can download S3 artifacts and drop them there.

---

## Folder Structure
```
compliance-automation/
├─ lambda_policy_compliance/
│  ├─ app.py
│  ├─ requirements.txt
├─ lambda_gd_iso_matrix/
│  ├─ app.py
│  ├─ requirements.txt
├─ mappings/
│  ├─ mappings.yaml
│  ├─ gd_iso_map.yaml
├─ dashboard/
│  ├─ app.py
│  ├─ requirements.txt
├─ sample_data/
│  ├─ compliance/2025-01-01/report.csv
│  ├─ compliance/2025-01-01/report.json
│  ├─ risk-control-matrix/2025-01-01/findings.json
│  ├─ risk-control-matrix/2025-01-01/risk_control_matrix.csv
```

---

## Resume Talking Points (KPIs)
- Automated daily compliance reporting mapped to **NIST CSF & CIS Controls**, reducing manual audit prep by **~50%**.
- Built **ISO 27001 Annex A** risk-control matrix from **GuardDuty** findings with remediation steps to standardize response and audit evidence.
- Optional DynamoDB/Slack integrations for trends and alerting.

---

## License
MIT