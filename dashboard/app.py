import streamlit as st
import pandas as pd
import os, json, glob

st.set_page_config(page_title="Compliance & GuardDuty Dashboard", layout="wide")

st.title("Compliance & GuardDuty Dashboard")

root = os.path.join(os.path.dirname(__file__), "..", "sample_data")
comp_files = glob.glob(os.path.join(root, "compliance", "*", "report.csv"))
gd_files = glob.glob(os.path.join(root, "risk-control-matrix", "*", "risk_control_matrix.csv"))

st.header("Compliance Reports (NIST CSF / CIS)")
if not comp_files:
    st.info("Place compliance report CSVs under sample_data/compliance/YYYY-MM-DD/report.csv")
else:
    cf = st.selectbox("Select compliance report", comp_files)
    dfc = pd.read_csv(cf)
    st.dataframe(dfc, use_container_width=True)
    st.write("NIST coverage (counts by code):")
    cov = dfc["nist"].str.split(";").explode().value_counts()
    st.bar_chart(cov)

st.header("GuardDuty Risk-Control Matrix (ISO 27001 Annex A)")
if not gd_files:
    st.info("Place matrix CSVs under sample_data/risk-control-matrix/YYYY-MM-DD/risk_control_matrix.csv")
else:
    gf = st.selectbox("Select risk-control matrix", gd_files)
    dfg = pd.read_csv(gf)
    st.dataframe(dfg, use_container_width=True)
    st.write("Findings by severity:")
    sev = dfg["severity"].value_counts().sort_index()
    st.bar_chart(sev)