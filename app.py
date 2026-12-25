"""Streamlit analyst console for JSON/CSV vulnerability imports."""
import json
import os
import tempfile
from pathlib import Path

import streamlit as st

from vulnremediation.ingest import load_findings
from vulnremediation.pipeline import ROOT, run_findings
from vulnremediation.rag import default_llm

st.set_page_config(page_title="VulnRemediation", page_icon="🛡️", layout="wide")
st.title("🛡️ VulnRemediation")
st.caption("Import • Filter • Generate LLM-assisted remediation • Review")

with st.sidebar:
    st.header("Data source")
    uploaded = st.file_uploader("Upload scanner findings", type=["json", "csv"])
    st.caption("Use the sample file if you want to explore the workflow.")
    use_sample = st.checkbox("Load bundled demo findings", value=uploaded is None)
    st.divider()
    st.header("Generation mode")
    mode = st.radio("How should recommendations be generated?", ["Manual selection", "Automatic by filters"])
    st.caption("Automatic mode generates recommendations only. It never executes patches or writes to ServiceNow.")

try:
    if uploaded is not None:
        suffix = Path(uploaded.name).suffix.lower()
        with tempfile.NamedTemporaryFile(mode="wb", suffix=suffix, delete=False) as tmp:
            tmp.write(uploaded.getvalue())
            temp_path = tmp.name
        try:
            findings = load_findings(temp_path)
        finally:
            os.unlink(temp_path)
    elif use_sample:
        findings = load_findings(ROOT / "data" / "findings.json")
    else:
        st.info("Upload a JSON or CSV file, or select the bundled demo data.")
        st.stop()
except Exception as exc:
    st.error(f"Could not load findings: {exc}")
    st.stop()

rows = [{
    "ID": f.id, "Title": f.title, "Asset": f.asset, "CVSS": f.cvss,
    "Severity": "Critical" if f.cvss >= 9 else "High" if f.cvss >= 7 else "Medium" if f.cvss >= 4 else "Low",
    "Internet facing": f.internet_facing, "Exploit available": f.exploit_available,
    "Asset criticality": f.asset_criticality,
} for f in findings]
st.subheader("Imported vulnerability findings")
m1, m2, m3 = st.columns(3)
m1.metric("Findings", len(rows))
m2.metric("Critical / High", sum(r["Severity"] in {"Critical", "High"} for r in rows))
m3.metric("Exploitable", sum(r["Exploit available"] for r in rows))

with st.expander("Filters", expanded=True):
    c1, c2, c3 = st.columns(3)
    severities = c1.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
    asset_query = c2.text_input("Asset contains")
    title_query = c3.text_input("Title / CVE contains")
    c4, c5 = st.columns(2)
    internet_only = c4.checkbox("Internet-facing only")
    exploit_only = c5.checkbox("Known exploit only")

filtered = [
    f for f, row in zip(findings, rows)
    if row["Severity"] in severities
    and (not asset_query or asset_query.lower() in f.asset.lower())
    and (not title_query or title_query.lower() in (f.title + " " + f.description + " " + f.id).lower())
    and (not internet_only or f.internet_facing)
    and (not exploit_only or f.exploit_available)
]
filtered_ids = [f.id for f in filtered]
st.caption(f"Showing {len(filtered)} of {len(findings)} findings after filters.")
st.dataframe([r for r in rows if r["ID"] in set(filtered_ids)], use_container_width=True, hide_index=True)

if mode == "Manual selection":
    selected = st.multiselect("Select findings for remediation analysis", filtered_ids)
    targets = [f for f in filtered if f.id in set(selected)]
    clicked = st.button("✨ Generate remediation", type="primary", disabled=not targets)
else:
    auto_enabled = st.toggle("Generate for matching findings", value=False)
    st.warning("This runs the recommendation workflow for every finding matching the filters above. It does not apply patches.")
    targets = filtered if auto_enabled else []
    clicked = st.button("Run automatic generation now", type="primary", disabled=not targets)

if clicked:
    with st.spinner(f"Generating recommendations for {len(targets)} findings..."):
        try:
            st.session_state["recommendations"] = run_findings(targets, knowledge=ROOT / "data" / "knowledge", llm=default_llm())
            st.success(f"Generated {len(targets)} remediation recommendations.")
        except Exception as exc:
            st.error(f"Generation failed: {exc}")

recommendations = st.session_state.get("recommendations", [])
if recommendations:
    st.divider()
    st.subheader("Remediation recommendations")
    for item in recommendations:
        with st.expander(f"P{item['urgency']} · {item['short_description']}", expanded=False):
            st.markdown(item["description"])
            st.write("Assignment group:", item["assignment_group"])
            st.write("Correlation ID:", item["correlation_id"])
    st.download_button("Download recommendations (JSON)", json.dumps(recommendations, indent=2), "remediation_recommendations.json", "application/json")
else:
    st.info("No recommendations generated yet. Apply filters and use one of the generation actions above.")
