"""Render the initial project status in Streamlit."""

import streamlit as st

TITLE = "Machine Learning for Network Traffic Forensic Analysis"

st.set_page_config(page_title=TITLE)
st.title(TITLE)
st.write(
    "This CS 565 Computer Security project will analyze PCAP files by extracting "
    "network flows and using machine learning to classify traffic for forensic review."
)
st.info("The project is at the initial scaffolding stage. PCAP analysis is planned.")
