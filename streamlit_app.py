import os
import sys
import subprocess
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

st.set_page_config(
    page_title="NetDiag Agent - Cloud Demo",
    layout="wide",
)

st.title("NetDiag Agent V1.0")
st.caption("AI-Powered Network Diagnostics for SD-WAN")
st.info("RC1 云端演示版 · 仅使用内置合成数据")

@st.cache_resource
def build_parser():
    subprocess.run(
        ["make", "build/packet_parser"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=90,
    )
    return True

try:
    build_parser()
    from app import analysis, views
    from t04_cases import CASES
    from scripts.generate_pcap_fixtures import header
except Exception:
    st.error("演示环境初始化失败，请管理员检查日志。")
    raise

if st.sidebar.button("运行 MIX 合成报文分析", type="primary"):
    case = next(c for c in CASES if c.name == "MIX")
    data = header(magic=0xA1B23C4D) + b"".join(case.frames)
    st.session_state.demo_batch = analysis.analyze(memoryview(data))

if st.sidebar.button("清除分析结果"):
    st.session_state.pop("demo_batch", None)

batch = st.session_state.get("demo_batch")
views.metrics(batch)

traffic, links, ai, evidence = st.tabs(
    ["流量分析", "链路评估", "AI 诊断", "证据与报告"]
)

with traffic:
    views.traffic(batch)

with links:
    views.links()

with ai:
    st.info("真实 DeepSeek AI 诊断保留在完整本地版本。"
            "本在线演示不调用模型 API。")

with evidence:
    views.evidence(batch)
