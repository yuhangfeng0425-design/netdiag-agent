"""Run from the project root via python -m streamlit run app/main.py."""
from hashlib import sha256

import streamlit as st

from app import analysis, views, assistant_view
from pathlib import Path

def invalidate() -> None:
    for key in list(st.session_state):
        if key.startswith("capture_"):
            del st.session_state[key]


def clear() -> None:
    invalidate()
    st.session_state.upload_epoch += 1
    st.session_state.pop("stage", None)


def sidebar() -> analysis.Batch | None:
    state = st.session_state
    state.setdefault("upload_epoch", 0)
    st.subheader("导入捕获文件")
    st.caption("仅使用已授权的经典 Ethernet PCAP，最大 50 MiB。文件仅在本机处理。")
    upload = st.file_uploader("选择 PCAP", max_upload_size=50,
                              key=f"upload_{state.upload_epoch}", on_change=invalidate)
    run = st.button("开始分析", type="primary", width="stretch", disabled=upload is None)
    if upload is None:
        invalidate()
        st.caption("等待导入")
    else:
        with upload.getbuffer() as data:
            if data.nbytes > analysis.MAX_UPLOAD:
                invalidate()
                st.error("文件超过 50 MiB 上传上限。")
            else:
                identity = (upload.file_id, sha256(data).digest())
                if identity != state.get("capture_identity") or run:
                    invalidate()
                    state.capture_identity = identity
                if run:
                    with st.spinner("正在解析并核对报文…"):
                        try:
                            state.capture_batch = analysis.analyze(data)
                        except Exception as exc:
                            state.capture_error = analysis.error_message(exc)
                if "capture_error" in state:
                    st.error(state.capture_error)
                elif "capture_batch" in state:
                    st.success(f"分析完成 · {data.nbytes:,} B")
                else:
                    st.caption(f"待分析 · {data.nbytes:,} B")
    st.divider()
    st.button("清除会话", on_click=clear, width="stretch")
    st.caption("清除后将移除当前文件、分析结果及报文选择。")
    return state.get("capture_batch")


def render(test_guard: Path | None = None) -> None:
    st.set_page_config(page_title="NetDiag Agent V1.0", layout="wide")
    with st.sidebar:
        batch = sidebar()
    left, right = st.columns([1.2, 1])
    left.subheader("NetDiag Agent V1.0")
    left.caption("AI-Powered Network Diagnostics for SD-WAN")
    right.badge("本地运行 · 127.0.0.1", color="green")
    right.badge("当前批次已分析" if batch else "尚无有效批次", color="blue" if batch else "gray")
    right.caption(assistant_view.availability(test_guard is not None))
    views.metrics(batch)
    traffic, links, ai, evidence = st.tabs(["流量分析", "链路评估", "AI 诊断", "证据与报告"])
    with traffic:
        views.traffic(batch)
    with links:
        views.links()
    with ai:
        assistant_view.diagnose(test_guard)
    with evidence:
        if "capture_output" in st.session_state:
            assistant_view.display(st.session_state.capture_output)
            st.divider()
        views.evidence(batch)


if __name__ == "__main__":
    render()
