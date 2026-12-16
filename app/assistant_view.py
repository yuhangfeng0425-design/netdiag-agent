"""One explicit grant is bound to one upload, question and execution mode."""
import json
import os
from pathlib import Path
from uuid import uuid4

import streamlit as st

from agent import provider
from app import diagnosis

EXAMPLES = ("How many packets are in the first flow?", "查看流量 3", "分析TCP", "分析RTT")
FAKE = "离线测试 · Fake provider · 无真实请求或费用"


def availability(test: bool) -> str:
    if test:
        return FAKE
    if not os.environ.get("DEEPSEEK_API_KEY"):
        return "AI 不可用 · 未配置 DeepSeek 凭据"
    return "DeepSeek 凭据已配置 · 服务未验证 · 每次调用需授权"


def report_bytes(report: dict) -> bytes:
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")


def trace(a: dict) -> None:
    status = a["status"]
    label = {"PASS": "本地校验通过", "BLOCKED": "不可用", "INCOMPLETE": "诊断未完成",
             "FAIL": "诊断失败"}[status]
    text = " · ".join(filter(None, (status, label, a["error"], a.get("error_detail"))))
    if a["error"] == "timeout":
        text += " · 已超时，未接收报告"
    {"PASS": st.success, "FAIL": st.error, "BLOCKED": st.warning,
     "INCOMPLETE": st.warning}[status](text)
    if status == "BLOCKED" and a["error"] == "supervision_unavailable" and "tools" not in a:
        st.warning("AI 不可用 · 当前环境无法安全监督诊断进程。未启动诊断，未发起模型请求。离线分析仍可使用。")
        return
    if "tools" not in a:
        st.caption("未取得完整审计，调用量及费用未知。")
        return
    st.markdown("#### Function Calling · 调用记录")
    st.caption(f"模型回执 {a['model'] or '未知'}　·　{a['rounds']} 轮　·　"
               f"{a['requests']} 次请求　·　{a['tool_calls']} 次工具调用　·　"
               f"诊断循环 {a['elapsed_ms']} ms")
    st.text("成功顺序　" + (" → ".join(a["tools"]) or "无"))
    st.text("拒绝原因　" + (" · ".join(a["rejected"]) or "无"))
    cost = a["estimated_micro_cny"]
    tokens = "用量未知"
    if len(a["usage"]) == a["requests"]:
        totals = [sum(row[k+"_tokens"] for row in a["usage"]) for k in ("input","output","total")]
        tokens = "输入 {}　输出 {}　总计 {} Token".format(*totals)
    charge = "未知" if cost is None else f"¥{cost/1e6:.6f}"
    st.caption(f"{tokens}　·　程序估算 {charge}，实际账单未核验")


def display(doc: dict) -> None:
    if doc["audit"]["mode"] == "fake":
        st.info(FAKE)
    report = doc["audit"]["report"]
    if not report:
        st.warning("未产生通过校验的正式报告。")
        return
    left, right = st.columns([1.25, 1])
    with left:
        st.markdown("#### 诊断结论")
        st.text(report["finding"])
        st.badge("本地置信度 · " + report["confidence"],
                 color="gray" if report["confidence"] == "insufficient" else "blue")
        for field, label in (("possible_causes","可能原因"), ("limitations","证据限制"),
                             ("recommendations","诊断建议")):
            st.text(label + "　" + (" · ".join(report[field]) or "无"))
    with right:
        st.markdown("#### AI 脱敏证据")
        ref = st.selectbox("本次报告引用", report["evidence_ids"], key="capture_reference")
        row = doc["evidence"].get(ref)
        if row is None:
            st.warning("证据已失效，请重新诊断。")
            return
        st.caption("由原诊断会话在关闭前回查。字节为 B，RTT 为 ns，协议为 IP 协议号。")
        st.json(row, expanded=True)
    st.download_button("下载诊断报告 · JSON", report_bytes(report),
                       "offline-test.json" if doc["audit"]["mode"] == "fake" else "diagnosis.json",
                       "application/json", on_click="ignore", type="primary")


def diagnose(test_guard: Path | None) -> None:
    state = st.session_state
    test = test_guard is not None
    st.subheader("AI 诊断 · " + provider.MODEL)
    st.caption(availability(test))
    if "capture_batch" not in state:
        st.info("请先分析一个捕获文件。")
        return
    st.caption("支持有限的流统计、TCP、连接及 RTT 问题。每次独立诊断，仅使用当前捕获。"
               "没有可供模型读取的现场窗口。")
    question = st.text_input("诊断问题", EXAMPLES[0], key="capture_question", max_chars=2048)
    st.caption("示例　" + "　/　".join(EXAMPLES[1:]))
    scope = (state.capture_identity, question, test)
    if state.get("capture_scope") != scope:
        state.capture_scope = scope
        state.capture_grant = uuid4().hex
        state.pop("capture_output", None)
        state.pop("capture_reference", None)
    valid = True
    try:
        provider.check_question(question)
    except provider.Rejected:
        valid = False
        st.warning("问题不受支持或含敏感内容，请按示例重新输入。")
    if not test:
        st.caption("仅外发诊断意图、必要条件和脱敏工具结果。请勿输入敏感信息。"
                   "请确认数据范围、账号与区域。每次估算上限 ¥2，最长 120 秒。"
                   "本地停止无法保证远端取消或免除费用。")
    ready = valid and (test or bool(os.environ.get("DEEPSEEK_API_KEY")))
    if not test and not os.environ.get("DEEPSEEK_API_KEY"):
        st.info("未配置凭据，诊断已禁用。仍可使用离线分析。")
        return
    ticket = state.capture_grant
    agreed = st.checkbox("授权本次离线测试" if test else "确认数据范围、账号、区域和费用，仅授权本次诊断",
                         value=False, key="capture_agree_"+ticket, disabled=not ready)
    if st.button("执行诊断", key="capture_submit_"+ticket,
                 disabled=not (ready and agreed), type="primary") and ready and agreed:
        if state.pop("capture_grant", None) != ticket:
            return
        state.capture_grant = uuid4().hex
        state.pop("capture_output", None)
        state.pop("capture_reference", None)
        upload = state[f"upload_{state.upload_epoch}"]
        with st.spinner("正在核验当前批次并执行诊断…"), upload.getbuffer() as data:
            doc = diagnosis.run(data, scope[0][1], question, approved=True, test_guard=test_guard)
        if state.get("capture_scope") == scope:
            state.capture_output = doc
        st.rerun()
    if "capture_output" in state:
        a = state.capture_output["audit"]
        trace(a)
        if a["report"]:
            st.text(a["report"]["finding"])
            st.caption("在「证据与报告」查看完整报告、回查引用和下载。")
