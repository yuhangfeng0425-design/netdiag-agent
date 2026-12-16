"""Streamlit presentation. Project only bounded rows, never the capture or journal."""
from collections import Counter
from collections.abc import Sequence

import streamlit as st

from agent.live import LiveWindow
from analyzer import AnalysisResult, Coverage, FlowStats, IcmpStats, Overlap
from app import charts
from app.analysis import Batch, LinkPanel, current, historical, protocol

PAGE = 100


def metrics(batch: Batch | None) -> None:
    r = batch.result if batch else None
    values = (r.summary.records, len(r.flows.flows), len(r.connections.connections),
              r.summary.excluded) if r else (None,) * 4
    labels = ("捕获报文", "双向流", "TCP 连接", "排除记录")
    for col, label, n in zip(st.columns(4), labels, values, strict=True):
        col.metric(label, "—" if n is None else f"{n:,}", border=True)


def _page(items: Sequence, label: str, key: str) -> Sequence:
    if len(items) <= PAGE:
        return items
    pages = (len(items) + PAGE - 1) // PAGE
    page = st.number_input(f"{label}页码 · 共 {pages} 页", 1, pages, key="capture_" + key)
    return items[(page-1)*PAGE:page*PAGE]


def _stats(f: FlowStats | IcmpStats) -> dict:
    if isinstance(f, FlowStats):
        a, b = f.key.a, f.key.b
        row = {"流": f.flow_id, "协议": protocol(f.key.protocol),
               "端点 A": f"{a.ip}:{a.port}", "端点 B": f"{b.ip}:{b.port}"}
    else:
        row = {"A": str(f.key.a), "B": str(f.key.b)}
    return {**row, "报文": f.total.packets, "A → B": f.a_to_b.packets,
            "B → A": f.b_to_a.packets, "未知方向": f.unknown.packets,
            "捕获 (B)": f.total.captured_bytes, "原始 (B)": f.total.original_bytes,
            "截断": f.total.truncated, "首包编号": f.evidence[0].packet_id}


def _counts(pairs: Sequence) -> str:
    return "　·　".join(f"{k} × {v}" for k, v in pairs) or "无"


def _tcp(r: AnalysisResult, flow_id: int) -> None:
    instances = [(c, tcp, timing) for c, tcp, timing in
                 zip(r.connections.connections, r.tcp.analyses, r.rtt.summaries, strict=True)
                 if c.flow_id == flow_id]
    members = {ref.packet_id for ref in r.flows.flows[flow_id-1].evidence}
    reasons = Counter(e.reason for e in r.connections.events
                      if e.connection is None and e.reason is not None
                      and e.packet_id in members)
    if reasons:
        st.caption("未归属连接的记录 · " + _counts(reasons.items()))
    if not instances:
        st.info("缺少可归属的 TCP 连接实例。")
        return
    rows = []
    for c, tcp, timing in _page(instances, "连接实例", "instances"):
        h = c.handshake
        handshake = " / ".join(str(i) if i is not None else "—"
                               for i in (h.syn_id, h.syn_ack_id, h.ack_id))
        rows.append({"实例": c.key.instance, "握手": h.state.value,
                     "SYN / SYN-ACK / ACK 包号": handshake,
                     "RST 包号": str(c.rst_id) if c.rst_id else "—",
                     "疑似重传": sum(e.overlap is Overlap.RETRANSMISSION for e in tcp.events),
                     "疑似乱序": sum(e.kind is Coverage.FILL for e in tcp.events),
                     "RTT 样本": timing.count,
                     "均值 (ns)": f"{float(timing.mean_ns):.2f}" if timing.count else "证据不足",
                     "最小 (ns)": str(timing.min_ns) if timing.count else "—",
                     "最大 (ns)": str(timing.max_ns) if timing.count else "—",
                     "限制": " · ".join(c.limitations) or "—"})
    st.dataframe(rows, hide_index=True)
    st.caption("缺少握手可能源于捕获起点。疑似重传与乱序是单点观察，不能推算链路丢包率。"
               "被动 TCP RTT 仅计有效配对，均值保留两位小数。")
    with st.expander("查看 TCP 序号异常与报文依据"):
        events = [e for _, tcp, _ in instances for e in tcp.events
                  if e.overlap or e.kind is not Coverage.ADVANCE]
        if events:
            st.dataframe([{"包号": e.packet_id, "实例": e.connection.instance,
                           "观察": str(e.overlap or e.kind),
                           "关联包号": ", ".join(map(str, e.evidence_ids))}
                          for e in _page(events, "异常事件", "events")], hide_index=True)
        else:
            st.caption("未观察到序号异常。")


def traffic(batch: Batch | None) -> None:
    if not batch:
        st.info("从左侧导入文件并点击「开始分析」。可直接在「链路评估」查看历史实验。")
        return
    r = batch.result
    if not r.summary.records:
        st.info("合法空捕获 · 文件头有效，没有报文记录。")
        return
    flows = _page(r.flows.flows, "双向流", "flows")
    charts.distribution(batch, flows)
    st.caption("按全部记录的 IPv4 协议字段计数，包含可识别的异常记录。解析状态 · "
               + _counts(batch.statuses.most_common()))
    if r.summary.excluded:
        st.warning("未纳入流或 ICMP 分组 · " + _counts(r.summary.exclusions))
    st.markdown("#### 流明细 · TCP / UDP")
    st.caption("按端点地址、端口排序定义 A / B，方向列按包计数。字节为帧长度，截断列统计 truncated 状态。")
    if flows:
        st.dataframe([_stats(f) for f in flows], hide_index=True)
        selected = st.number_input("查看流编号", 1, len(r.flows.flows), key="capture_flow")
        f = r.flows.flows[selected-1]
        speed = f.throughput_bps
        rate = f"{speed:,.2f} bit/s" if speed is not None else "零时间窗口，无法计算"
        st.caption(f"流 {selected} · 捕获时间跨度 {f.duration_ns:,} ns · 捕获帧吞吐率 {rate}")
        if f.key.protocol == 6:
            _tcp(r, selected)
    else:
        st.info("没有可统计的 TCP / UDP 流。")
    if r.flows.icmp:
        with st.expander(f"ICMP · 独立分组，{r.summary.icmp_packets} 个报文"):
            st.dataframe([_stats(f) for f in _page(r.flows.icmp, "ICMP", "icmp")], hide_index=True)
    excluded = Counter(e.reason for tcp in r.tcp.analyses for e in tcp.exclusions)
    if excluded:
        st.caption("全捕获 TCP 序号分析排除原因 · " + _counts(excluded.most_common()))
    if r.tcp.unassigned:
        unassigned = Counter(e.reason for e in r.tcp.unassigned)
        st.caption("全捕获 TCP 未归属记录 · " + _counts(unassigned.most_common()))
    if r.rtt.exclusion_counts:
        st.caption("全捕获 RTT 排除原因 · " + _counts(r.rtt.exclusion_counts))


def evidence(batch: Batch | None) -> None:
    st.subheader("本地报文证据")
    if not batch or not batch.result.summary.records:
        st.info("当前没有可查看的报文。")
        return
    r = batch.result
    pid = st.number_input("报文编号", 1, r.summary.records, key="capture_packet")
    p = r.index.lookup(pid)
    st.caption(f"当前批次 · 第 {pid} 个报文 · {p.parse_status} · 捕获时间戳 {p.ts_ns} ns")
    row = {"协议": protocol(p.ip_proto), "源地址": p.src_ip, "源端口": p.src_port,
           "目的地址": p.dst_ip, "目的端口": p.dst_port, "捕获 (B)": p.captured_len,
           "原始 (B)": p.original_len, "TCP 标志": None if p.tcp_flags is None else hex(p.tcp_flags),
           "ICMP 类型": p.icmp_type, "ICMP 代码": p.icmp_code}
    st.dataframe([row], hide_index=True)
    st.caption("仅显示本地报文头元数据。编号从 1 开始，换文件后失效。")


def _panel(panel: LinkPanel) -> None:
    charts.quality(panel)
    first = "、".join(panel.preferred) or "无"
    backup = "、".join(panel.backup) or "无"
    st.write(f"首选　**{first}**　　 备用　**{backup}**")
    for col, row in zip(st.columns(len(panel.rows)), panel.rows):
        state = row["判定"]
        col.badge(row["链路"]+" · "+state, color={"UNKNOWN":"gray","QUALIFIED":"green","UNQUALIFIED":"red"}[state])
    st.dataframe(panel.rows, hide_index=True)
    st.caption("仅合格链路参与排名，同名次为并列。UNKNOWN 表示证据不足，缺失指标以 — 标示。")


def links(live: LiveWindow | None = None) -> None:
    st.markdown("#### 主动 UDP 链路质量")
    st.caption("虚线为同窗策略上限 · 超时比例按成功发送数计算 · Jitter 为"
               "相邻有效 RTT 差绝对值均值。仅提供建议，不修改路由。")
    panel = current(live)
    if panel is None:
        st.info("当前现场评估不可用 · 未接入有效的可信窗口。")
    else:
        st.write("现场窗口 · 本次刷新时有效")
        _panel(panel)
    st.markdown("#### 历史实验 · S4 / T07　｜　非当前现场网络状态")
    st.caption("2026-12-15 · reports/S4_t07.json · 已验收的三链路历史摘要。"
               "不含完整原始证据，不能作为当前网络状态或现场诊断依据。")
    stage = st.radio("历史窗口", ("A", "B", "C"), horizontal=True, key="stage")
    try:
        archive = historical(stage)
    except (OSError, ValueError):
        st.warning("历史摘要缺失或完整性校验失败，已停止展示。")
    else:
        _panel(archive)
