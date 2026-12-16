"""Bounded charts from the exact table slice and the decision's own policy."""
from collections.abc import Sequence

import streamlit as st
from analyzer import FlowStats
from app.analysis import Batch, LinkPanel

BLUE, TEAL, GRAY, RED = "#2668BD", "#078579", "#8194A9", "#C44842"
COLORS = {"QUALIFIED": TEAL, "UNQUALIFIED": RED, "UNKNOWN": GRAY}


def protocols(batch: Batch) -> list[dict]:
    n = batch.result.summary.records
    if not n:
        return []
    return [{"protocol": k, "count": v, "label": f"{v:,} · {v/n:.1%}"}
            for k, v in batch.protocols.most_common()]


def directions(flows: Sequence[FlowStats]) -> list[dict]:
    return [{"flow": str(f.flow_id), "direction": label, "count": data.packets}
            for f in flows[:12] for label, data in
            (("A → B", f.a_to_b), ("B → A", f.b_to_a), ("未知", f.unknown)) if data.packets]


def _chart(rows: list, layers: list, height: int = 135) -> None:
    spec = {"data": {"values": rows}, "height": height, "layer": layers,
            "config": {"view": {"stroke": None}, "axis": {"title": None, "gridColor": "#E8EEF4"}}}
    st.vega_lite_chart(spec=spec, width="stretch", theme=None, on_select="ignore")


def distribution(batch: Batch, flows: Sequence[FlowStats]) -> None:
    items = protocols(batch)
    left, right = st.columns([1, 1.4])
    with left:
        st.markdown("**协议分布**　·　报文数 / 占比")
        if items:
            enc = {"y": {"field":"protocol","type":"nominal","sort":None},
                   "x": {"field":"count","type":"quantitative","axis":{"tickMinStep":1},
                         "scale":{"domain":[0,items[0]["count"]*1.6]}}}
            _chart(items[:6], [
                {"mark":{"type":"bar","color":BLUE,"size":15,"cornerRadiusEnd":4},"encoding":enc},
                {"mark":{"type":"text","dx":6,"align":"left","color":"#1E3851"},
                 "encoding":{**enc,"text":{"field":"label"}}}])
            if len(items)>6:
                st.caption("图示前 6 项，按报文数降序。")
                with st.expander("全部协议"):
                    st.table(items)
    with right:
        st.markdown("**双向流**　·　各方向报文数")
        if flows:
            _chart(directions(flows), [
                {"mark":{"type":"bar","tooltip":True,"size":22},
                 "encoding":{"x":{"field":"flow","type":"ordinal","sort":None,"axis":{"labelAngle":0}},
                             "y":{"field":"count","type":"quantitative","stack":"zero","axis":{"tickMinStep":1}},
                             "color":{"field":"direction","type":"nominal",
                                      "scale":{"domain":["A → B","B → A","未知"],"range":[BLUE,TEAL,GRAY]},
                                      "legend":{"orient":"top","title":None}}}}])
            if len(flows)>12:
                st.caption("图示本页前 12 条流，横轴为原始流编号。")
        else:
            st.caption("没有可用的双向流。")


def quality(panel: LinkPanel) -> None:
    for col, label, limit, field in zip(st.columns(3),
            ("RTT p95 · ms","超时比例 · %","Jitter · ms"),panel.thresholds,
            ("p95","ratio","jitter"),strict=True):
        with col:
            st.markdown(f"**{label}**　≤ {limit:g}")
            rows = [{"link":m["link"],"value":m[field],"color":COLORS[m["state"]]}
                    for m in panel.points if m[field] is not None and m["state"] != "UNKNOWN"]
            missing = [m["link"] for m in panel.points if m[field] is None or m["state"]=="UNKNOWN"]
            if rows:
                enc = {"x":{"field":"link","type":"nominal","axis":{"labelAngle":0}},
                       "y":{"field":"value","type":"quantitative",
                            "scale":{"domainMin":0,"domainMax":max(limit,max(x["value"] for x in rows))*1.25}}}
                _chart(rows, [
                    {"mark":{"type":"bar","size":30,"cornerRadiusEnd":4,"tooltip":True},
                     "encoding":{**enc,"color":{"field":"color","type":"nominal","scale":None}}},
                    {"mark":{"type":"rule","strokeDash":[5,4],"color":"#BF7222"},
                     "encoding":{"y":{"datum":limit,"type":"quantitative"}}},
                    {"mark":{"type":"text","dy":-9,"color":"#163950"},
                     "encoding":{**enc,"text":{"field":"value","type":"quantitative","format":".4~g"}}}])
            if missing:
                st.caption("未知 / 不可用　" + "、".join(missing))
