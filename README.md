# NetDiag Agent

NetDiag Agent 是面向 WAN 故障排查的本地研究原型。导入获授权的经典 PCAP，即可查看流量、TCP 连接和被动 RTT 样本，按报文编号回查证据。可选的 DeepSeek 诊断按问题选择只读工具。另有受控 UDP 探针与多链路实验，建议不会修改路由。项目不接入生产控制器。

**交付状态（2026-12-17）**　S0–S6 已通过限定范围验收，S7 附限制关闭。S8 正在准备交付。全新环境复现 R07/T12 待验收，引用支持性 R11/T11 部分覆盖。V1.0 尚未完成验收。见 [测试报告候选](TEST_REPORT.md) 和 [综合评测原件](reports/S7_EVALUATION.md)。

## 准备环境

在可信、可丢弃的全新源码副本根目录，用普通用户和 Bash 操作。使用不含空格的路径，先确认本次独占该副本。保留隐藏的 `.streamlit/config.toml`。以下版本来自历史 Linux 回归，安装步骤仍待新环境验证。

|用途|依赖与历史版本|
|---|---|
|构建解析器|Ubuntu 24.04.5 LTS / WSL2 x86_64，GCC 13.3.0（C11）、GNU Make 4.3、glibc 开发头和 GNU 链接器。解析无需 libpcap、Scapy 或 TShark|
|分析与 UI|CPython 3.12.3、venv（含 pip）、可用的 Linux procfs、Streamlit 1.68.0。分析器和模型传输使用标准库。UI 诊断还需要 Linux 子进程监督能力|
|全量回归|pytest 9.2.0、jsonschema 4.26.0、TShark 4.2.2（仅离线读文件）、ASan/UBSan 及泄漏检测支持、本机回环权限。Git 2.43.0 用于交付检查|
|隔离实验|仅单独授权时需要 namespace、veth、iproute2 和 tc netem。演示和下列回归不部署实验网络|

Ubuntu 上对应系统包包括 `build-essential python3.12 python3.12-venv`，完整回归另需 `tshark git`。无需开放抓包权限。先备好系统工具，在没有旧 `.venv` 和 `build` 的副本里执行。完整安装包含 UI 与测试，单用 UI 可将 `requirements-test.txt` 换为 `requirements.txt`。仅 C CLI 可直接运行 `make`。

```bash
unset DEEPSEEK_API_KEY
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -c constraints-py312-linux.txt -r requirements-test.txt
.venv/bin/python -m pip check
make build/packet_parser
```

安装需要获准的软件源。已有可信、完整且平台匹配的 wheel 目录时，在 `pip install` 后加 `--no-index --find-links "$WHEELHOUSE"`。约束文件记录当前 Linux 环境的间接依赖版本，不含安装包哈希。缺包或版本冲突时停止并记录。安装后的默认演示无需外网或密钥。

## 离线演示

### 1. 生成合成样本并运行 CLI

```bash
.venv/bin/python -B scripts/generate_pcap_fixtures.py --records --output-dir build/record-fixtures
build/packet_parser --input build/record-fixtures/multiple.pcap
```

预期退出 0，输出三行 NDJSON，状态依次为 `malformed`、`malformed`、`unsupported`。这里测试记录边界，文件结构有效。换用同目录的 `late_bad_data.pcap` 测试后段损坏，预期退出 2。**非零退出时丢弃全部 stdout**，即使前面已输出记录。退出 2 表示参数、输入或格式错误，3 表示运行错误，诊断写入 stderr。

下列反例只检查退出状态，丢弃可能已写出的行。

```bash
( rc=0
  build/packet_parser --input build/record-fixtures/late_bad_data.pcap >/dev/null || rc=$?
  test "$rc" -eq 2
)
```

再生成有正常流量的 T04 MIX。程序按固定序列构造字节，不采集真实流量。

```bash
.venv/bin/python -B - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "tests")
from t04_cases import CASES
from scripts.generate_pcap_fixtures import header
from analyzer import ParserLimits, analyze_capture, load_capture
mix = next(c for c in CASES if c.name == "MIX")
path = Path("build/MIX.pcap")
with path.open("xb") as f:
    f.write(header(magic=0xA1B23C4D) + b"".join(mix.frames))
r = analyze_capture(load_capture(path, limits=ParserLimits()))
print(path.stat().st_size, r.summary.records, len(r.flows.flows), r.summary.excluded)
PY
```

预期 `469 7 3 0`。示例独占创建文件，重复演示请使用新的工作目录。全局头样本可用同一生成器加 `--output-dir build/header-fixtures`（省略 `--records`）生成。生成器会重写目标目录中的同名样本。

### 2. 在浏览器核对结果

```bash
env -u DEEPSEEK_API_KEY .venv/bin/python -B -m streamlit run app/main.py --server.address=127.0.0.1 --server.port=8512 --server.headless=true --browser.gatherUsageStats=false
```

1. 确认本机 8512 端口原先空闲。打开 <http://127.0.0.1:8512>，选择 `build/MIX.pcap`，点击「开始分析」。上传上限 50 MiB。
2. 在「流量分析」核对 7 个报文、3 条双向流、2 条 TCP 连接、0 条排除记录。首流 2 包，共 108 B。另有独立 ICMP 统计。「链路评估」展示归档结果，不能据此启动探测。
3. 「AI 诊断」应提示未配置凭据，无法执行诊断。仍可查看本地统计和报文证据。换用 `multiple.pcap` 核对 3 条排除、0 流，再用 `late_bad_data.pcap` 确认错误提示和旧批次失效。
4. 点击「清除会话」，确认回到等待导入状态。用 Ctrl+C 停止服务，核对该进程已退出、端口已释放。

### 可选的真实诊断

需要另行确认数据范围、账户、区域、外发和费用。仅向可信服务进程注入 `DEEPSEEK_API_KEY`。旧 `.env.example` 是早期规划模板，当前应用不自动加载它，`LLM_*` 和其中的预算字段不控制实际请求。不要把凭据写入代码、参数、仓库、截图或日志。可在关闭录屏和命令追踪的可信 Bash 终端使用以下独立子 shell，退出时环境随之销毁。

```bash
(
  set +x
  unset DEEPSEEK_API_KEY
  read -r -s -p 'DeepSeek key > ' DEEPSEEK_API_KEY || exit 1
  printf '\n'
  export DEEPSEEK_API_KEY
  .venv/bin/python -B -m streamlit run app/main.py --server.address=127.0.0.1 --server.port=8512 --server.headless=true --browser.gatherUsageStats=false
)
```

仅在获准后导入合成 MIX，使用默认问题 “How many packets are in the first flow?”，勾选单次授权并点击「执行诊断」。一次诊断可产生多次计费请求。查看调用记录，在「证据与报告」回查引用、下载已通过校验的 JSON。失败或证据不足时保留提示，避免重复付费。下载文件由用户保管。清除会话并停止服务。

## 数据流与限制

- `src/` 的 C11 解析器逐记录读取经典 PCAP 2.4 Ethernet 文件，支持大小端、微秒/纳秒，输出整数纳秒时间和从 1 开始的 `packet_id`。单记录捕获上限 1 MiB。本地 CLI 不适用 UI 的 50 MiB 限制。解析 Ethernet II、IPv4、TCP、UDP、ICMP，不重组分片、不验证校验和、不解码载荷。拒绝 PCAPNG。字段和四类记录状态见[解析接口](docs/ARCHITECTURE.md#4-c-解析接口)。
- `analyzer/` 用受限子进程导入，默认最多 100,000 条、64 MiB stdout、30 秒，校验整批后建立证据索引、双向流、连接、序号和 RTT 观察。疑似重传无法直接推算丢包。无有效 RTT 样本时不能给出 RTT 数值。
- `agent/` 用 DeepSeek `deepseek-flash` 原生 Function Calling。六个只读工具只接收白名单参数。模型选事实，本地核目标、证据 ID 和数值，生成六字段报告。最多 6 轮、实际至多 5 次调用。只外发受支持的问题投影、必要脱敏统计及协议上下文，原始问题和 PCAP 留在本地。脱敏仍有残余风险，禁止输入敏感信息。
- `app/` 提供本地单用户 Streamlit 界面。监督条件不足时拒绝诊断。`scripts/` 的受控实验与 UI 分离。多链路建议基于主动 UDP RTT、超时比例和抖动。当前可信窗口才可用于现场判断，历史回放不能替代它。
- `evaluation/` 固定配对样本、真值和评分规则。默认关闭真实实验。实时抓包、VXLAN、生产选路和本地模型部署均在本版范围外。

## 可选的本机 UDP 实验

仅在另获授权的独占回环环境运行。用 `make build/probe_server build/probe_client` 构建。在终端一执行 `build/probe_server --bind 127.0.0.1 --port 0`，从 stderr 读取 `READY <port>`。仅在确认该进程仍持有端口时，在终端二把 PORT 换成实际端口，执行 `timeout 32s build/probe_client --host 127.0.0.1 --port PORT --count 5 --timeout-ms 500`。及时读取输出，非零退出或记录不全时丢弃整批。服务端 45 秒到期，也可 Ctrl+C 停止。确认进程和端口回收。

成功退出仍可能有超时或发送错误。超时比例以成功发送数为分母，零分母留空。主动 RTT 统计 UDP 往返，抖动取相邻有效 RTT 差值绝对值的均值。详见[探针协议和限制](docs/ARCHITECTURE.md#6-socket-与链路接口)。

## 完整回归

仅在允许本机 IPv4 回环、子进程和检测器的普通用户隔离环境执行。探针组会在自有回环端点收发 UDP。实验探针组使用测试驱动，无需特权。不要传入真实凭据。以下从已安装完整依赖的副本运行，任一步失败即停止排查。

```bash
(
  set -e
  unset DEEPSEEK_API_KEY
  export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
  export PYTEST_ADDOPTS='-p no:cacheprovider -ra -vv --tb=short'
  export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
  make build/packet_parser
  make test
  make test-sanitize
  make compare-tshark
  .venv/bin/python -B scripts/check_t04.py
  .venv/bin/python -B scripts/check_t05.py
  make test-probe
  make test-probe-sanitize
  make test-probe-lab
  make test-probe-lab-sanitize
  .venv/bin/python -B -m pytest -q tests/test_active_import.py tests/test_analyzer_*.py tests/test_link_quality.py tests/test_s4_*.py
  .venv/bin/python -B -m pytest -q tests/test_s5*.py tests/test_s6*.py
  .venv/bin/python -B -m pytest -q tests/test_s71.py
)
```

`make test` 只覆盖解析器。历史回归共 43 个文件、2,770 个普通节点通过，807 个检测变体属于同一批节点。TShark 可比字段 1,376/1,376 一致。真实 API、特权网络部署及人工判读均单独计证。详见[测试计划](docs/TEST_PLAN.md)。

## 评测与已知局限

2026-12-17 真实合成对照每题每组一次。A 一次性模型正确 3/12，B 工具可用的 Agent 正确 7/12，正常题误报各 0/4。24 次请求中 14 次未产生有效报告。B 实际工具调用 0 次，无法据此确定多轮调用收益。29 项引用存在，双 AI 判定支持的比例分别为 7/15、10/14。评阅方法在实验后调整，负责人只认可两项抽查并裁定分歧，完整人工核实待补。小样本结果不能外推到生产性能或成本。见[汇总数据](reports/S7_evaluation.json)和[测试报告候选](TEST_REPORT.md)。历史评测文档的待审字样保留原时点含义。

## 清理与许可

Makefile 没有 `clean` 目标。停止本次服务、确认测试子进程已回收并保存必要的脱敏结果。仅在上述新副本根目录，核实两目录均由本次独占创建且没有需保留的文件后执行。复用环境时跳过此命令。

```bash
rm -r -- build .venv
```

示例、T04 和配对样本由仓库生成逻辑合成，无需下载第三方抓包。未找到项目或合成样本的独立许可声明，授权范围待负责人决定。请勿推定已有开源或再分发许可。第三方依赖各自保留其许可，当前安装元数据显示 Streamlit 为 Apache-2.0，pytest 和 jsonschema 为 MIT，websockets 为 BSD-3-Clause。系统工具和间接依赖未随源码分发。

参阅[需求](docs/REQUIREMENTS.md)、[开发计划](docs/DEVELOPMENT_PLAN.md)和[架构](docs/ARCHITECTURE.md)。项目采用 AI 辅助开发、独立技术审核和负责人验收，三者的证据分别记录。
