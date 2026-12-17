# NetDiag Agent — 系统架构与技术设计

S1 已通过验收。第 4 节是已实现的 C 解析接口，S2.1 数据导入已通过独立审核和负责人验收，范围限于第 4.3 节及测试计划所列验证。S2.2 证据与资格已通过独立审核和负责人验收。S2.3–S2.6 已验收，含 F07、F08 修复。S2.7 统一入口与证据绑定通过独立审核和负责人验收。S2.1–S2.7、S2、R03、T04 均为 PASS。S3.1–S3.5、S3、R08、T05 已通过独立审核和负责人验收，均为 PASS。T05 限受控本地回环及失败行为。S4.1–S4.6、S4、R09、R10、T06、T07 在已审核范围内均为 PASS。S5 在 R04、R05、R12 和 T08、T09 范围内通过技术验收。S6 的 R06/T10 已通过。S7 附限制关闭，S8 正在准备交付。第 7–9 节保留规划口径，当前执行边界见第 10 节。接口调整需同步测试和文档，不改变冻结功能范围。

## 1. 技术选型
WSL2 Ubuntu（先验证 network namespace/netem；不支持则使用独立 Linux VM），C11/GCC/Make、GDB、ASan/UBSan；Python 3.11+、venv、pytest、Streamlit；Wireshark/tshark 作参考验证、tcpdump 生成授权实验 PCAP、iproute2/netem/iperf3 作实验工具。核心报文解析不依赖 libpcap、Scapy 或 tshark。S5 使用 DeepSeek Responses API，模型别名为 `deepseek-flash`，通过 Python 标准库 HTTPS 实现原生 Function Calling，设置 `reasoning.effort=none`。模型别名可能更新。

## 2. 逻辑架构
```mermaid
flowchart TD
 A[授权 PCAP] --> B[C packet_parser CLI]
 C[受控 Socket 探针] --> D[Python 分析层]
 B -->|NDJSON| D
 E[namespace / netem 实验] --> C
 D --> F[证据存储与只读工具]
 F --> G[脱敏与参数校验]
 G --> H[LLM Agent]
 H -->|有限轮次工具调用| F
 H --> I[报告校验]
 D --> J[Streamlit]
 I --> J
```

## 3. 目录规划
```text
src/             C 解析及探测
analyzer/        Python 数据导入、流分析、链路指标
agent/           provider adapter、工具注册、诊断循环、报告校验
app/             Streamlit
scripts/         本地实验搭建、清理、测试数据生成
tests/           单元、集成、评测
fixtures/        合成或获许可的测试样本
reports/         脱敏的真实评测产物
docs/            公开设计文档
```

## 4. C 解析接口
`build/packet_parser --input FILE`：stdout 仅 NDJSON；stderr 诊断；退出码 0=有效文件（可含被标记的非支持报文），2=输入/格式错误，3=运行错误。每条完整记录输出一行，包括不支持或异常的报文。下游 Python 层仅在进程正常退出且退出码为 0 后使用 NDJSON。失败时丢弃全部输出，即使此前已产生完整行。

每条记录包含 schema_version=1、packet_id（从1起）、ts_ns（整数）、captured_len、original_len、src_mac/dst_mac（本地可选）、ethertype、src_ip/dst_ip、ip_proto、ip_id、fragment_offset、more_fragments、src_port/dst_port、tcp_seq/tcp_ack/tcp_flags（整数）、tcp_payload_len、icmp_type、icmp_code、parse_status。不可用字段为 null，时间戳不使用浮点数。记录仅存元数据，不输出载荷。状态：ok、unsupported、truncated、malformed；文件级错误单独处理。大小端显式逐字节读取；验证每层头长度、IP total length、UDP length；不读取 padding 为载荷；分片不参与 TCP 推断；为每项错误添加测试。

### 4.1 报文边界与字段口径

- MAC 使用小写、冒号分隔的十六进制字符串。Ethernet II 的 EtherType 是大于等于 1536 的整数。0–1500 为长度字段，1501–1535 保留，两者均仅保留 MAC，ethertype 置 null，状态为 unsupported。ARP、IPv6、VLAN 等只输出外层 Ethernet II 字段。
- FCS 未声明时不猜测或扣减。声明 0 或 4 字节时，帧可用长度为 `min(captured_len, original_len - fcs_bytes)`，先检查原始帧至少容纳 14 字节和声明的 FCS。其他已声明长度按异常 Ethernet 帧处理，标记 malformed 并留空协议字段。无 FCS 校验。
- IPv4 地址为点分十进制，ip_id、ip_proto 为整数，fragment_offset 为字节偏移（低 13 位乘 8），more_fragments 为布尔值。MF 或非零偏移均不推断传输层、不重组。只按 IHL 跳过 options，IP 结束位置由 Total Length 限定，排除 padding。完整且结构可信的 IPv4 基础头字段在后续截断时保留。
- 按 [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html) 校验 IPv4 保留位为零，MF 置位时声明数据长度（Total Length 减首部字节数）须为 8 的倍数。按 [RFC 6274 §3.7](https://www.rfc-editor.org/rfc/rfc6274.html#section-3.7) 进行单片初筛，要求字节偏移加当前 Total Length 不超过 65535，包含当前首部空间。不关联首片，无法证明含不同选项的整份数据报一定可重组。
- [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.html) 说明 DF 也可禁止已有分片继续分片，[RFC 6274 §3.6](https://www.rfc-editor.org/rfc/rfc6274.html#section-3.6) 记录了 DF 与 MF 并存的实际情况。因此 DF 单独置位不影响正常解析，DF 与 MF 或非零偏移并存仍按分片处理，不据此断言分片过程违规。确定的保留位、对齐和范围错误优先标记 malformed。
- 在已识别层，已证实的结构矛盾或原始长度不足为 malformed，仅捕获不足为 truncated；不支持的协议或分片为 unsupported，不再深入解析。完整支持且通过所列结构检查为 ok。缺少 IP 末尾之后的 padding 或 FCS 不影响完整 IP 包状态。报文状态独立于文件结构错误。部分输出只有进程退出 0 时才可用于诊断。

### 4.2 传输层字段口径

- 仅处理未分片的 IPv4。传输层声明长度为 Total Length 减去 IHL 字节数。可用字节取声明长度与实际剩余捕获长度的较小值。即使截短，已经可证实的非法长度仍优先判为 malformed。
- TCP 首部至少 20 字节，Data Offset 按 4 字节计，必须落在声明长度以内。tcp_seq 和 tcp_ack 为线上无符号 32 位原值。tcp_flags 为 TCP 偏移 12 的网络序 16 位值与 `0x01ff` 按位与，低位到高位依次为 FIN、SYN、RST、PSH、ACK、URG、ECE、CWR、AE（历史 NS 位），不含其余保留位。完整 TCP 报文的 tcp_payload_len 为传输层声明长度减 TCP 首部字节数。
- UDP Length 包含至少 8 字节首部（[RFC 768](https://www.rfc-editor.org/rfc/rfc768.html)）。小于 8 或超过未分片 IP 声明数据长度为 malformed。相等时正常检查首部和截短。合法下限以上但小于 IP 数据长度时可能存在 [RFC 9868 §7–8](https://www.rfc-editor.org/rfc/rfc9868.html#section-7) 所述 surplus area。完整捕获标记 unsupported，缺少 IP 声明范围内字节标记 truncated，两者均不输出端口，不验证或解码 UDP Options。若长度字段已捕获，明确非法的长度优先于截短。Ethernet padding 不参与比较。
- ICMPv4 保守要求至少 8 字节，仅读取 icmp_type、icmp_code，不输出端口，不深入内嵌原始报文。
- 传输层首部不完整（含 TCP options）或已发现结构错误时，传输层字段全部为 null。头部完整而仅数据截短时保留可信头字段，tcp_payload_len 置 null。不校验 checksum、选项内容或 FCS，不解析应用载荷。

### 4.3 Python 导入边界（S2.1）

Linux/WSL，Python 3.11+，依赖 procfs 和本地普通文件。`analyzer.load_capture(path: Path, *, limits: ParserLimits) -> Capture` 仅返回完整的不可变 records 元组。`validate_record(obj: object, expected_id: int) -> PacketRecord` 处理单个已解码对象，原始 JSON 重复键在解码时检查。PacketRecord 保留 S1 的全部 23 键、文件顺序、整数纳秒、零和 null。成功导入的 Capture 是第 5 节统一分析入口的输入。

父进程只读非阻塞打开输入，fstat 检查普通文件，必要时将描述符移至 3 以上。仅传递指定 FD。通过固定解释器和启动文件以 -I -S -B、参数数组、独立会话、DEVNULL stdin 和最小环境启动，无 shell 或 preexec_fn。启动文件复核预算并设置子进程限制，成功后 execve 固定 build/packet_parser，使用 --input /proc/self/fd/N。配置或执行失败退出 125。项目安装目录和 Python 解释器属于可信边界，不能由不可信调用方写入。生产接口无程序选择参数。

| ParserLimits | 最小值 | 默认值及硬上限 |
|---|---:|---:|
| wall_seconds | 大于 0 的有限数 | 30 秒 |
| cpu_soft / cpu_hard | 各 1 秒，软不超过硬 | 20 / 25 秒 |
| address_bytes | 16 MiB | 256 MiB |
| stdout_bytes / stderr_bytes | 各 1 B | 64 MiB / 64 KiB |
| line_bytes | 1 B | 4096 B，不含 LF |
| max_records | 1 | 100000 |
| nofile | 8 | 32 |
| chunk_bytes | 1 B | 64 KiB |

除墙钟外均为严格整数，禁止 bool。子进程禁用 core。双管道非阻塞轮询，按字节累计，先判限再处理。stderr 只暂留前 129 字节用于已知诊断匹配。单调截止时间覆盖导入、校验和退出等待，超时失败。内核阻塞调用本身无法由此硬中断。子进程退出后先用 waitid 保留其进程标识，清理时向独立进程组发 SIGKILL 后回收直接子进程，回收最多额外等待 1 秒。调用进程须保留常规子进程等待语义。该方案不能隔离主动逃离进程组的程序，也不能保证不可中断内核等待中的进程立即消失。

严格 UTF-8 和逐行 LF，拒绝空行、尾随内容、嵌套、重复或错误键集合、浮点和非有限值。检查类型、取值范围、连续编号、长度、地址、分片、状态和字段分组。保留时间倒退及合法异常报文。只检查可见字段，不重建 IHL、FCS、SnapLen、TCP options 或校验和。双 EOF、正常退出 0、预算及 Schema 校验全部通过后，要求同一 FD 前后的大小、mtime_ns、ctime_ns 一致，且文件长度等于 24 + Σ(16 + captured_len)。空批次仅接受成功解析的 24 字节头。该检查能发现记录遗漏和部分输入变化，不能证明内容未被修改。

失败整体丢弃。SchemaError 表示记录或分帧异常。ParserError.reason 区分输入、格式、启动、运行、信号、超时、各项超限和完整性错误。退出 2 仅对完整匹配的已知诊断细分，否则为 input_or_format。子进程返回码可用时由 returncode 保留，信号以负值表示，不根据 SIGKILL 推断内存不足。父进程以记录数、输出和缓冲区控制数据结构规模，未对父进程施加 RLIMIT_AS。该预算独立于 50 MiB 上传限制。POSIX 限制不能提供完整沙箱。导入仅运行普通构建。Sanitizer 通过原有独立构建执行，避免与地址空间上限冲突。

### 4.4 单次捕获内的证据与分析资格（S2.2）

`build_evidence_index(capture: Capture) -> EvidenceIndex` 仅接受 S2.1 已验证批次。冻结的索引持有单个 Capture 强引用，不复制记录，不建立字典或预计算分类表。构建时顺序检查实际 Capture、tuple、PacketRecord 类型、整数版本 1 及从 1 连续的严格整数编号。空元组合法。类型错误含 bool 编号抛 TypeError，错误版本或不连续编号抛 ValueError。检查限于索引不变量，手工构造的模型不能替代 S2.1 的完整校验。

`index.lookup(packet_id: int) -> PacketRecord` 先检查类型与范围，再返回原 records[packet_id - 1] 对象。非严格整数抛 TypeError，编号小于 1 或大于记录数抛 IndexError。每次构建 O(n)，回查 O(1)，索引额外空间 O(1)。索引存活期间保留整个捕获。编号由调用方与对应索引一起使用，单独的整数无法识别来源文件。时间倒退、同值重复、分析排除均不改变编号或删除证据。

`classify_packet(packet: PacketRecord) -> PacketEligibility` 按需返回冻结结果。flow_eligible、icmp_eligible、tcp_candidate 对应 flow_exclusion、icmp_exclusion、tcp_exclusion。各用途的首要排除原因是稳定的 Exclusion 字符串枚举，None 表示允许该用途。下表仅描述资格，TCP 候选仍需后续按连接、方向、序号和确认关系验证。

| 记录 | TCP/UDP 基础归流 | ICMP 单独统计 | TCP 深度候选 |
|---|---|---|---|
| ok 未分片 TCP，字段完整 | 是 | 否 | 是 |
| ok 未分片 UDP，字段完整 | 是 | 否 | 否 |
| ok 未分片 ICMP，字段完整 | 否 | 是 | 否 |
| truncated 未分片 TCP/UDP，完整可信头及端口 | 是 | 否 | 否 |
| truncated ICMP、传输字段不可用、分片、malformed、unsupported | 否 | 否 | 否 |

优先依次排除 malformed、ipv4_fragment、unsupported，再检查以太网、IPv4 和各协议所需字段。缺失依次对应 missing_ethernet、missing_ipv4、transport_fields_unavailable。UDP surplus 完整时为 unsupported，截短时端口不可用，不能从空值断定原始首部是否缺失。协议不适用分别为 not_tcp_udp、not_icmp、not_tcp。截短但头完整时以 truncated_tcp 或 truncated_icmp 排除深度分析或独立统计。手工构造的 ok TCP 缺少载荷长度也按 unknown_tcp_payload_length 排除。零端口、序号、确认号、标志和载荷长度均保留。仅缺失尾部填充或 FCS 时仍按 S1 的 ok 处理。

## 5. Python 分析规则

### 5.1 双向流及独立 ICMP 统计（S2.3）

`build_flows(capture: Capture) -> FlowTable` 接受 S2.1 已验证捕获。结果以 index 绑定原记录，返回冻结的 flows、icmp、summary。分类复用 S2.2，按原顺序保存 packet_id 和 Direction。TCP/UDP 仅纳入 flow_eligible，按协议与两端 (IPv4Address, port) 数值排序，较小端为 A。方向为 A_TO_B、B_TO_A 或端点相同时的 UNKNOWN。flow_id 从 1 按键首次出现次序分配，仅在本捕获内使用。ICMP 仅纳入 icmp_eligible，以协议和数值排序的地址对独立分组，不设端口，逐条保留 type、code 和证据。

total、a_to_b、b_to_a、unknown 分别记录包数、captured_len 与 original_len 之和、parse_status 为 truncated 的数量。三方向相加等于总量。first_ns、last_ns 为最小与最大整数纳秒时间戳，不重排证据。throughput_bps 用捕获帧字节总数乘 8000000000 再除以时间差纳秒，分子及时间差保持整数，最后一步 Python float 除法可能舍入，零时长返回 None。该抓包观察值包括已捕获头部及填充，不能代表应用有效载荷速率或链路容量。

summary.records 等于 port_packets、icmp_packets 和 excluded 之和。排除项每包只计一次，协议 1 取 icmp_exclusion，其余取 flow_exclusion。空捕获为零和空元组。所有原记录均可通过 index 回查。哈希分组后按各组证据累计，每条只属于一组，通常用时 O(n)，辅助及输出空间 O(n + f)，总组数 f ≤ n。普通字典复杂度按平均情况，极端碰撞无最坏线性保证。输入沿用最大 100000 条预算，未复制 PacketRecord。

### 5.2 TCP 连接观察（S2.4）

`split_connections(flows: FlowTable) -> TcpConnectionTable` 仅消费 build_flows 的结果，从其绑定的 EvidenceIndex 回查，不接受另一 Capture。调用方应保留整张表，不手工拼接不同文件的内部结构。ConnectionKey 由 FlowKey 和从 1 起的流内实例号组成。connections 按流首次出现顺序及实例号排列，每个实例保存 flow_id、按文件顺序的 packet_ids、握手、关闭、rst_id 和限制。events 按文件顺序为每个 TCP 归流包保留一条记录，含 packet_id、方向、原 flags、事件种类、可空连接键和原因。UDP、ICMP 和未归流记录不生成 TCP 事件。归流但不具 tcp_candidate 资格的截短 TCP 仅生成 excluded 事件，绝不推进状态。方向不明和无法归属的包均保留在流级，connection 为 None。原始标志可以回查，不代表已验证事件。

**实例边界。** 使用文件顺序，不用时间间隔。首次同步请求开始一个观察实例。中途包可形成 midstream，孤立 SYN+ACK 为 partial，未观测不等于失败。观察到归属明确的 RST 或完整关闭后，只允许后续独立 SYN 开启下一观察实例。重复 FIN、RST 以及其他边界后非 SYN 包留在流级。实例号表示观察分段，不能证明实际建立了新连接。RST 只记录方向、编号和标志，不证明对端接受、终止连接或任何故障原因。

**握手。** 控制段末端等于 (seq + 1 + tcp_payload_len) mod 2³²。仅支持完整确认 SYN 数据。首个反向 SYN+ACK 必须准确确认发起端末端。第三包须沿初始方向、带 ACK、不带 SYN/FIN/RST，seq 和 ack 分别等于两端的 SYN 末端，可携带数据。记录初始 SYN、有效回复和末次 ACK 的编号。握手中同向同序号且数据长度相同的 SYN 或同确认关系的 SYN+ACK 仅记为重复候选，不计算重传。明确缺失标记 partial 或 midstream，方向和确认关系不符的包不参与确认。未解决的错配、竞争回复、同时打开等可标 ambiguous。证据充分时记录 complete，不推断端点内部状态。

**关闭。** 每个方向保留首个 FIN 和首次匹配确认的编号。只接受后续反向带 ACK 且恰好确认 FIN 末端的包。FIN 可同时确认对端 FIN。已发送 FIN 的一侧后续普通 ACK 还须序号为自身 FIN 末端且无数据。重复同序号同长度 FIN 不覆盖首证据。一个 FIN 为 one_fin，两侧 FIN 缺任一确认是 both_fins_unconfirmed，两侧各自获确认才为 complete。相互矛盾的 FIN 或 FIN 后数据将相关观察标为歧义。RST 独立于 FIN 状态。

**保守归属。** 活跃期间意外 SYN、冲突控制标志或竞争的有效回复会停止本流后续可靠归属，保留既有可证实事件。复用时按方向记录既往初始序号、期望确认末端和握手两端末端组合。相同初始序号或末端会留下限制，既有组合不能再次当作新握手的充分回复。复用后握手期间仅在反向 RST 带精确 ACK 且初始序号及末端均未复用时归属。握手后普通包及关闭控制还要求序号和确认号匹配已知 SYN 或 FIN 末端。数据传输后超出这些关系的包可能被保守排除。旧报文与新报文完全重合时无法从单点元数据证明真实归属。连接切分只处理控制关系。数据序号与事件由 5.3 跟踪，5.4 复用这些观察估算 RTT。

**历史部分握手与 RST。** 每流分别保存 (实际方向, ACK, SYN+ACK 末端) 和 (实际方向, RST 序号, 有效 ACK 或 None) 首次出现的实例号。孤立回复也保留观察到的关系，不补造初始 SYN。与历史实例相同的关系标 possible_previous_instance，不可确立新实例握手或重置。当前实例重复与独立新回复仍分别处理。

**资源。** 逐流维护一个当前实例，每方向至多一个首 FIN 和一个对应确认，历史签名只做集合成员查询。事件按原记录槽位恢复文件顺序，无全表逐连接扫描或组合搜索。普通哈希条件下用时 O(n)，含记录槽位、证据与签名集合的空间 O(n)。每条归流 TCP 记录最多一个事件，连接数不超过候选包数，流和连接数各不超过 100000 条输入预算。只引用已有记录。

### 5.3 序号覆盖与 ACK 观察（S2.5）

`analyze_tcp(connections: TcpConnectionTable, *, segment_limit: int = 100000) -> TcpAnalysisTable` 仅接受绑定原捕获的连接表。每实例分实际方向重建。按文件顺序取 S2.4 可靠归属和 S2.2 候选，RST 单独排除。unassigned 保留未归属或不能定位的记录编号及原因。若实例首末报文之间有未归属的同流包、无法分端口的同 IP 对 TCP（含分片）或无法定位的截短/畸形外层，保守停止该实例后续推断并给出原因编号。可能漏报。未把被排除的包填入任何序号空间。

`unwrap_seq(raw, reference)` 以展开整数参考点取最近同余值；无参考或恰距半空间返回 None。每方向首次消耗以线上序号为局部坐标起点，后续相对已见最大右端展开。连续观察可跨多圈。单次距离超过 2²⁶ 或新起点领先连续覆盖前沿超过 2²⁶ 时保守停止。该内部预算不代表 TCP 窗口。无从辨认恰好遗漏一整圈的捕获。原始 uint32 仍在索引中。每个区间为 [start,end)，长度为载荷长度加 SYN 和 FIN 各一位的消耗，零消耗无区间，未知长度不补零。

SequenceTracker 先压缩端点再按文件顺序回放，只将已出现区间计入覆盖。线段树保存覆盖长度和一个实际见证编号，后继跳转跳过已覆盖单元。每个单元只首次写入，重叠事件不复制整段历史。正常扩展、向前缺口、更早但无已知缺口、填补缺口候选、完全和部分重叠分别计数。完全重叠时，在同实例和方向比较展开区间、flags、原始 ACK、IP ID、MAC、捕获和原始长度，相同为重复观察候选，其余为疑似重传。部分重叠标歧义。缺乏窗口、SACK、时间戳选项及载荷，无法区分全部窗口更新、零窗口探测、重复捕获或重传。不得据此计算真实丢包率。

仅设置 ACK 标志的有效包进入反向确认轴。用上次确认或首次发送起点为参考，只允许推进到连续覆盖前沿。首个无已知基线的有效 ACK 只建基线。先于发送的 ACK 只有与首个发送起点匹配时可作基线。SYN 可给出该方向起点。陈旧值不回退；越界、距离或基线冲突会停止该确认轴。重复 ACK 候选要求同方向确认值相同、之前有 ACK 证据、该包无载荷且仅 ACK（允许 ECE/CWR）、反向已观察到连续覆盖中的未确认数据。记录前一确认和数据编号。控制包不作为重复纯 ACK，纯 ACK 不算数据重传。

packet_count 为实例已归属报文数。events 为序号消耗观察或停止标记，acknowledgements 为 ACK 观察，同一报文可同时产生两者。counts 分列覆盖、重叠子类及确认事件，不可求和作总包数。每方向段预算为 1 至 100000，超过后报告 segment_limit，不再生成后续可靠事件。单方向 m 个段最多 2m 个端点，树及后继结构 O(m) 空间，整批排序和查询合计 O(n log n)，单次首次覆盖多个单元可达 O(m log m)。字典按平均常数查询，极端哈希冲突整批可退化至 O(n²)。总空间 O(n)，每事件额外历史编号最多两个。

### 5.4 被动 RTT 样本（S2.6）

`estimate_rtt(tcp_analysis: TcpAnalysisTable) -> RttAnalysis` 保留输入引用，单向沿 connections、flows、index 回查同一 Capture。按实例和发送方向复用 5.3 的展开坐标与反向 ACK 推进，无第二套序号算法。只考虑已知基线至新确认位置的区间。无已知基线时首个有效确认只建基线。回退、重复、超出连续观察、无效或停止的 ACK 不产生样本。未置 ACK 标志不会形成确认事件。

按 ACK 文件编号和区间右端分别二分，找出每次发送可影响的后续推进窗口。差分数组分别累计窗口相交次数和确认前重叠次数。只收恰好一次、整段与推进区间相等、正常扩展的非控制发送。反向必须为纯 ACK（可带 ECE/CWR）。累计多段、部分确认、控制段（含 SYN/FIN 上的数据）、捎带确认和乱序候选均保守排除。确认前的重复观察、疑似重传或部分重叠污染所有受影响窗口，确认后出现的重复不追溯改变先前样本。控制序号消耗仍由 5.3 计入。复用连接的归属限制可使可用样本减少。

RttSample 记录连接键、发送方向、两个本地编号、发送区间与整数纳秒差。仅取文件顺序更晚的确认。负差、零差（可能受分辨率限制）及两者间捕获时钟倒退均排除，倒退检查覆盖全文件，可能连带排除无关流。按 ACK 编号输出样本。每实例汇总数量、最小、最大和 Fraction 精确均值，无样本时数量为 0、其余为 None。数值包含采样位置、延迟确认、时钟误差及观察不完整的影响，不能等同于网络传播时延。

exclusions 保留上游未归属及停止原因，并对未推进的 ACK、无匹配推进的发送和未采纳的推进窗口各记一次判断。按 reason 汇总，单位为判断次数，同包可涉及多项。详细重叠证据沿 tcp_analysis 回查。n 条记录耗时 O(n log n)，额外空间 O(n)，无发送与确认的笛卡尔积。

### 5.5 统一分析入口（S2.7）

`analyze_capture(capture: Capture, *, segment_limit: int = 100000) -> AnalysisResult` 仅接收同一次成功导入的不可变批次。保留 100000 条上限及 5.3 每方向段上限，进一步缩小段预算只影响序号及下游推断。导入失败不会进入分析。入口按顺序各调用一次 build_flows、split_connections、analyze_tcp、estimate_rtt。既有导入超时和子进程资源限制只在导入阶段生效。

冻结的 AnalysisResult 只持有 rtt，沿 rtt.tcp_analysis → tcp.connections → connections.flows → flows.index 取回原链。只读属性 tcp、connections、flows、summary、index 均引用同一批次。flows.icmp 为独立统计，summary.exclusions、connections.events、tcp.unassigned、各实例 limitations 和 rtt.exclusions 保留各自口径。编号只能由所属结果的 index.lookup 查询。调用者应通过入口构建结果，不拼接手工构造的内部表。该接口没有外部序列化契约。若以后编码 JSON，须为 Fraction 均值明确选择分子分母或带精度约定的数值转换。

统一视图只额外持有一个引用，不复制报文或再建全捕获索引。常规哈希条件下整条分析流水线耗时 O(n log n)、空间 O(n)，沿用 5.3 的碰撞及证据缺口限制。

### 分析约束
- 双向流键：协议 + 排序后的 IP/port 端点对；保留方向，ICMP 不伪造端口，必要时仅单独统计。对 TCP 多次连接用 SYN/结束状态切分，不能确定时标注歧义。
- TCP 序号按 32 位环形空间处理，区分重叠序号区间、乱序与重复观察；重传为疑似标记而非直接证明丢包。SYN/FIN 消耗序号；不把纯 ACK 重复当重传。
- RTT：从可匹配的发送与反向确认获取样本，排除重传/歧义样本；无足够样本返回 null，不编造。握手/RST 只能报告观察到的证据，缺失握手可能源于抓包起点。
- 吞吐量：标明抓包时间窗口、字节口径；零时长不可计算。证据 ID 稳定映射到本地报文编号。

## 6. Socket 与链路接口

### 6.1 NDGP v1 与本地服务端（S3.1、S3.2，PASS）

每个 UDP 数据报仅含 24 字节应用消息。偏移 0–3 为 ASCII NDGP，4 为版本 1，5 为请求 1 或回复 2，6–7 必须为零，8–11 为网络序非零 uint32 序号，12–23 为原样传输的 12 字节 nonce。线格式最大序号为 UINT32_MAX。probe_message_t 仅保存 kind、seq、nonce。probe_encode 要求容量至少 24，probe_decode 要求等长。两者先读完再写，失败保持输出不变。字节区可未对齐或与有效、对齐的消息对象重叠。probe_reply_matches 核对方向、相同非零序号与全部 nonce。它不校验地址或时间，不提供身份认证。

`build/probe_server --bind 127.0.0.1 --port PORT` 仅用于明确授权的本机实验。两参数各一次，地址精确匹配，端口为无前导零十进制 1024–65535 或单独的 0。0 由内核分配。参数合法后创建非阻塞、CLOEXEC 的 IPv4 UDP socket，独占绑定并用 getsockname 复核地址和端口。成功后 stderr 输出一行 `READY <实际端口>`，stdout 为空。假定监督者及时读取专用 stderr，输出就绪检查不能保证慢文件系统的硬实时写入。

recvmsg 逐包重建地址和消息状态，拒绝 MSG_TRUNC、来源结构长度或族错误、非 127.0.0.1、源端口小于 1024、自身端点、非等长、格式错误、回复方向及序号超过 100 的输入。每个合法请求至多原路返回一次，仅将 kind 改为 2。无效请求静默丢弃，仍计入数据报预算。无会话或去重表，重复请求适用同一限速。

使用 CLOCK_MONOTONIC 整数纳秒，检查 timespec、乘加溢出和倒退。固定截止 45 秒，剩余时间向上取整至毫秒，单次接收等待至多 250 ms。poll 和接收遇 EINTR 或 EAGAIN 后回到原截止检查。每进程最多 8192 次接收等待、4096 个数据报、100 次成功回复。下一次需要超限操作时退出 3。上次成功发送返回后不足 50 ms 的请求直接丢弃。检查时间与系统调用之间可能被调度中断，限制不跨进程。

SIGINT、SIGTERM 或正常到期退出 0，参数错误退出 2。SIGHUP、初始化、READY、时钟、预算、不可恢复收发、发送短写和关闭错误退出 3。信号处理只置标志，忽略 SIGPIPE 以便处理写失败。诊断为固定短行，不回显输入。socket 只关闭一次。其他未处理的致命信号可导致进程异常终止，监督者须检查退出状态。

### 6.2 本机主动探测客户端（S3.3，PASS）

`build/probe_client --host 127.0.0.1 --port PORT --count N --timeout-ms T`。仅由操作者显式启动，必须事先确认本次授权的唯一实验端点，不能由 Agent 指定目标。地址必须为精确字面量，不解析 DNS。参数各一次，十进制数无前导零。PORT 为 1024–65535，N 为 1–100，T 为 1–1000 ms。先限各值，再验证 (N−1) × max(T,100) + T ≤ 25000 ms。程序只能验证地址范围及格式，无法验证端口所有权。

一个非阻塞 CLOEXEC IPv4 UDP socket 显式绑定 127.0.0.1:0，核验实际地址、非特权端口并排除自身端点，再 connect 到指定对端。每次仅一枚在途探针。seq 按尝试从 1 递增。每次独立用 getrandom(GRND_NONBLOCK) 填满 12 B，短读与 EINTR 共用 16 次上限。零进展、不可用或耗尽均不回退到弱随机源。nonce 只作关联。每次 send 只调用一次，返回后至少间隔 100 ms 才能再次发送，失败也节流，等待回复时间可抵扣。每次探针节流和接收共用至多 256 轮 poll。限制按进程生效。

采用第 6.1 节的单调时钟检查。全局截止 30 s，含初始化、测量和输出。发送前取 t0，剩余全局时间必须容纳完整单次窗口。单次截止 D = t0 + T × 10⁶ ns，poll 剩余时间向上取整，提前唤醒、EINTR、EAGAIN 和错误报文不续期。recvmsg 返回后立即取 t1。仅当 t0 ≤ t1 < D 且未达全局截止、来源结构完整且地址族/IP/端口匹配、无 MSG_TRUNC、长度恰为 24、NDGP 格式及方向合法、seq 与全部 nonce 相同时接受首个回复。迟到、重复或不匹配回复不能改写已完成行。有效 RTT = t1 − t0，允许零值。排队、服务端处理与调度均影响观测。该值独立于第 5.4 节基于捕获文件的被动 TCP RTT。

| status | sent | received | timeout | rtt_ms |
|---|---|---|---|---|
| ok | true | true | false | 非负且小于 T |
| timeout | true | false | true | null |
| send_error | false | false | false | null |

完整发出 24 B 才计 sent。未获得及时有效回复记 timeout。发送 EAGAIN、ENOBUFS、EINTR 记 send_error，无补发。短发送、异步网络错误、异常 poll 事件、不可恢复接收错误、时钟异常、超限、信号终止、输出或关闭失败均弃批。退出 2 表示参数拒绝，3 表示运行错误，0 允许有超时或发送失败。未捕获的终止信号也可能产生异常退出。只关闭一次所持 socket。

### 6.3 主动探测 NDJSON v1（S3.4，PASS）

`probe_summarize(rows, length, expected, timeout_ms, out)` 要求独立输出对象，先验证数量、预算、连续序号、状态和 RTT 范围。非 ok 的内部 RTT 存储为零，是否有样本只由状态决定。失败不修改输出。stdout 在测量及统计结束后集中写出。UTF-8，每行一个固定键集对象并以 LF 结束。每行共有 schema_version=1、type、link_id="loopback"，不含原始地址、nonce 或报文。此契约与第 4 节 PCAP NDJSON 分离。

- 前 N 行 type="probe"，另含 seq、sent、received、rtt_ms、timeout、status，按上表从状态派生。
- 唯一末行 type="summary"，另含 attempts、timeout_ms、sent_count、send_errors、sample_count、timeouts、loss_rate、rtt_p50_ms、rtt_p95_ms、jitter_pairs、jitter_ms。attempts = N = sent_count + send_errors，sent_count = sample_count + timeouts。
- 丢失比例 loss_rate = timeouts / sent_count，范围 0…1，成功发送为零时为 null。仅描述在时限内未收到有效回复的往返探测比例，不推断单向真实丢包或 TCP 重传。
- 设 K 为有效样本数。百分位按排序副本最近秩计算，零基下标为 (p × K + 99) / 100 − 1，整数除法，p 为 50 或 95。K 为零时两项均为 null。抖动按原序相邻有效 RTT 绝对差求均值，跳过缺失，不补零。jitter_pairs = max(K−1,0)，无配对时为 null 的字段是 jitter_ms。仅描述 RTT 波动，不计算单向抖动或链路评分。
- 时间内部为整数 ns，抖动先舍入至 ns，丢失比例舍入至百万分之一，正数恰半向上。RTT、百分位和抖动输出毫秒，和丢失比例一样保留六位小数。用整数与字面量小数点格式化，不变更 locale。

每行含 LF 最多 512 B，stdout 最多 64 KiB，stderr 仅一条固定短诊断，低于 4 KiB。输出最多 512 轮，每轮等待可写最多 500 ms，单次写入不超过 512 B。处理短写和中断，忽略 SIGPIPE 并检查写入、关闭和全局截止。保留继承描述符共享状态，不修改 O_NONBLOCK。poll 与 write 之间仍有竞争，慢文件系统等可能阻塞。需独占输出、及时排空和外部墙钟监督，不提供硬实时保证。调用方须同时核验退出 0、完整 EOF、全部行、唯一末行及重算一致性，非零退出即使已有完整输出也丢弃。当前校验器只用于测试。

### 6.4 综合验证边界与后续接口（S3.5，PASS）

显式综合目标通过 READY 或持有的内核分配端口同步，以正式双 C 端验证正常回环，以独立 Python 应答端控制缺失和错配。精确截止与发送异常由专用测试程序注入，场景开关仅存在于测试构建。监督者检查退出码、管道、FD 和端口回收。实际测量与合成输入分列在 [T05 记录](../reports/S3_t05.json)，复核步骤见[测试计划](TEST_PLAN.md)。测试侧校验器逐条重算，不参与产品数据流。

S3 的回环 CLI 与 v1 契约保持不变。独立的实验入口沿用 NDGP v1，只允许固定的三对端点。控制器核验接口和队列，探针在创建 socket 前核验继承的授权、角色、进程、namespace、固定端点与预算。实验 NDJSON v2 每行含 run_id、batch_id 和 L1/L2/L3 的 link_id，统计语义沿用第 6.3 节。

### 6.5 主动测量与链路质量评估

受控部署由已授权的管理器负责。普通用户在部署前登记 `scripts.s4_run.LiveSession(number)`。一次性 `receive()` 在核对现场凭据、完整输出、退出、清理和独立复算后发布 `MeasurementRound`。三窗按 A/B/C 排列，各自的 `MeasurementWindow.slots` 固定为 L1/L2/L3。每个 `Measurement` 含原序 `rows`、`summary`、采样和配置摘要及进程回执。这里的 RTT 是主动 UDP 往返测量，与被动 TCP RTT 分开。

只读调用方把原窗口交回原会话，调用 `session.evaluate(window, as_of_ns=...)`。显式时点使用同次启动的 CLOCK_MONOTONIC 纳秒。默认每批自客户端结束算起最多 300 s，三次放行最大偏差 250 ms。复制件、跨窗、缺槽、配置不一致、未来或过期均拒绝。历史 `analyzer.link_quality.replay(result, window)` 使用原轮末事件时间，输出标为 replay。序列化结果不能赋予现场身份。

默认实验策略为 p95 ≤ 100 ms、超时数 / 成功发送数 ≤ 1%、jitter ≤ 20 ms。分母为零、全超时、仅一个有效样本、缺指标或有发送错误时为 UNKNOWN。其余按三项阈值判 QUALIFIED 或 UNQUALIFIED。仅合格项按 p95、精确超时比例、jitter 依次升序分组。同组并列，最前两组依次为首选和备用，缺组返回空元组。建议不触发探测或改路。

只读消费 `Decision` 时保留 source、时点、策略、比较范围、实际指标、理由、名次、主备及限制。每个 `LinkResult.evidence_ids` 按 `run/window/link/batch/summary` 和同前缀的 `config` 精确索引。前者回查该槽原始行和汇总，后者回查采样、计划及该设备的前后队列读回。索引只在对应会话内解释，查无记录即证据不足。禁止从 ID 拼接路径或向外传递原始账本、端点、进程和宿主信息。

## 7. Agent 工具契约
| 工具 | 参数 | 返回 |
|---|---|---|
| get_flow_stats | flow_id 可选、limit | 聚合流数据、证据 IDs |
| analyze_tcp | flow_id | 握手/RST/疑似重传及局限 |
| analyze_rtt | flow_id | RTT 样本摘要及证据 |
| inspect_packets | evidence_ids（最多20） | 脱敏报文元数据 |
| compare_links | profile、link_ids | 探针指标、规则评分及依据 |
| analyze_connections | flow_id 可选 | 连接异常摘要 |

各工具返回 `{status, data, evidence_ids, limitations, error}`；未知工具/参数拒绝，不允许执行任意 shell、读取任意路径或主动探测由模型指定的主机。主动探测由用户在实验环境显式启动，Agent 只读其结果。

诊断循环：用户问题→模型选择工具→校验参数→本地执行→脱敏结果→模型继续或输出报告。最多 6 轮、12 次工具调用（初始上限），每次有超时和输出限制；预算耗尽时给出不完整报告。模型适配器统一处理错误、限流与无密钥；测试使用明确标记的 fake provider，真实评测单独运行。证据 ID 校验失败时拒绝结论或标记未验证，不以模型自报概率当置信度。confidence 为 high/medium/low/insufficient，基于证据充分性。

### S5 已实现的报告流程

`agent.loop` 在一次诊断内按白名单重建无状态历史。模型自主选择工具，本地校验整轮响应，每轮至多执行一次合法调用，第六轮只收报告。无自动重试或提供方切换。被动证据来自同一分析批次，主动比较只读取原会话中仍有效的已发布窗口。

模型选择指标、证据 ID 及必要方向。本地按指定对象、范围、单位和方向核验，读取可信值，保留截断和时间原点不确定等限制。假设和只读建议须有依据。正式报告包含 `finding`、`evidence_ids`、`possible_causes`、`confidence`、`limitations` 和 `recommendations`。无法验证有效事实时保留不完整状态。

## 8. 数据与隐私
文件解析在本地。外发数据只包含必要统计和匿名化端点（会话稳定映射）、必要协议字段与证据 ID。默认不外发 MAC、原始地址、载荷、密钥和本地路径。问题文本外发前提示用户避免敏感信息。S5 将问题原文保留在本地，仅发送受支持的诊断意图、必要条件和已知会话别名。每轮发送前检查完整序列化请求。脱敏是风险降低而非匿名性保证。工具输出仅作为数据处理。日志只记录脱敏参数/状态/耗时，不保存密钥。临时文件按会话清理。上传名不能决定实际文件路径。

## 9. UI 与错误处理
Streamlit 仅本地；页面显示输入、解析摘要、流及异常、链路评估、问答及证据、调用轨迹、报告下载。无模型时分析可用、AI 状态明确不可用。解析失败、超时、证据不足、API 错误均显示明确提示。

<!-- S81 -->
## 10. 当前执行边界（2026-12-17）

本节说明第 7–9 节设计在交付候选中的具体实现。需求、早期预算和历史验收口径保持原义。

|入口|实际约束|
|---|---|
|`agent/provider.py`、`agent/loop.py`|DeepSeek Responses，`deepseek-flash`，`reasoning.effort=none`。每轮最多一次函数调用，第六轮只收报告。虽保留 `MAX_ATTEMPTS=12`，实际至多 5 次尝试，非法尝试也耗轮次。重复执行相同工具和参数可触发 `no_progress`，不自动重试。请求 64 KiB、响应 128 KiB、输出 2,048 token，单请求时间预算 30 s，诊断 120 s，默认本地预估上限 2,000,000 微元。费用预留无法保证账单金额|
|`agent/session.py`、`agent/tools.py`|仅第 7 节六项。工具参数最多 2,048 B，序列化结果最多 8,192 B，同步调度检查 2 s 预算，无法抢占任意阻塞。流列表 limit 1–20。报文查询最多 20 个已登记报文别名，链路比较限固定策略及 1–3 条实验链路，需要有效现场窗口|
|`agent/report*.py`|按本轮已发布集合、原会话、对象、方向和单位验证。事实选择路径本地回查数值和生成报告，校验原因及建议。配对评测只接受事实选择。常规诊断还保留受校验的文本兼容路径。无依据、无进展或超限时查审计状态，兜底内容不能视为有效诊断|
|`app/diagnosis.py` → `guard.py` → `worker.py`|单次授权后校验批次摘要并限时交换数据。Guardian 在启动 Worker 前设置并读回 Linux subreaper 和父进程死亡信号，检查 procfs children。能力不足时拒绝启动，仍可离线分析。Worker 重新解析当前捕获，父端校验身份、报告、回查结果和至多 64 KiB 的回复。超时或父进程异常时有界终止与回收，不能保证立即中断内核等待或撤回已发送请求|

UI 只监听本机回环，按本地单用户部署。文件名不控制路径，原始报文不发给模型。诊断问题原文留在本机。发给提供方的是受限意图、条件、工具定义、会话别名与必要的脱敏历史等。认证经 HTTPS 请求头传递，正文和审计中不得包含密钥。脱敏无法排除关联识别，不能保证第三方零留存。UI 仅展示归档链路数据，不提供现场部署或探测入口。更换捕获或清除会话后，旧证据不能用于新诊断。

`evaluation/` 在同一组初始只读统计上配对。A 禁工具且限一轮，B 沿用诊断上限。固定预取与模型主动调用分别记账。默认 `_LIVE_GRANT=None`。历史实验 B 主动调用 0 次。评测方法文档记录设计时点，实际结果和后续裁定见[测试报告候选](../TEST_REPORT.md)。
