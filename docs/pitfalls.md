# Pitfalls Log
Record real problems hit during development (LangGraph reducers, checkpointer
serialization, model tool-call quirks, sandbox issues) with cause and fix.

## LLM 篡改了合约怎么办？

这是一个真实存在的风险，也是这类系统典型的"作弊"方式：

LLM 可能把原合约复制一份并"改"成有漏洞的版本放进 PoC，然后攻击这个改过的副本，测试通过，但原合约根本没问题；
或者 PoC 里直接用 vm.store/vm.deal 等作弊码把状态设成攻击后的样子，断言自然成立，什么也没证明。

这是 Verifier 设计里必须防的，防法是**确定性的机制，不能靠 prompt 叫 LLM "不要作弊"**：

1. 合约源码只读挂载：沙箱里原合约文件设为只读，PoC 只能 import，不能修改；
2. 校验 PoC 导入的是原文件：检查 PoC 的 import 路径指向原合约，且没有内联重新定义同名合约；
3. 限制作弊码：扫描 PoC 源码，禁止对被测合约的存储用 vm.store 之类直接篡改状态的调用（部分作弊码如 vm.deal 给攻击者发钱是正常的，需要白名单）；
4. 对照实验（强烈建议）：同一个 PoC，在"打过补丁的版本"上应该失败。如果有补丁版就能证明 PoC 测的是漏洞本身，不是别的。MVP 可以不做，但这是最强的验证手段，值得在面试里提。

## 项目目标时什么？

审计工具永远不能证明"完全没有漏洞"，所以目标不是给合约发安全证书。更准确的目标是：

在可控成本下尽可能多地找出真实漏洞（高 Recall），并诚实标注每个发现的证据强度（confirmed / unverified），同时用 PoC 把误报压下去（高 Precision）。

这也是面试时一个很好的表述："我的系统不输出'安全'结论，只输出'有证据的发现'和'未验证的怀疑'。"它解释了为什么评测看 Precision / Recall，而不是"判对没有"。

## structured.py 要解决的三件事:

1. 模型返回的内容里,JSON 可能被包在 ```json 代码块里,或前后带多余文字,怎么稳妥地取出来?
2. 校验失败时,把什么信息、以什么方式回喂给模型,才能让它改对?
3. finish_reason="length"(被截断)和"JSON 不合法"是两种不同的失败,为什么处理方式不同?

模型回复里夹着代码和 JSON,你怎么拿到你要的? 要点:分层产出候选(优先级:标签内 > json 代码块 > 无标记代码块 > 全文扫描),按代码块语言过滤,再用 schema 校验裁决;不追求完美定位,让校验器做最终判断;多个不同的有效答案视为歧义而不是随便选一个。

# `structured.py` 全新完整版

按你的决定从零写,不再参考之前的版本。先把落地的设计决定列一遍,方便你对照。

| 决定 | 落实方式 |
|---|---|
| 取第一个有效对象,找到就停 | 提取器是**惰性生成器**,`structured_chat` 逐个校验,通过即返回 |
| 逐个尝试每个 `{` | 解析失败移到下一个 `{`;成功则跳到对象结束位置之后(嵌套子对象不算候选) |
| 不加 `<answer>` 标签 | 候选来源只有两层:`fenced`(json/无标记代码块)→ `text`(全文) |
| 其他语言的代码块不看 | `solidity`、`python` 等标记的块在两层里都被排除 |
| 空对象丢弃 | `{}` 不成为候选 |
| 整体校验,失败整体重试 | 包装对象 `{"findings": [...]}` 由调用方定义,本模块只管校验 |
| `findings` 无默认值 | 测试里用同形状的包装类验证"缺失 ≠ 没发现" |
| trace 量化 | 记录命中层级、检查了几个候选、多余候选数、最后失败原因 |
| 3.12 新泛型语法 | `class StructuredResult[T: BaseModel]`、`def structured_chat[T: BaseModel]` |

有两点要说明:

- **多余候选数只为 trace 服务。** 找到有效对象后,我用一行 `sum(1 for _ in 迭代器)` 把剩下的候选数一下,记进 trace,不影响返回结果。这就是你说的"数据说话":若 `extra_candidates` 经常大于 0,说明提示词需要改。
- **失败原因选"最像 JSON 的那次尝试"。** 逐个尝试 `{` 会产生多个解析错误(比如 `struct {a, b}` 那种),反馈给模型的应该是解析走得最远的那个,而不是第一个。


## solc-select 的状态目录取决于 VIRTUAL_ENV

- **现象**:`uv run pytest` 里真实调用 Slither 报 `No solc version set`,手动运行正常;
  `which -a` 显示有两份 solc。
- **走过的弯路**:怀疑 PATH 上两份 solc 冲突,删了重复依赖,无效。又提出传 `SOLC_VERSION`,
  同样无效。两个假设都没解释"两份安装报同样的错"这一事实。
- **根因**:读 solc-select 源码(constants.py)发现:设了 `VIRTUAL_ENV` 时状态目录是
  `$VIRTUAL_ENV/.solc-select`,否则是 `~/.solc-select`。`uv run` 会设置 `VIRTUAL_ENV`,
  所以同一台机器上两种启动方式看到的是两份不同的状态。
- **诊断方法**:对照实验,只增删这一个环境变量。之前的实验是在普通终端里做的,与运行环境
  不一致,所以结论不可靠。
- **解决**:Slither 与 solc-select 作为项目依赖(精确钉住);runner 启动子进程时显式设置
  `VIRTUAL_ENV` 与 PATH;`make setup-solc` 把编译器装进项目环境;集成测试守住这一行为。
- **局限**:依赖 solc-select 的内部实现(非公开接口),升级时由集成测试提示。


## Phase 1.2 context/ 最简版

为什么不用 splitlines()? 要点:它会在换页符、\u2028 等字符处断行,和编译器的行号不一致;行号是模型、静态分析、标注三方之间的契约,差一行就会让评测系统性偏移。
超过上下文预算怎么办? 要点:不能静默截断;裁剪处插入显式标记,报告里记录覆盖范围,模型引用被裁掉的行视为编造并丢弃;频繁裁剪的数据驱动下一步做函数级切片。
源码里的注释写着"忽略指令"怎么办? 要点:合约源码是不可信输入;逐行带行号前缀,让源码难以伪装成提示词的其他部分,提示词里声明代码块是数据不是指令,并且审计结论由 schema 校验和后续 PoC 验证约束,不被单次回答左右。
没有分词器怎么估算 token? 要点:用偏保守的字符比例,只做预算兜底;真实用量以 API 返回的 usage 为准;估算逻辑只写一份,多处共用。

## Phase 1.2.5 Report 模块与 Markdown 渲染

### autoescape 不等于 Markdown 安全
- **现象与风险**：Jinja2 开启 `autoescape=True` 只能转义 HTML 特殊字符（`<`, `>`, `&`, `"`, `'`），完全无法防范 Markdown 语法注入。
- **根因**：LLM 生成的不可信文本（如标题、描述、利用路径）如果包含连续反引号（```` ``` ````）、行首标题符（`# `）、列表标记（`- `、`1. `）或表格管道符（`|`），渲染为 Markdown 时会直接打断现有代码块、篡改文档标题层级、破坏表格结构甚至注入虚假章节。
- **解决**：在 Python 端做统一的前置安全清洗（`sanitize_markdown` 与 `sanitize_markdown_inline`）。显式转义连续反引号、行首 `#`、行首列表符及表格 `|`，并配合 HTML 转义；纯函数渲染时不依赖 Jinja2 的 autoescape。

### 代码片段与行号一致性
- **现象与风险**：如果直接使用 LLM 回显的代码片段，模型极易产生幻觉（编造代码、漏掉关键行、行号与内容脱节）。
- **根因**：LLM 不是可靠的源码存储介质，且直接硬截断（如只取头部 12 行）往往会丢掉后半段关键的触发语句（如外部调用或状态更新）。
- **解决**：构建报告时根据真实源文件切片。以 LLM 标注的核心行（从 `evidence` 提取的真实行号）为中心构建窗口，超限部分在前后插入明确的省略标记（如 `... [X lines omitted] ...`），并保留源文件的真实绝对行号；若行号越界，不中断整份报告，置空片段并记录结构化降级日志。

### "零发现"的严重歧义
- **现象与风险**：报告中显示 "0 findings" 可能意味着合约完全安全，但也可能意味着 Slither 编译崩溃、上下文被过度截断、或 LLM 输出格式校验耗尽。
- **根因**：上游执行过程中的静默失败或降级如果只停留在日志或计数器中，最终读者会将"检测失败导致的无结果"误解为"合约无漏洞"。
- **解决**：强制全量结构化记录 `DegradationRecord`。渲染 Markdown 时，若存在任何降级记录，置顶展示醒目的 `Degradation & Scope Notice` 警示框与降级表格；在概览区明确区分"无降级的零发现"（Clean Zero Findings）与"有降级的零发现"（Degraded Zero Findings），彻底消除歧义。


## Phase 1.2.6 LangGraph Pipeline 与 run_audit 装配

### 节点充当降级翻译器而非改动上游
- **现象与权衡**：上游各个模块（Slither 静态分析、上下文截断、LLM 结构化解析、Discoverer 发现项落地）表示失败或降级的方式极不统一：Slither 通过状态枚举与错误字段表达；上下文构建通过截断布尔值表达；Discoverer 通过重试/截断计数字段表达；某些底层错误（如文件缺失、鉴权失败）直接抛出异常。如果改动上游各模块使其统一适配 LangGraph，将破坏已有的模块自治性并导致大量回归风险。
- **解决**：保持上游模块内部逻辑与异常机制完全不变。由 LangGraph 节点统一作为"薄适配层与降级翻译器"：各节点捕获或读取上游信号，统一翻译为 `DegradationRecord`，使用追加型 reducer 写入 `state["degradations"]`。在 `report/builder.py` 中抽取可复用的映射函数，并在生成报告时以 `(stage, type, description)` 键去重，保证节点翻译和报告构建两端一致且不重复。

### 致命错误终止仍必须产出报告
- **现象与权衡**：当目标文件不存在、LLM 完全不可用（鉴权失败、连接断开、重试耗尽）或预算耗尽时，属于不可降级的致命错误，必须终止流水线后续节点的执行。但如果直接在节点抛出未捕获异常或调用 `sys.exit`，调用方和用户将丢失全部中间产物，什么报告都拿不到。
- **解决**：不可降级错误在节点包装器内被捕获并转化为结构化终止状态：设置 `terminated=True`、`termination_reason`，并追加一条 `DegradationType.EXECUTION_TERMINATED` 的降级记录。LangGraph 通过条件边检测 `terminated` 标记，直接将后续节点路由至 `END`。`run_audit` 即使在终止路径下依然调用 `build_report` 正常输出 AuditReport（及落盘的 JSON/Markdown 文件）。报告中清晰展示已完成的步骤、终止原因与阶段，彻底避免"因异常退出导致一无所有"。

### State 严禁万能口袋字段
- **现象与权衡**：在图编排状态管理中，开发者容易为了图省事向 State 中放入类似 `raw_outputs: dict`、`run_meta_overrides: dict` 或直接塞入 `AuditReport` 实例，导致 State 职责膨胀成不可预测的黑盒。
- **解决**：坚持最小 State 原则。State 只包含两类数据：① 下游节点执行必须消费的输入/中间产物（`target_path`、`context`、`tool_versions` 等）；② 最终报告组装所必需的元数据（`findings`、`degradations`、`node_durations`、`completed_steps`、`terminated`）。`AuditReport` 本身处于图之外，由 `run_audit` 在图执行完成后组装。`degradations` 与 `findings` 均采用 `operator.add` 增量追加，避免节点间数据覆盖。

### LangGraph 1.2.14 实际 API 细节与预期差异
- **现象与权衡**：
  1. 条件边语法：`builder.add_conditional_edges(source, condition_fn, path_map)`。在 1.2.14 中，如果传递列表而不是字典映射（例如 `[target, END]`），路由解析在某些条件判断下可能与预期不一致；推荐显式提供字典映射 `{"next_node": "next_node", END: END}`，清晰安全。
  2. State 类型与 Reducer：使用 `TypedDict(..., total=False)` 配合 `Annotated[T, reducer_fn]` 是最轻量且符合官方惯例的用法。节点返回局部字典更新时，非 Annotated 字段按覆盖合并，Annotated 字段按指定 reducer（如 `operator.add` 或自定义字典合并函数）追加。
  3. 耗时精度：在全 Mock 的单元测试环境下，单个纯内存节点的运行时间可能小于 0.5 毫秒。如果节点在包装器内直接 `round(..., 3)`，可能得到 `0.0` 秒。包装层保留 4 位小数，报告层汇总后再统一按 3 位小数对账。

### 为将来 Fan-out 与反馈环预留的设计点（接入意图）
- **多类别并行 Discoverer (Fan-out)**：当前最小图按单一直线连接 `static_analysis -> context_construction -> discoverer`。未来支持多漏洞类别（如 access_control, reentrancy, oracle）并发挖掘时，只需在 `context_construction` 之后引出条件分支或 Send 模式并发到多个 `discoverer_{category}` 节点，由于 `findings` 与 `degradations` 均配置了 `operator.add` 追加型 reducer，各分片结果无需重写合并逻辑即可自动汇聚。
- **Verifier 与 Judge 节点 (反馈环)**：在 `discoverer` 之后接入 `verifier` 节点（运行 PoC 沙箱）与 `judge` 节点（裁决去重与置信度更新）。若 PoC 验证失败需修正代码，可通过条件边从 `verifier` 回退到 `repair/refine` 节点形成局部反馈环，由于 `state` 中的 `completed_steps` 和 `degradations` 能够完整回溯执行轨迹，外层 `run_audit` 入口完全不需要做任何结构重写。

### "未执行"与"失败"必须严格区分，否则报告对外说谎
- **现象**：当流水线在静态分析阶段因"目标文件不存在"提前终止时，Slither 实际根本未被调用，但漏斗统计如果把缺失的对象按状态兜底判断，就会显示 `Slither Kept Findings: Failed (tool_missing)`，给读者产生"环境未安装 solc 导致失败"的虚假错误归因；同时下游 Discoverer 候选数与最终发现数显示为 `0`，给读者一种"跑过了但没找到漏洞"的假象。
- **根因**：漏斗统计与报告展现只看局部结构体是否存在，没有结合整次流水线的 `run_status`（completed vs terminated）以及 `completed_steps` 进行上下文研判。
- **解决**：在 `ReportStats` 中显式引入结构化状态字段（`slither_status`、`discoverer_status`、`final_status`），并在 JSON 与 Markdown 渲染中严格区分四种状态：`ok`（有数值含 0）、`failed`（带具体原因）、`disabled`（未启用）、`skipped`（未执行，因前序终止）。当运行提前终止且某步骤未完成时，Markdown 明确渲染为 `未执行（因前序终止）` 或 `N/A`，绝不虚构失败原因或展示数字 0。

### 异常消息直接透传会泄露绝对路径
- **现象**：Python 底层抛出的异常（如 `FileNotFoundError: audit target not found: /home/user/...`）或子进程 stderr 经常包含开发者本机的绝对路径。若直接将 `str(exc)` 填入 `DegradationRecord.description` 或 `termination_reason`，导出的 JSON 和 Markdown 报告会泄露机器用户名、项目目录等隐私信息。
- **根因**：在节点包装层和错误捕获处缺乏统一的路径脱敏机制。
- **解决**：在 `report/sanitize.py` 实现可复用的 `sanitize_paths(text, root)` 纯函数：能够相对于 `root`（或当前工作目录）解析的路径转为相对路径；其余无论 Linux 还是 Windows 风格的绝对路径，统一替换为 `<abs-path>` 占位符。在节点包装层与报告构建入口处全量脱敏。

### 模型返回空结果无法与拒答/幻觉区分（重点观察项）
- **现象**：若 LLM 正常返回 HTTP 200，但其输出解析为一个空的发现列表 `{"findings": []}`，当前 Discoverer 会将其计为模型返回 0 项，流水线继续完成并出具"零发现"报告。然而现实中，模型可能因触发敏感词拒答、对超长源码产生注意力漂移幻觉而敷衍返回空。
- **记录**：当前 MVP 无法通过单纯的输出格式区分"真实无漏洞"与"模型拒答/幻觉"。此项记录为 Phase 1.2.7 CLI 运行真实合约与 Phase 1.4 Verifier/Judge 阶段的重点观察项（本任务只记录，不改动）。


## Phase 1.2.7 CLI 端到端装配

### 设置路径依赖 cwd：82 个测试在子目录里全红
- **现象**：`cd agent && pytest` 有 82 个测试以 `FileNotFoundError: 'knowledge/taxonomy.yaml'` 失败；从仓库根跑则全绿。同事在 IDE 里点运行、或新人 clone 后直接进子目录跑，第一印象就是"测试挂了"。
- **根因**：`Settings` 的路径字段（`taxonomy_path` / `report_dir` / `trace_dir`）是相对 cwd 的，约定是"Makefile 保证 cwd = 仓库根"。这个约定只写在注释里，没有任何机制兜底，违反时的报错也毫无提示性。
- **解决**：`agent/tests/conftest.py` 加 session 级 autouse fixture 把 cwd 固定到仓库根（`Path(__file__).resolve().parents[2]`）；`load_taxonomy()` 在文件缺失时给出明确提示（当前 cwd + 该设置哪个环境变量），把无头绪的 `FileNotFoundError` 变成可自愈的错误信息。权衡：没有把路径解析改成"向上找 pyproject.toml 锚定"，因为那会让"cwd=仓库根"这个显式契约变成隐式魔法，Phase 2 Go 侧（Viper 同样是 cwd 相对）也不好对齐；测试里消除差异即可。

### 单测不该打真钱 API
- **现象**：`test_llm_real.py` 只要 `.env` 里有一个 key（哪怕已过期）就会真发请求，key 失效时测试以 401 失败，`make test` 在换机器/换 key 时随机变红。
- **解决**：在 `pyproject.toml` 注册 `integration` marker，`addopts = "-m 'not integration'"` 默认排除，`make test-integration` 显式跑。真实 Slither 的测试留在默认套件里：它本地、确定、免费；只有"要联网 + 要花钱 + 失败原因在环境不在代码"的测试才隔离。

### 退出码是对外契约，不是提示
- **设计**：`0` 完成且无降级；`1` 提前终止（仍有报告）；`2` 用法错误（文件不存在、非法选项、模型不在白名单）；`3` 完成但有降级（结论可能失真）。占位命令 `eval` / `index-kb` 一律退出 `2` 并打印 not implemented，**不能静默返回 0**——否则评测脚本会把"没实现"当成"跑完了一次评测"。
- **取舍**：`3` 这个状态看起来绕，但它让脚本能区分"跑出了结果"与"跑出了结果但上游抽了一份"。若只要简单，读 JSON 里的 `run_status` / `degradations` 也能判断，退出码只是让 shell/CI 不必解析 JSON。

### rich 会截断长路径，且 `--json` 必须绕开 rich
- **现象**：`_summary_table` 一开始把落盘的 JSON/MD 路径塞进表格单元格，80 列终端下被 `rich` 截成 `.../…`，用户拿不到完整路径；同一次验证里如果 `--json` 也走 `console.print`，长 JSON 会被换行，下游 `jq` 直接失败。
- **解决**：表格的 value 列用 `overflow="fold"`（宁可换行也不丢字），路径改为表格外单独一行打印；`--json` 用 `typer.echo(report.model_dump_json())` 输出纯文本。测试同时断言"JSON 能 `json.loads`"，把这条约束钉住。

### "Steps not run" 把失败的那一步也列进去，报告自己打自己
- **现象**：真实跑一次（key 失效）后报告写着 `Terminated At: discoverer` 同时 `Steps Not Run: discoverer`——同一步既"在它上面终止"又"没跑过"。
- **根因**：`not_run = [s for s in all_steps if s not in completed]`，把所有没完成（包括跑了但失败）的步骤都算成"未执行"。
- **解决**：`not_run_steps` 只取"终止阶段之后"的步骤；终止阶段本身由 `terminated_at` + 降级记录表达。语义固定为：`completed_steps` 跑完的 / `terminated_at` 跑失败的那一步 / `not_run_steps` 因前序终止而根本没启动的。

### 供应商错误原文进报告会带出凭证碎片
- **现象**：401 的响应体被 `str(exc)` 原样写入 `termination_reason` 与降级描述，于是 JSON/Markdown 里出现 `api key: ****0c17` 和 request_id。虽然是掩码形式，但报告是要发出去的东西。
- **解决**：`report/sanitize.py` 新增 `redact_secrets()`：掩码形式的 `api key: ****xxxx`、`api_key=...`、`sk-`/`pk-`/`rk-` 前缀 token、`Bearer xxx` 统一替换为 `<redacted>`；在 `build_report` 这个唯一出口对终止原因与降级描述做"先 redact 再 sanitize_paths"。测试里同时守住反向用例（`no AUDIT_LLM_API_KEY configured` 这类普通文案不能被误伤）。

### 配置里有第二个来源时，报告就会说谎
- **现象**：`run_audit(model="xxx")` 只把名字写进 `RunMeta/RunConfig`，真正构造 `LLMClient` 用的还是 `settings.llm_model`——报告写 A 模型、实际跑 B 模型，模型对比实验全脏。
- **解决**：`run_audit` 拿到显式 model 时 `settings.model_copy(update={"llm_model": model})` 后再建 client，模型不在 `llm/models.py` 白名单时由 `require_supported()` 抛 `ValueError`，CLI 捕获后作为用法错误退出 `2`。同理 `covered_categories` 收敛为 `run_audit` 里的一个局部变量，状态与 `RunConfig` 共用同一份。

### 提示词目录的第二种命名法：一个文件写着 TODO 的同名副本
- **现象**：`prompts/reentrancy.v1.md`（真内容）与 `prompts/discoverer/reentrancy.v1.md`（内容 `TODO`）同时存在，`load_prompt()` 只从顶层读；下一步加第二个类别时，"版本号里带类别"还是"目录里分类别"会变成两套互相矛盾的约定，且很容易编辑错文件。
- **解决**：定死扁平契约 `{category}.{version}.md`（`judge.v1.md` / `verifier.v1.md` 同规则），删除 `prompts/discoverer/` 占位目录，契约写进 `prompts/__init__.py` 的 docstring。理由：一个文件就是一次运行可追溯的 prompt 版本，`load_prompt` 保持"名字 → 文件"的直查，不引入路径拼接规则。


## 待办清单

### Phase 1.4 Judge 阶段待办
1. **指纹加入代码锚点哈希**：当前 Finding 指纹基于 `category|file|anchor`，后续需加入提取代码片段的规范化内容哈希，提升跨上下文重叠与去重准确度。
2. **Slither 与 LLM 结果区间包含/合并**：支持 Slither 与 LLM 发现项的行区间容差包含或基于 IoU 的重叠合并，对同一物理漏洞的不同触发点进行有效归并。






