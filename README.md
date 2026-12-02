# eTracee

**基于 eBPF 的 Linux 主机入侵检测与攻击链可视化系统**

从系统调用观察主机行为，用可配置规则识别风险，再把事件、告警与关联上下文呈现在同一个 Web 工作台中。

`eBPF / C` · `Go` · `MySQL` · `WebSocket` · `Python 可选增强`

[项目概览](#overview) · [界面展示](#screenshots) · [设计与实现](#architecture) · [快速开始](#quickstart) · [规则编写](#rules) · [接口说明](#api) · [功能验证](#validation)

![eTracee 告警工作台：风险级别、规则名称、进程信息与告警状态](docs/images/alerts.png)

<a id="overview"></a>

## 项目概览

eTracee 面向 Linux 单主机安全监控场景，以 openEuler 等国产 Linux 发行版的部署需求为背景，贯通了**内核事件采集、用户态规则检测、告警管理、行为关联和可视化展示**。仓库名为 `emonitor`，程序与界面使用 `eTracee` 名称。

系统采用 C 编写 eBPF 程序，通过内核 tracepoint 采集事件；Go 服务使用 `cilium/ebpf` 加载程序、读取 Ring Buffer、解析事件并执行检测；浏览器通过 HTTP 与 WebSocket 获取数据。Python 服务提供可选的统计异常检测，前端另提供可配置的 AI 对话助手。

### 能做什么

| 能力 | 当前实现 |
| --- | --- |
| 主机行为采集 | 覆盖进程执行与退出、文件操作、网络连接、权限变更、内存操作及部分安全敏感系统调用 |
| 可配置检测 | YAML 规则、六类规则组织、字段比较、正则与集合匹配、白名单、规则级节流 |
| 告警管理 | 四级严重程度、相似告警聚合、确认与解决的内部方法、控制台与可选 Webhook 通知 |
| 行为关联 | 结合时间窗口、PID/PPID、文件路径和网络端点聚合上下文，生成攻击链及简化 ATT&CK 映射 |
| Web 工作台 | 告警列表、事件流、攻击链图谱、登录认证、JSON / CSV / HTML 报告导出 |
| 可选分析 | Python 统计与启发式异常检测；浏览器侧调用兼容接口的 AI 应急响应助手 |
| 部署方式 | 集成运行；监控进程与独立 Web 服务分离；按需附加 Python 服务 |

不同运行模式的接口覆盖范围存在差异，见[运行模式](#deployment)与[当前实现边界](#limits)。

### 面向国产 Linux 的设计考虑

项目使用 Linux 原生 eBPF 与 tracepoint 机制，减少对发行版专有审计组件的依赖；借助 BTF、`vmlinux.h` 与 `BPF_CORE_READ` 处理内核结构访问。构建脚本识别 `x86_64` 和 `aarch64`，并将前端资源嵌入 Go 二进制，方便在服务器环境中分发。

这些工作体现的是面向 openEuler 等环境的工程适配思路。具体发行版、内核配置与处理器架构仍需分别验证，不能仅凭采用 CO-RE 就推断已经兼容所有国产系统。

<a id="screenshots"></a>

## 界面展示

下列图片来自项目运行截图。图中的计数、时间和告警内容只展示当时的界面状态，不作为检测准确率或实验结论。

### 事件流：保留告警背后的原始行为

事件流展示时间、事件类型、进程 ID、进程名和操作目标，可结合搜索定位某个进程或操作。它与告警列表形成互补：事件记录主机发生了什么，告警说明哪些行为命中了检测条件。

![事件流界面：展示系统调用、进程与目标信息](docs/images/event-stream.png)

### 攻击链图谱：把零散信息放回上下文

集成模式可通过攻击链图谱查看链路、进程、规则命中和攻击技术等节点。关联结果用于辅助调查，仍需结合原始事件判断，不能直接等同于已经证实的完整攻击因果链。

![攻击链图谱界面：展示链路与相关进程、规则、技术节点](docs/images/attack-graph.png)

<details>
<summary><strong>AI 应急响应助手</strong>：结合页面中的告警与事件进行辅助分析</summary>

前端收集当前上下文，向用户配置的模型接口发送对话请求，并流式显示回复。当前请求采用 `/chat/completions` 协议；服务商选项并不代表所有厂商原生协议都已完成适配。

![AI 助手界面：基于当前告警上下文进行对话分析](docs/images/ai-assistant.png)

模型回复属于辅助建议。使用外部服务时，相关上下文会发送到所配置的接口；API Key 与聊天设置保存在浏览器本地，应使用适合该场景的受限密钥。

</details>

<details>
<summary><strong>登录认证</strong>：Web 访问与监控采集分别管理</summary>

认证模块使用 bcrypt 校验密码，签发随机会话 Token，并通过内存与 MySQL 会话记录验证登录状态。

<img src="docs/images/login.png" alt="eTracee 用户登录界面" width="460">

</details>

<a id="architecture"></a>

## 设计与实现

### 分层组织，沿事件建立处理链路

内核侧负责采集和初步过滤，复杂规则、关联分析和持久化放在用户态。下面展示集成模式的主要数据关系；虚线表示可选的 Python 检测支路。

```mermaid
flowchart TB
    subgraph K["Linux 内核"]
        S["系统调用与进程退出"] --> T["eBPF tracepoint"]
        T --> R["Ring Buffer"]
    end
    subgraph G["Go 用户态"]
        P["事件解析与过滤"] --> E["规则引擎"]
        E --> A["告警管理"]
        P --> C["行为上下文"]
        E --> C
        P --> W["HTTP API / WebSocket"]
        A --> W
        C --> W
    end
    R --> P
    P --> D[("MySQL 事件库")]
    A --> D
    W --> B["Web 工作台"]
    P -.-> Y["Python 异常检测"]
    Y -.-> A
```

### 内核采集：统一事件格式与有限职责

eBPF 程序按进程、文件、网络和安全事件拆分源文件，再由 `etracee_main.c` 统一编译。共享头文件 `etracee.h` 定义事件类型与 `struct event`，记录时间戳、PID/PPID、UID/GID、进程名，以及文件、网络、权限和内存等事件专属字段。

公共宏 `TRACE_EVENT_COMMON` 复用事件初始化、开关判断、Ring Buffer 预留、过滤与提交逻辑。Go 向 BPF Map 写入采集开关和 UID 范围，并把监控进程自身的 PID 加入排除表。网络部分还通过 Map 保存调用入口参数和套接字地址，供后续事件补充上下文。

| 事件领域 | 当前挂载的代表性监控点 | 关注的信息 |
| --- | --- | --- |
| 进程 | `execve`、`execveat`、`sched_process_exit` | 程序执行、父子进程关系、进程退出 |
| 文件 | `openat`、`read`、`write`、`unlinkat`、`renameat2`、`fchmodat` | 文件访问、删除、重命名和权限修改 |
| 网络 | `connect`、`bind`、`listen`、`accept`、`sendto`、`recvfrom` | 套接字操作、通信端点和调用结果 |
| 权限与隔离 | `setuid`、`setgid`、`setns`、`unshare`、`prctl` | 身份变更、命名空间与进程控制 |
| 内存 | `mmap`、`mprotect`、`munmap`、`mremap` | 映射、保护属性和内存区域变化 |
| 安全敏感操作 | `ptrace`、`kill`、`mount`、`init_module`、`delete_module` | 进程调试、挂载和内核模块操作 |

具体覆盖以 `main.go` 的挂载列表及启动日志为准；事件枚举中的类型不一定都已经挂载。部分 tracepoint 挂载失败时，程序会记录警告并继续运行其余监控点。

### Go 服务：把事件转换为可调查的信息

Go 入口负责配置加载、数据库初始化、eBPF 加载与挂载、事件循环和退出清理。Ring Buffer 读取后，程序按共享结构的字段偏移解析数据，生成 `EventJSON`；随后执行过滤、原始事件推送、规则匹配和上下文更新，并将事件写入 MySQL。规则告警交给 `AlertManager` 聚合、记录和推送。

规则在启动时编译，正则表达式也在此阶段准备。运行时先检查白名单，再按事件类型筛选相关规则类别，检查节流窗口并执行条件判断。

```mermaid
flowchart TB
    E["事件"] --> W{"命中白名单？"}
    W -->|是| X["跳过规则检测"]
    W -->|否| C["筛选规则类别"]
    C --> T{"处于节流窗口？"}
    T -->|是| N["检查下一条规则"]
    T -->|否| M{"条件满足？"}
    M -->|否| N
    M -->|是| A["生成告警"]
    A --> U["更新命中记录"]
    U --> G["告警聚合与推送"]
```

**节流与聚合分别处理两类重复。** 规则级节流限制同一规则连续生成告警；告警管理器在时间窗口内，按规则名、进程名与 UID 合并相似告警。行为关联模块则依据时间窗口、PID/PPID、文件路径和网络端点，将相关信息组织为攻击链，并生成供前端使用的节点与边。

### 数据存储与认证

| 数据位置 | 当前使用内容 | 实现位置 |
| --- | --- | --- |
| `etracee_events.events` | 事件公共字段与 `raw_json` 原始内容 | `storage_mysql.go` |
| `etracee_events.alerts` | 规则名、风险级别、事件摘要、状态与时间 | `storage_mysql.go` |
| `etracee_web.users` | 用户名、bcrypt 密码散列与登录信息 | `internal/auth/auth.go` |
| `etracee_web.sessions` | 随机会话 Token、用户关联与过期时间 | `internal/auth/auth.go` |
| Go 运行时上下文 | 进程、文件、网络上下文及攻击链 | `event_context.go` |

当前 MySQL 初始化代码建立的是 `events`、`alerts`、`users`、`sessions` 四张表；攻击链主要由运行时上下文维护。两个数据库可以配置不同账户与权限，分库效果仍取决于实际授权和部署方式。

### 两条独立的 AI 辅助路径

| 组件 | 实现方式 | 与核心链路的关系 |
| --- | --- | --- |
| Python 异常检测 | Flask 接收事件；NumPy 统计基线与启发式条件识别进程、网络、文件及权限异常 | 可选服务，不可用时 Go 采集与规则检测仍可运行 |
| Web AI 对话助手 | 浏览器组织上下文，调用兼容 Chat Completions 的接口并读取流式响应 | 用于解释与整理，不替代规则判定，也不负责自动处置 |

报告导出在 Go Web 层已有本地实现；Python 也提供报告接口，因此基本报告导出不以启动 Python 为前提。

<a id="deployment"></a>

### 运行模式与权限边界

| 模式 | 进程组成 | 适用场景与当前差异 |
| --- | --- | --- |
| 集成模式 | `etracee` 同时运行监控、API 与 Web 服务，整个进程使用 root | 便于单机验证；提供事件与告警查询、攻击链列表及图谱接口 |
| 分离模式 | root 运行 `etracee -monitor-only`；普通用户运行 `webserver` | 分离 Web 与采集进程权限；实时事件和告警转发已实现，图谱及历史查询尚未与集成模式完全对齐 |
| AI 增强 | 在任一基础模式旁增加 Python 服务 | 增加统计异常检测；前端 AI 对话单独配置模型接口 |

分离模式的数据推送关系如下。浏览器连接 Web 服务，Web 服务再连接监控程序的内部 WebSocket。

```mermaid
sequenceDiagram
    participant K as Linux 内核
    participant M as 监控进程 root
    participant W as Web 服务 普通用户
    participant B as 浏览器
    W->>M: 建立 8889/ws 连接
    B->>W: 登录并建立 8888/ws 连接
    K->>M: Ring Buffer 事件
    M->>M: 解析、匹配、更新上下文
    M-->>W: event / alert 消息
    W-->>B: 实时转发
```

<a id="quickstart"></a>

## 快速开始

以下命令在 Linux 上执行，并从仓库根目录启动。Windows 可用于编辑文档，实际采集需要具备 eBPF 能力的 Linux 内核。

### 1. 准备环境并构建

| 依赖 | 要求 |
| --- | --- |
| Linux | 内核 5.8 及以上以支持 BPF Ring Buffer；需要 BPF、tracepoint 和 BTF 支持 |
| BTF | `/sys/kernel/btf/vmlinux` 可读，用于生成 `vmlinux.h` |
| Go | `go.mod` 声明 `1.24.0`；使用满足模块及其依赖要求的工具链 |
| 编译工具 | Make、GCC、支持 BPF target 的 Clang/LLVM、bpftool、libbpf 开发头文件 |
| MySQL | 建议 8.0；监控程序启动时需要可用的数据库连接 |
| Python | 可选；增强服务的依赖说明为 Python 3.11+ |

```bash
git clone https://github.com/Uk1d/emonitor.git
cd emonitor

# openEuler / RPM 系发行版：包名和可用版本以所用软件源为准
sudo dnf install -y make gcc clang llvm bpftool libbpf-devel

go version
test -r /sys/kernel/btf/vmlinux
make check-env
make deps
make bpf
make build-all
```

Go 与 MySQL 请提前安装并启动相应服务。Debian / Ubuntu 的开发头文件包通常为 `libbpf-dev`。这里显式先执行 `make bpf`，保证生成内核头文件与 eBPF 对象，再构建 Go 组件。

构建产物为 `build/etracee.bpf.o`、`bin/etracee`、`bin/webserver` 和 `bin/rule_importer`。前端由 `go:embed` 打包，无需额外执行 npm 构建。

### 2. 准备数据库和本地配置

仓库提供不含真实凭据的[数据库示例](docs/examples/database.example.yaml)和[最小规则示例](docs/examples/rules.example.yaml)。**后者仅用于跑通链路，包含三条演示规则，不是完整检测规则库。** 如果已有配置，请保留自己的文件，只参考示例字段。

```bash
mkdir -p config
# -n 表示已有文件时不覆盖
cp -n docs/examples/database.example.yaml config/database.yaml
cp -n docs/examples/rules.example.yaml config/enhanced_security_config.yaml
chmod 600 config/database.yaml
```

使用具备授权权限的 MySQL 管理账户创建两个数据库和应用账户。下面是同机 TCP 连接的示例；先替换密码占位符，再在 MySQL 客户端中执行：

```sql
CREATE DATABASE IF NOT EXISTS etracee_events CHARACTER SET utf8mb4;
CREATE DATABASE IF NOT EXISTS etracee_web CHARACTER SET utf8mb4;

CREATE USER 'etracee_monitor'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_MONITOR_PASSWORD';
CREATE USER 'etracee_web'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_WEB_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, REFERENCES
  ON etracee_events.* TO 'etracee_monitor'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, REFERENCES
  ON etracee_web.* TO 'etracee_web'@'127.0.0.1';
```

编辑 `config/database.yaml`，填写对应的数据库密码、管理员初始密码和配置值。程序会初始化所需表结构；管理员已存在时，修改配置中的初始密码不会自动重置其数据库密码。

数据库配置由共享 YAML 加载器读取，当前不会自动用 `MYSQL_*` 或 `ADMIN_PASSWORD` 环境变量覆盖。配置中的 `jwt` 名称是保留字段，当前登录机制实际使用随机会话 Token，其中 `expiry_hours` 用于会话有效期。

本地 `database.yaml` 含有凭据，不要提交到 GitHub；提交文档时保留 `.example.yaml` 即可。该运行配置路径未被当前 `.gitignore` 排除，提交前需检查暂存内容。

### 3. 启动集成模式

适合先验证完整界面与图谱功能。命令仅把 Web 端口绑定到本机：

```bash
sudo env ETRACEE_BIND_ADDR=127.0.0.1 \
  ./bin/etracee -config config/enhanced_security_config.yaml
```

打开 <http://127.0.0.1:8888>，使用配置中设置的管理员账户登录。需要远程演示时，可通过 SSH 本地端口转发访问。

### 4. 按需拆分 Web 服务

在两个终端中分别执行，两个终端均保持仓库根目录为当前目录：

```bash
# 终端 1：root 负责加载 eBPF，关闭内置 Web 服务
sudo ./bin/etracee -monitor-only \
  -config config/enhanced_security_config.yaml -ws-port 8889
```

```bash
# 终端 2：普通用户运行 Web 服务
ETRACEE_BIND_ADDR=127.0.0.1 \
WEB_PORT=8888 \
MONITOR_URL=ws://127.0.0.1:8889/ws \
  ./bin/webserver
```

`8889` 是监控程序内部推送端口。当前实现没有为它增加独立鉴权，并监听所有网卡；请通过主机防火墙或隔离网络限制访问。`ETRACEE_BIND_ADDR` 只控制 Web/API 监听地址，不控制这个内部端口。

### 5. 可选：启动 Python 增强服务

建议在启动 Go 监控前启动 Python，使启动阶段的健康检查能够发现该服务：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r src/python/requirements.txt
PYTHON_SERVICE_HOST=127.0.0.1 PYTHON_SERVICE_PORT=9900 \
  .venv/bin/python src/python/service.py
```

监控程序当前使用 `127.0.0.1:9900` 连接 Python。独立 Web 服务可通过 `PYTHON_SERVICE_URL` 指定其异常查询代理地址，但该变量不会同时修改监控程序的 Python 目标地址。

<a id="rules"></a>

## 规则编写

规则按 `file`、`network`、`process`、`permission`、`memory`、`system` 六类组织。下面是一条完整的规则配置示例，检测打开敏感账户文件的行为：

```yaml
global:
  enable_file_events: true
  min_uid_filter: 0
  max_uid_filter: 4294967295

detection_rules:
  file:
    - name: Demo sensitive file open
      description: Observe access attempts to account files
      enabled: true
      severity: medium
      logic_operator: AND
      throttle_seconds: 30
      conditions:
        - event_type: openat
        - filename: "regex:^/etc/(passwd|shadow)$"
      tags: [T1005]
      actions: [log, alert]
```

每个 `conditions` 列表项只放一个字段；条件之间默认使用 AND，也可以配置 OR 或 NOT。当前 NOT 的语义是“所有条件均不匹配”。文件打开事件表示访问尝试，不能仅凭入口事件就认定文件内容读取成功。

| 匹配方式 | 配置示例 |
| --- | --- |
| 等值 / 不等值 | `event_type: execve` / `comm: "!=systemd"` |
| 正则 / 排除正则 | `comm: "regex:^(bash\|sh)$"` / `comm: "notregex:^systemd"` |
| 数值比较 | `uid: ">=1000"` |
| 集合 / 排除集合 | `dst_addr.port: "in:[4444,5555,31337]"` / `uid: "notin:[0,1000]"` |
| YAML 列表 | `comm: [bash, sh, zsh]` |
| 通配符 | `filename: "/tmp/*"` |

严重级别使用 `critical`、`high`、`medium`、`low`。`tags` 可记录 ATT&CK 技术编号；攻击链的技术与阶段映射另有类别映射逻辑，不是任意标签都能自动生成完整攻击链。

更改规则后重新启动监控程序，使配置重新加载和编译。不要把 `block`、`quarantine` 动作名称当作已经实现的拦截能力，当前对应逻辑主要记录动作信息。

<a id="api"></a>

## 核心接口

下表以**集成模式的 8888 端口**为主。除登录等公开入口外，认证服务成功初始化后，业务请求需携带有效会话，例如 `Authorization: Bearer <登录返回的 token>`。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| POST | `/api/login` | 提交 `username`、`password` 获取会话 |
| POST | `/api/logout` | 注销当前会话 |
| GET | `/api/check-auth` | 查询认证状态 |
| GET | `/api/events` | 按条件分页查询事件 |
| GET | `/api/alerts` | 按严重级别、类别、状态、规则名分页查询告警 |
| GET | `/api/alerts/{id}` | 查询单条告警 |
| GET | `/api/alerts/stats` | 查询告警统计 |
| GET | `/api/attack-chains` | 查询运行时攻击链 |
| GET | `/api/attack-chains/graph` | 查询图谱，可附加 `chain_id` |
| GET | `/api/reports/generate?format=json` | 导出报告；格式支持 `json`、`csv`、`html` |
| GET | `/api/reports/anomalies` | 查询 Python 异常检测结果 |
| WebSocket | `/ws` | 接收实时 `event`、`alert`、`stats` 消息 |

独立 Web 服务同样提供登录、实时推送、告警列表与报告入口，但不应直接套用集成模式的全部查询能力。内部服务另有 `8889/health` 与 Python `9900/health` 健康检查端点。

WebSocket 消息采用 `type`、`data`、`ts` 包装；例如下面的事件消息仅用于说明格式：

```json
{
  "type": "event",
  "data": {
    "event_type": "openat",
    "pid": 1234,
    "comm": "cat",
    "filename": "/etc/passwd"
  },
  "ts": "2026-01-01T00:00:00+08:00"
}
```

<a id="validation"></a>

## 功能验证

建议先验证“事件能采到、规则能命中、页面能收到”，再使用完整规则集开展回归。下列内容是验证步骤与预期观察点，不是预先声明的通过结果。

| 验证项 | 操作 | 观察点 |
| --- | --- | --- |
| 采集与界面推送 | 使用最小示例配置启动，执行 `cat /etc/passwd > /dev/null` | 事件流出现 `openat`，演示文件规则产生告警 |
| Shell 行为 | 执行 `/bin/bash -c 'true'` | 出现进程执行事件；是否告警取决于规则和实际字段 |
| 规则节流 | 在规则窗口内重复访问同一目标 | 原始事件继续产生，相同规则告警受到节流 |
| 报告导出 | 在 Web 中选择 JSON、CSV 或 HTML | 下载文件包含当前可用的告警与统计信息 |
| Python 可选性 | 分别在有、无 Python 服务时启动监控 | 核心规则检测可独立运行；增强服务可用时出现对应分析结果 |
| 分离转发 | 分别启动 monitor-only 和 webserver | Web 服务连接监控端，浏览器收到事件与告警 |

仓库还提供 Go 测试、规则测试框架和攻击模拟脚本：

```bash
# 在 Linux 构建环境中运行 Go 测试
make test

# 规则回归：使用与测试预期匹配的规则库
./bin/etracee test \
  -config config/enhanced_security_config.yaml \
  -test-data test_data/local \
  -report test_reports \
  -benchmark=false -verbose

# 在隔离的实验主机上查看模拟脚本用法
bash scripts/attack_simulation.sh --help
```

规则框架会生成默认 JSON 测试套件，并输出 JSON / HTML 报告。默认套件按特定规则名称与告警级别断言；本文提供的最小演示规则没有覆盖这些全部预期，使用时需让规则库与测试用例一致。测试结果应以实际生成的报告为准。

`attack_simulation.sh` 提供文件、网络、进程等行为模拟，适合隔离实验环境中的功能联调，不作为固定事件速率的标准压测工具。

<a id="layout"></a>

## 代码导航

```text
emonitor/
├── config/                         # 本地运行配置
├── docs/
│   ├── images/                     # README 使用的真实截图
│   └── examples/                   # 无真实凭据的配置示例
├── scripts/attack_simulation.sh    # 行为模拟脚本
├── src/
│   ├── bpf/
│   │   ├── etracee.h               # 统一事件结构
│   │   ├── etracee_main.c          # Map、公共宏与模块入口
│   │   └── *_trace.c              # 各领域 tracepoint 程序
│   ├── go/
│   │   ├── main.go                 # 初始化、挂载与事件循环
│   │   ├── rule_engine.go          # 规则加载、编译与匹配
│   │   ├── alert_manager.go        # 告警聚合、通知与持久化协调
│   │   ├── event_context.go        # 上下文、攻击链与图谱数据
│   │   ├── alert_api.go            # 集成模式 API 与报告
│   │   ├── monitor_ws_server.go    # 监控端推送服务
│   │   ├── storage_mysql.go        # 事件与告警存储
│   │   ├── cmd/webserver/          # 独立 Web 服务
│   │   ├── internal/auth/          # 用户与会话认证
│   │   ├── internal/dbconfig/      # 共享 YAML 配置加载
│   │   └── internal/web/static/    # HTML、CSS、JavaScript 前端
│   └── python/
│       ├── service.py              # Flask API
│       ├── ai_detector/            # 统计基线与启发式检测
│       └── report_generator/       # 报告生成
├── test_data/                      # 规则测试数据
└── Makefile                        # eBPF 与 Go 构建入口
```

推荐从 [main.go](src/go/main.go) 阅读主链路，再查看 [eBPF 公共实现](src/bpf/etracee_main.c)、[规则引擎](src/go/rule_engine.go)、[行为关联](src/go/event_context.go)和[前端页面](src/go/internal/web/static/index.html)。

<a id="limits"></a>

## 当前实现边界

| 方面 | 当前状态 |
| --- | --- |
| 独立 Web 图谱 | `/api/attack-chains/graph` 当前返回空结构；需要查看实际图谱时使用集成模式 |
| 独立 Web 历史查询 | 实时转发已实现；事件历史缓存未完整填充，告警与报告主要使用运行期缓存，入口尚未接入完整持久化查询 |
| 告警状态流转 | 管理器有确认、解决等内部方法，但现有 HTTP 告警接口主要提供读取，尚未完整开放状态修改能力 |
| 攻击链持久化 | 当前 MySQL 后端未建立专用攻击链表，不提供完整的重启后图谱恢复保证 |
| 主动阻断 | `block` / `quarantine` 为动作记录与扩展位置，未实现完整内核阻断或隔离 |
| 认证失败处理 | 认证初始化失败后服务可能继续启动；部署时必须确认认证成功日志，并限制 Web 与内部端口暴露 |
| 平台范围 | 当前以单主机 Linux 为目标；跨发行版、跨架构与多主机集中管理需要单独验证或继续实现 |

这些边界对应当前代码状态，便于区分已接通的链路和待完善的接口。它们也是后续扩展独立 Web 服务、持久化关联数据和响应能力的切入点。

## 参考项目与资料

| 资料 | 与本项目相关的内容 |
| --- | --- |
| [Linux BPF 文档](https://docs.kernel.org/bpf/) | eBPF 程序、Map 与内核接口 |
| [BPF Ring Buffer](https://docs.kernel.org/bpf/ringbuf.html) | 内核到用户态的事件传输 |
| [cilium/ebpf](https://github.com/cilium/ebpf) | 本项目实际使用的 Go eBPF 加载与读取库 |
| [Falco Rules](https://github.com/falcosecurity/rules) / [Tracee](https://github.com/aquasecurity/tracee) | 主机运行时检测场景与规则组织参考；本项目采用自己的 YAML 结构，不能直接等同兼容其全部规则 |
| [MITRE ATT&CK](https://attack.mitre.org/) | 攻击技术标签与关联分析参考 |
| [openEuler](https://www.openeuler.org/) | 国产 Linux 部署与适配背景 |

README 图片均位于仓库内的 `docs/images/`，采用相对路径；流程与架构图使用 GitHub 原生支持的 Mermaid。上传时需一并提交 README、图片目录及配置示例目录。
