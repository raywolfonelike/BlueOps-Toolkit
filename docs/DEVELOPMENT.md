# BlueOps-Toolkit 技术文档（内部闭源）

> 适配：Windows 10/11、Server 2016/2019/2022；CentOS 7、CentOS Stream 8/9、Ubuntu 16.04 ~ 24.04、麒麟 / 统信等 glibc ≥ 2.17 发行版
> 语言：Python 3.8+（仅标准库，零第三方依赖）
> 交付：单文件可执行程序（Windows `BlueOps-Toolkit.exe` / Linux `BlueOps-Toolkit`），**目标服务器无需安装 Python**

相关文档：[README.md](../README.md)（使用手册）｜[GITHUB.md](GITHUB.md)（GitHub 私有仓库上线与自动构建）

---

## 目录

1. [整体架构](#一整体架构)
2. [项目目录](#二项目目录)
3. [核心机制](#三核心机制)
4. [AI 模块设计（含多轮对话）](#四ai-模块设计含多轮对话)
5. [编译打包](#五编译打包)
6. [第三方工具接入](#六第三方工具接入)
7. [开发与扩展](#七开发与扩展)
8. [运行产物与数据存储位置](#八运行产物与数据存储位置)
9. [常见问题](#九常见问题)
10. [版本发布流程](#十版本发布流程)

---

## 一、整体架构

```
              ┌──────────────────────── main.py ────────────────────────┐
              │  参数解析 → 权限校验(管理员/root) → 会话初始化 → 菜单/非交互  │
              └───────────────┬─────────────────────────────────────────┘
        ┌─────────────────────┼─────────────────────┬──────────────────────┐
        ▼                     ▼                     ▼                      ▼
  detect/ 本地检测引擎   tools/ 第三方工具调度    ai/ AI 溯源 + 对话       report/ HTML 报告
  7 个检测模块          发现→执行→解析→分级     分块 map/reduce 溯源     概览/时间线/攻击链
  异常隔离、实时高亮     CLI 静默 / GUI 启动     多轮对话 + 历史管理       AI 结论/处置清单+水印
        └─────────────────────┴──────────┬──────────┴──────────────────────┘
                                         ▼
                 core/ 基础设施：console · runner · crypto · resources · watermark
                                  privilege · launcher · findings · platform_info
```

分层原则：

- **core 不依赖上层**；detect / tools / ai / report 之间只通过 `core.findings` 中的会话上下文（`ctx`）交换数据。
- 所有外部命令统一走 `core/runner.run([...])`：参数列表、无 shell、超时、自动编码识别、Windows 隐藏子窗口。
- 所有资源（规则、模板、提示词、内置工具）编译时加密内嵌，运行时只在内存中解密。

---

## 二、项目目录

```
BlueOps-Toolkit/
├── main.py                       程序入口
├── README.md                     使用手册
├── .gitignore                    排除构建产物、台账、内嵌资源中间文件
├── .github/workflows/build.yml   GitHub Actions：手动 / 打 tag 自动构建 Windows + Linux 并发布 Release
├── docs/
│   ├── DEVELOPMENT.md            本文档
│   └── GITHUB.md                 GitHub 上线教程
├── blueops/
│   ├── __init__.py               版本号 __version__、产品名
│   ├── app.py                    主流程与命令行参数
│   ├── config.py                 全局设置、app_dir() 程序目录、user_conf_dir() 用户配置目录
│   ├── _embedded.py              【构建时自动生成，构建结束自动删除，禁止提交】
│   ├── core/
│   │   ├── console.py            彩色输出、进度条、旋转指示器、菜单/输入（EOF 安全）、高危实时高亮
│   │   ├── runner.py             安全子进程执行；Windows 下长命令/含特殊字符参数的正确引用
│   │   ├── crypto.py             标准库流加密 + HMAC 校验（资源内嵌 / AI 配置 / 对话记录）
│   │   ├── resources.py          资源加载：编译态读 _embedded 内存，开发态读 resources/；临时释放 + 退出清理
│   │   ├── watermark.py          隐形水印编码/解码（零宽字符、加密注释、行尾空白）
│   │   ├── privilege.py          管理员 / root 强制校验，Windows 自动 UAC 提权重启
│   │   ├── launcher.py           Windows 双击时独立控制台窗口、UTF-8、结束后“按 Enter 关闭”
│   │   ├── findings.py           检测项模型、风险分级、会话上下文、session.json 读写
│   │   └── platform_info.py      系统识别，驱动命令与日志路径适配
│   ├── detect/                   attack / persistence / malware / webshell / baseline / logs / chain
│   ├── tools/
│   │   ├── registry.py           ToolSpec 工具注册表
│   │   ├── dispatcher.py         发现、执行、GUI 启动、内置工具释放与清理
│   │   └── parsers.py            各工具输出解析器 → 分级检测项
│   ├── ai/
│   │   ├── config.py             AI 配置，加密存储 ai.dat
│   │   ├── client.py             多协议客户端（OpenAI 兼容 / Anthropic / 通义 / 智谱），支持单轮与多轮 messages
│   │   ├── desensitize.py        脱敏与还原（占位符在一次对话内保持稳定）
│   │   ├── analyzer.py           单条分析、批量溯源（分块 map → 汇总 reduce）
│   │   ├── chat.py               多轮对话引擎 + 对话存储 + 对话管理 UI
│   │   └── __init__.py           AI 菜单
│   └── report/html.py            HTML 报告渲染
├── resources/
│   ├── strings.json              敏感字符串、厂商预设、提示词模板
│   ├── rules/ioc.json            IOC 规则
│   ├── rules/webshell.json       Webshell 特征规则
│   ├── templates/report.html     报告模板（纯内联，离线可用）
│   └── tools/{windows,linux}/    【可选】随主程序内嵌的工具二进制
└── build/
    ├── build_windows.bat         Windows 一键构建（纯 ASCII + CRLF，双击即可）
    ├── build_linux.sh            Linux 一键构建（python-build-standalone，glibc 2.17 基线）
    ├── build_exe.py              PyInstaller 通用构建逻辑（Win/Linux 共用，含镜像切换与日志）
    ├── build.py                  备选：Nuitka 构建
    ├── gen_embedded.py           生成加密内嵌资源 + BUILD_ID + 追加构建台账
    └── build_ledger.jsonl        构建台账（BUILD_ID ↔ 领用人 ↔ 时间），【禁止提交 / 外发】
```

---

## 三、核心机制

### 3.1 权限与窗口

| 平台 | 行为 |
|---|---|
| Windows | exe 内嵌 UAC 管理员清单（`--uac-admin`），双击即弹提权；非管理员启动时 `privilege.py` 通过 `ShellExecuteW runas` 重启自身；拒绝提权则退出码 2 |
| Windows | 从资源管理器双击时 `launcher.py` 检测到无父控制台，新开独立窗口、设置标题与 UTF-8 代码页，结束后等待 Enter，避免闪退 |
| Linux | 非 root 直接退出码 2；`--load`、`--chain-dir`、`--decode-watermark` 这类离线分析不需要 root |

### 3.2 资源加密内嵌

`gen_embedded.py` 读取 `resources/` 下全部文件 → zlib 压缩 → `crypto.py` 流加密 + HMAC → 写入 `blueops/_embedded.py`，同时生成唯一 `BUILD_ID` 并绑定 `--owner`。运行时 `resources.py` 在内存中解密；需要落地执行的内置工具释放到随机临时目录，执行完成与退出时删除。

### 3.3 子进程执行

- 一律参数列表，`shell=False`，不拼接字符串。
- Windows 下 `subprocess.list2cmdline` 的引用规则对 Log Parser 这类带 SQL、单引号、逗号、`|` 的参数会出问题，`runner.py` 对此做了专门的引用处理，并在执行前打印完整命令便于复核。
- 输出编码按 UTF-8 → 系统代码页（GBK/mbcs）→ latin-1 顺序自动识别。

### 3.4 隐形水印

报告与关键终端输出嵌入 `BUILD_ID | 领用人 | 运行账号@主机 | 时间 | 会话ID`，三重载体：零宽字符、加密 HTML 注释、行尾空白编码。`--decode-watermark 文件` 解码后，用 BUILD_ID 查 `build_ledger.jsonl` 定位到人。

### 3.5 加固边界

PyInstaller 产物本质是“Python 字节码 + 解释器”的自解压包，逆向门槛低于 Nuitka；规则/模板/提示词已加密内嵌，`strings` 搜不到明文。任何客户端都不可能绝对防逆向，本项目的目标是**提高还原成本 + 外泄可溯源**，真正的兜底是水印与构建台账。对保密性要求更高时使用 Nuitka 备选方案（见 5.4）。

---

## 四、AI 模块设计（含多轮对话）

### 4.1 协议适配（client.py）

| protocol | 说明 | 典型厂商 |
|---|---|---|
| `openai` | `/chat/completions`，Bearer 鉴权 | OpenAI、DeepSeek、Kimi、通义兼容模式、硅基流动、vLLM、Ollama |
| `anthropic` | `/v1/messages`，`x-api-key` 鉴权，system 单独字段 | Anthropic |
| `dashscope` | 通义官方协议 | 阿里云百炼 |
| `zhipu` | 智谱官方协议 | 智谱 GLM |

`LLMClient.chat(system, user)` 为单轮接口；`LLMClient.chat_messages(system, messages)` 为多轮接口，各协议内部转换为对应的 messages 格式。网络错误、429、5xx 自动重试（指数退避），内网自签证书可在配置中关闭 SSL 校验。

### 4.2 批量溯源（analyzer.py）

1. 汇集：`logs/` 归档日志 + 本地检测结果 + 第三方工具输出 + 本地规则攻击链 + 用户追加文件。
2. 按时间排序、按 `chunk_chars` 分块（默认约 24000 字，上限 `max_chunks` 块），发送前显示数据量并确认。
3. map：每块独立分析抽取可疑事件；reduce：汇总生成攻击入口、首次入侵时间、提权路径、横向移动、操作清单、遗留风险、时间轴。
4. 结论写入 `ctx.ai_batch`，进入报告“AI 溯源结论”章节；完成后可直接进入追问对话。

### 4.3 多轮对话（chat.py）

**入口**：菜单 `10 → 4`；批量溯源完成后提示“是否基于本次结论继续追问”。

**对话上下文**（新建时选择）：

| 选项 | 挂载内容 |
|---|---|
| 1. 空白对话 | 无，自由提问（如命令用法、取证思路、ATT&CK 技术解释） |
| 2. 本次会话 | 本次 AI 溯源结论 + 本地严重/高危告警 + 本地规则攻击链 + 主机信息 |
| 3. 挂载文件 | `batch_result.json`、`session.json` 或任意日志，多个用 `;` 分隔，单文件超限时保留末尾 |

**对话内命令**：

| 命令 | 作用 |
|---|---|
| `/help` | 帮助 |
| `/q` | 返回对话列表 |
| `/new` | 新建对话 |
| `/title 名称` | 重命名当前对话 |
| `/ctx` | 查看当前挂载的上下文 |
| `/attach 路径` | 追加文件到上下文 |
| `/undo` | 撤销上一轮问答 |
| `/clear` | 清空本对话消息（保留上下文） |
| `/export` | 导出为 Markdown |
| `"""` | 多行输入：单独一行 `"""` 开始，再单独一行 `"""` 结束 |

**对话列表管理**：`编号` 打开历史对话 / `N` 新建 / `R 编号` 重命名 / `D 编号` 删除（支持 `D 1,3,5`）/ `X` 清空全部 / `0` 返回。列表按最近更新时间排序，显示轮数、更新时间、是否挂载上下文。

**脱敏一致性**：每轮发送前，用**同一个** `Desensitizer` 实例按固定顺序对“上下文 + 全部历史消息 + 本轮问题”重新脱敏，保证 `IP_1` 在多轮之间始终指向同一个真实 IP；模型回复先还原为真实值再保存和显示。**本地落盘的对话是明文内容的加密文件，发往模型的永远是脱敏后的内容。**

**上下文窗口**：只发送最近 N 轮历史（滑动窗口），避免长对话超出模型上下文；完整历史仍本地保存。

**存储**：每个对话一个文件 `chats/<时间>_<随机>.dat`，内容为 JSON 经 `crypto.encrypt` 加密（密钥派生自 AI 配置密钥 + `|chat`），解密失败的损坏文件会被跳过并计数提示，不影响其他对话。

---

## 五、编译打包

> PyInstaller / Nuitka 都**不支持交叉编译**：Windows exe 必须在 Windows 上构建，Linux 程序必须在 Linux 上构建。不想自己装环境，直接用 GitHub Actions 自动构建（见 [GITHUB.md](GITHUB.md)）。

### 5.1 Windows（推荐：双击 bat）

前置：安装 Python 3.8 ~ 3.13（64 位），安装时勾选 **Add python.exe to PATH**。在 Windows 10 / Server 2016 及以上构建的 exe 可在 Windows 10/11、Server 2016/2019/2022 运行。

```bat
:: 方式一：资源管理器中双击
build\build_windows.bat

:: 方式二：命令行，指定领用人（写入水印）
build\build_windows.bat 张三-应急组

:: CI / 脚本中使用，结束不暂停
build\build_windows.bat 张三-应急组 --nopause
```

脚本依次查找 `py -3` → `python` → `python3`，并校验版本 ≥ 3.8，然后调用 `build_exe.py`：

1. 自动安装 PyInstaller（默认源失败时依次切换清华、阿里镜像）
2. 生成加密内嵌资源 + BUILD_ID，追加构建台账
3. PyInstaller `--onefile --console --uac-admin` 打包
4. 删除 `_embedded.py`、spec、临时工作目录与 `__pycache__`

产物：`dist\BlueOps-Toolkit.exe`。全程日志：`build\build_windows.log`。**失败时窗口不会自动关闭**，直接把日志发给维护者即可。

> bat 文件刻意保持纯 ASCII + CRLF。不要用记事本另存为 UTF-8，否则 cmd 会解析错乱导致“闪一下就退出”。

### 5.2 Linux（推荐：build_linux.sh）

```bash
bash build/build_linux.sh 张三-应急组
```

脚本下载 `python-build-standalone`（glibc 2.17 基线的独立 Python）到 `/tmp/blueops_pbs`，用它运行 PyInstaller，因此**在任意较新的 Linux（甚至 Ubuntu 24.04）上构建，产物都能在 CentOS 7 运行**。产物：`dist/BlueOps-Toolkit`，已 `--strip`。

内网构建机无法访问 GitHub 时：在外网机器下载对应的 `cpython-3.11.10+20241016-x86_64-unknown-linux-gnu-install_only.tar.gz`，解压到 `/tmp/blueops_pbs/python`，再执行 `/tmp/blueops_pbs/python/bin/python3 -m pip install pyinstaller==6.11.1 -i https://pypi.tuna.tsinghua.edu.cn/simple`，之后脚本会跳过下载。

### 5.3 通用入口

```bash
python build/build_exe.py --owner 张三-应急组            # 当前系统
python build/build_exe.py --owner 张三-应急组 --skip-pip # 已装好 PyInstaller 时跳过检查
```

注意：直接用系统 Python 在 Linux 上构建时，产物的 glibc 要求等于构建机，老系统可能报 `GLIBC_2.xx not found`，这种情况请用 `build_linux.sh`。

### 5.4 备选：Nuitka

体积更小、转译为 C 机器码，逆向难度更高；需要 MSVC（Windows）或 gcc + patchelf（Linux），且 Linux 必须在老系统 / manylinux2014 容器中构建。

```bash
python -m pip install "nuitka>=2.0" ordered-set zstandard
python build/build.py --owner 张三-应急组
```

### 5.5 产物验证

```bash
./BlueOps-Toolkit --version                       # 显示版本与 BUILD_ID
file dist/BlueOps-Toolkit                          # ELF 64-bit, stripped
objdump -T dist/BlueOps-Toolkit | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1   # 应 ≤ GLIBC_2.17
```

Windows 上在非管理员 cmd 中运行 exe，应弹出 UAC；双击运行应出现独立窗口，结束后提示按 Enter 关闭。

---

## 六、第三方工具接入

查找顺序：**工具目录 → 内置资源 → 系统 PATH**。工具目录（存在即扫描，递归 3 层，文件名不区分大小写）：

```
<程序所在目录>/tools/
<程序所在目录>/tools/windows/  或  tools/linux/
<当前工作目录>/tools/
```

新增工具：在 `tools/registry.py` 的 `TOOLS` 追加 `ToolSpec`：

```python
ToolSpec(
    key="mytool", name="My Tool", os="linux", kind="cli",
    candidates=["mytool", "mytool.sh"],
    args=["--scan", "--report", "{out}/mytool.txt"],
    parser="mytool", timeout=600, desc="一句话说明",
    embedded="mytool",            # 可选：放到 resources/tools/linux/mytool 即随程序内嵌
)
```

在 `tools/parsers.py` 添加同名解析函数 `def mytool(output: str, spec, out_dir) -> list[Finding]`；不写解析器时使用 `generic`（按关键字分级）。

Log Parser 这类参数含 SQL 的工具，`args` 中把整条 SQL 作为**一个**列表元素，交给 `runner.py` 处理引用，不要自行拼接引号。

---

## 七、开发与扩展

```bash
sudo python3 main.py            # Linux 开发态运行（读取 resources/ 明文）
python main.py                  # Windows 管理员终端
python main.py --load out/xxx/session.json   # 无需权限，复现报告 / AI 对话
```

| 扩展点 | 做法 |
|---|---|
| 新检测模块 | 继承 `detect/base.py` 的 `DetectModule`，实现 `run()`，用 `self.add(...)` 输出检测项，在 `detect/__init__.py` 注册 |
| 新规则 | 编辑 `resources/rules/*.json`，无需改代码 |
| 新 AI 厂商预设 | 在 `resources/strings.json` 的 `providers` 中追加 `{name, protocol, base_url, model}` |
| 新 AI 协议 | 在 `ai/client.py` 中实现单轮与多轮两个分支 |
| 修改对话提示词 | `ai/chat.py` 中的 `SYSTEM` |
| 修改版本号 | `blueops/__init__.py` 的 `__version__`，与 git tag 保持一致 |

编码规范：仅用标准库；兼容 Python 3.8（使用 `from __future__ import annotations`，不使用 `match`、`X | Y` 类型运行时表达式）；所有外部命令走 `runner.run`；单项检测异常必须在模块内隔离并写入 `errors.log`。

---

## 八、运行产物与数据存储位置

**会话目录**：`<输出根>/<主机名>_<时间>_<会话ID>/`

```
session.json              全部检测结果（可 --load 继续分析）
BlueOps_Report_*.html     应急排查报告
batch_result.json         AI 批量溯源结论（可挂载到对话）
raw/                      原始证据
logs/                     归档日志
tools/<工具名>/           第三方工具原始输出
errors.log                单项检测异常
```

**用户配置目录**（按运行账号区分，sudo 运行时为 root）：

| 平台 | 路径 | 内容 |
|---|---|---|
| Windows | `%APPDATA%\BlueOps\` | `ai.dat` AI 配置；`chats\*.dat` 对话记录；设置 |
| Linux | `~/.config/blueops/`（root 为 `/root/.config/blueops/`） | 同上 |

配置与对话加密存储、不绑定机器，可整目录拷贝到分析机继续使用。**处置结束离开客户环境前，如有要求请删除该目录**（对话中可能包含客户真实 IP、账号等）。

---

## 九、常见问题

| 现象 | 原因与处理 |
|---|---|
| 双击 `build_windows.bat` 闪一下就退出 | 旧版 bat 被保存成 UTF-8 导致 cmd 解析失败；使用当前版本（纯 ASCII + CRLF）。仍失败时在 cmd 中手动运行并查看 `build\build_windows.log` |
| 构建提示找不到 Python | 安装 Python 时未勾选 Add to PATH；重新安装勾选，或安装 Python Launcher（`py` 命令） |
| pip 安装 PyInstaller 超时 | 脚本会自动切换清华/阿里镜像；公司代理环境先 `set HTTPS_PROXY=http://代理:端口` |
| Linux 报 `GLIBC_2.xx not found` | 用了系统 Python 构建；改用 `build_linux.sh` |
| Linux 报 `Permission denied` | `chmod +x`；`/tmp` 为 noexec 时 PyInstaller 无法解压，设置 `TMPDIR=/root/tmp` 后运行 |
| exe 被杀软拦截 | PyInstaller onefile 易被启发式误报；加入 EDR 白名单或代码签名 |
| 工具显示 `[未找到]` | 文件名与第六节不一致或超过 3 层目录；Linux 工具需执行权限 |
| AI 401/403 | key 或协议选错 |
| AI 超时 / 413 | 减小分块大小，或只挂载关键日志 |
| 对话列表提示有 N 个文件无法读取 | 更换了 AI 配置密钥或文件损坏；不影响其他对话，可手动删除 `chats/` 下对应文件 |
| 内网无法访问模型 | `--load session.json` 拷到分析机分析，或配置内网 vLLM/Ollama |

---

## 十、版本发布流程

1. 修改 `blueops/__init__.py` 中的 `__version__`，更新 README 中的变更说明。
2. 本地自测：`python main.py --version`，各模块至少在一台 Windows 与一台 Linux 上跑通。
3. 提交并打 tag：`git tag v1.1.0 && git push origin v1.1.0`。
4. GitHub Actions 自动构建 Windows + Linux 产物，并创建 Release（详见 [GITHUB.md](GITHUB.md)）。
5. 下载 Actions 中的 `build-ledger` 构建台账，归档到内部保管位置。
6. 需要按人分发时：在 Actions 页面手动运行工作流并填写领用人，每人单独构建一份。
