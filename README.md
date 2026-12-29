<div align="center">

# BlueOps-Toolkit

**跨平台蓝队应急响应工具箱 · 入侵排查 / 攻击溯源 / 应急处置**

![version](https://img.shields.io/badge/version-1.0.0-blue)
![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)
![python](https://img.shields.io/badge/python-3.10%2B-green)
![license](https://img.shields.io/badge/license-Private-red)

单文件运行 · 免安装 Python · 一键全量检测 · 多源日志串联攻击链 · AI 溯源 · HTML 报告

</div>

---

## 目录

- [简介](#简介)
- [功能特性](#功能特性)
- [支持的系统](#支持的系统)
- [快速开始](#快速开始)
- [使用说明](#使用说明)
  - [交互菜单](#交互菜单)
  - [命令行参数](#命令行参数)
  - [多源关联攻击链](#多源关联攻击链)
  - [AI 智能溯源](#ai-智能溯源)
  - [第三方工具](#第三方工具)
- [结果导出](#结果导出)
  - [输出目录结构](#输出目录结构)
  - [从靶机 / 内网服务器导出](#从靶机--内网服务器导出)
  - [在分析机上继续分析](#在分析机上继续分析)
- [典型场景](#典型场景)
- [常见问题](#常见问题)
- [编译与开发](#编译与开发)
- [声明](#声明)

---

## 简介

BlueOps-Toolkit 是一款面向应急现场的蓝队工具箱。把一个可执行文件拷到被入侵的服务器上，用管理员 / root 运行，就能完成主机检测、日志采集、多源日志串联还原攻击链和 AI 溯源分析，最后生成一份可以直接用于汇报的 HTML 报告。

整体分为三大板块：

| 板块 | 作用 |
|---|---|
| **本地安全检测引擎** | 攻击痕迹、后门持久化、恶意程序、Webshell、等保基线、日志采集、多源攻击链，共 7 个模块 |
| **第三方工具调度中心** | 自动识别同目录工具包，一键调用 Sysinternals、rkhunter、Lynis 等工具，并解析输出写入报告 |
| **AI 智能溯源分析** | 支持 OpenAI 兼容、Anthropic 及国内主流大模型，单条研判或批量还原完整攻击链路 |

---

## 功能特性

### 本地安全检测引擎

| # | 模块 | key | 检测内容 |
|---|---|---|---|
| 2 | 攻击痕迹检测 | `attack` | **网络层**：监听端口、异常外联、可疑连接、非业务端口标记<br>**登录层**：RDP/SSH 暴力破解、异常登录 IP、非工作时间登录、管理员异常操作<br>**系统层**：权限变更、可疑新增用户、隐藏账号、越权痕迹 |
| 3 | 后门与持久化探测 | `persistence` | **Windows**：注册表启动项、计划任务、服务、启动目录、驱动、SSH 公钥<br>**Linux**：crontab、systemd、rc.local / init.d、bash 后门、rootkit 特征、authorized_keys |
| 4 | 恶意程序排查 | `malware` | 进程树（父子关系溯源）、无签名 / 隐藏 / 高权限异常进程；系统、临时、Web 目录的可疑可执行文件与脚本，签名校验、哈希标记 |
| 5 | Webshell 专项扫描 | `webshell` | PHP / ASP / ASPX / JSP / Python 一句话木马、变形后门、内存马线索，按高 / 中 / 低分级 |
| 6 | 系统基线核查 | `baseline` | 账号、密码策略、登录权限、共享、补丁、安全策略，对标**等保 2.0 三级**，输出不合规项和整改建议 |
| 7 | 日志采集归档 | `logs` | 系统、安全、Web 访问 / 错误、数据库、中间件日志、命令历史，统一归档，带实时进度条 |
| 8 | 多源关联攻击链 | `chain` | Web、应用、系统、数据库、命令历史跨源串联，还原"Web 入侵 → RCE → 窃取凭据 → 登录数据库"的完整链条 |

- 一键全量检测，也可以单独运行任何一个模块，结果都累积在同一个会话里
- 检测过程实时显示进度，**严重 / 高危项立即红色高亮**
- 不包含漏洞扫描功能，所有外部命令都以参数列表执行，不经过 shell

### 其他特性

- **单文件免环境**：Nuitka 编译为原生二进制（Windows `exe` / Linux `elf`），目标机不需要安装 Python
- **资源内嵌**：规则、报告模板、内置工具加密打包进二进制，运行时释放到随机临时目录，退出时自动清理
- **强制权限校验**：Windows 必须是管理员，Linux 必须是 root，权限不够直接退出
- **Windows 独立窗口**：双击后自动弹出 UAC，在独立的管理员控制台里运行，运行结束不会闪退
- **隐形水印**：报告和终端输出里嵌入不可见的身份水印，文件外泄后可以溯源到人，不做机器绑定
- **离线分析**：检测结果可以拷到其他机器上加载，继续做 AI 分析或重新生成报告，不需要 root

---

## 支持的系统

| 平台 | 版本 |
|---|---|
| Windows | Windows 10 / 11、Windows Server 2016 / 2019 / 2022 |
| Linux | CentOS 7、CentOS Stream 8 / 9、Ubuntu 20.04 / 22.04 / 24.04 |

> Linux 二进制在 glibc 2.17 环境下编译，所以 CentOS 7 到 Ubuntu 24.04 都能用同一个文件运行。

---

## 快速开始

### Linux

```bash
# 1. 上传到服务器（scp / sftp / rz 均可）
# 2. 赋予执行权限并以 root 运行
chmod +x BlueOps-Toolkit
sudo ./BlueOps-Toolkit
```

不想交互操作的话，可以一条命令跑完全部检测并生成报告：

```bash
sudo ./BlueOps-Toolkit --all
```

### Windows

1. 把 `BlueOps-Toolkit.exe`（以及可选的 `tools\` 目录）拷到服务器上
2. **双击运行**，在弹出的 UAC 窗口里点"是"
3. 程序会在一个新的管理员控制台窗口里启动

也可以在已经以管理员身份打开的 cmd / PowerShell 中运行：

```powershell
.\BlueOps-Toolkit.exe --all
```

### 运行结束后

- 选择 `0` 退出时会**自动生成报告**，并清理临时释放的文件
- 报告默认保存在程序所在目录的 `BlueOps_Output\` 下，用浏览器直接打开 `BlueOps_Report_*.html` 即可

---

## 使用说明

### 交互菜单

```
 1. 一键全量检测 (7 个模块)
 2. 攻击痕迹检测       —  网络层 / 登录层 / 系统层
 3. 后门与持久化探测   —  启动项 / 计划任务 / 服务 / 驱动 / Rootkit / SSH 公钥
 4. 恶意程序排查       —  进程树分析 / 可疑文件扫描 / 签名与哈希
 5. Webshell 专项扫描  —  PHP/ASP/ASPX/JSP/Python 特征匹配 + 内存马线索
 6. 系统基线核查       —  对标 等保2.0 三级 主机安全要求
 7. 日志采集归档       —  系统/安全/Web/数据库/中间件日志 + 命令历史
 8. 多源关联攻击链     —  Web/应用/系统/数据库/命令历史 跨源串联还原攻击链
 9. 第三方工具调度中心
10. AI 智能溯源分析
 R. 生成 HTML 应急排查报告
 S. 设置 (Web 目录/工作时间/业务端口...)
 0. 退出 (自动生成报告并清理临时文件)
```

**推荐流程**：`1` 一键全量检测 → `9` 按需运行第三方工具 → `10` AI 溯源 → `R` 生成报告 → `0` 退出

#### 设置项（菜单 S）

| 设置 | 说明 |
|---|---|
| Web 目录 | Webshell 扫描的目录，多个用 `;` 分隔。不填时自动识别常见 Web 根目录（`/var/www`、Nginx、Tomcat webapps、`C:\inetpub\wwwroot`、phpStudy 等） |
| 额外扫描目录 | 恶意文件扫描额外覆盖的目录 |
| 应用日志目录 | 业务系统的自定义日志目录，采集和攻击链分析时会一起纳入 |
| 输出根目录 | 报告和日志的保存位置 |
| 工作时间 | 用于判定"非工作时间登录"，默认 9–18 点 |
| 业务端口 | 白名单端口，不在其中的监听端口会被标记，默认 `22,53,80,123,443,3389,8080,8443` |
| 攻击链时间窗口 | 首次入侵之后多少小时内的高危操作并入攻击链，默认 6 小时 |

### 命令行参数

```text
用法: BlueOps-Toolkit [选项]

  --all                   一键全量检测 + 生成报告 (非交互)
  --modules M1,M2         只执行指定模块: attack,persistence,malware,webshell,baseline,logs,chain
  --tools                 非交互运行全部可用的 CLI 第三方工具
  --ai-batch              检测完成后自动执行 AI 批量溯源 (需先配置 AI)
  --web-dir DIR           指定 Web 目录, 可多次使用
  --app-log DIR           指定应用日志目录, 可多次使用
  --chain-dir DIR         离线日志目录, 只做多源关联攻击链分析 (无需 root)
  --out DIR               输出根目录
  --load session.json     加载已有检测结果, 重新生成报告 / 继续 AI 分析 (无需 root)
  --decode-watermark FILE 解码报告或输出文件中的隐形水印
  --version               显示版本
```

示例：

```bash
# 全量检测, 结果放到 /data/ir
sudo ./BlueOps-Toolkit --all --out /data/ir

# 只扫 Webshell 和恶意程序, 指定两个 Web 目录
sudo ./BlueOps-Toolkit --modules webshell,malware --web-dir /opt/app/web --web-dir /srv/www

# 采集日志 + 串联攻击链, 纳入业务日志
sudo ./BlueOps-Toolkit --modules logs,chain --app-log /data/app/logs --app-log /opt/tomcat/logs

# 检测 + 第三方工具 + AI 溯源, 全程无人值守
sudo ./BlueOps-Toolkit --all --tools --ai-batch
```

### 多源关联攻击链

单看某一份日志，往往只能看到攻击的一个片段。这个模块把多个来源的日志统一成事件，再按线索串起来：

```
[Web 访问日志]  1.2.3.4  POST /upload.php  → 上传 shell.php
      │ 同源 IP
[Web 访问日志]  1.2.3.4  GET /shell.php?cmd=...
      │ Web 服务账号执行系统命令 = RCE 落地
[命令历史 / auditd]  www-data: cat /var/www/config/db.php
      │ 从配置文件提取到数据库账号 app_user
[MySQL 日志]   app_user@1.2.3.4  Connect → SELECT * FROM users
      │ 时间窗口内
[secure]       useradd backdoor / 写入 authorized_keys
```

- **支持的日志**：Nginx / Apache / Tomcat / IIS 访问与错误日志、自定义应用日志、`.bash_history`、auditd、`secure` / `auth.log`、MySQL、PostgreSQL、Redis 等
- **攻击阶段**：侦察扫描 → 初始入侵 → Webshell/RCE → 信息收集 → 凭据窃取 → 权限提升 → 远程登录 → 数据库访问 → 持久化 → 横向移动 → 数据外传 → 痕迹清除
- **关联依据**：同源 IP、Web 账号执行命令、配置文件中窃取的数据库账号、新建 / 提权账号的后续操作、入侵后时间窗口
- 只做了扫描、没有成功迹象的 IP 归入"仅探测来源"，不会淹没真正的攻击链
- 每一步都标注**关联依据**和**原始证据**，并作为高置信度骨架送给 AI 补全

### AI 智能溯源

#### 1. 配置（菜单 `10` → `5`）

| 项 | 说明 |
|---|---|
| 厂商预设 | 选择后自动填好协议和 `base_url` |
| 协议类型 | `openai`（OpenAI 兼容）/ `anthropic` / 国内厂商官方协议 |
| base_url | API 地址 |
| api_key | 输入时不回显，加密保存 |
| model_name | 模型名 |
| 脱敏模式 | 默认开启。IP、邮箱、手机号、身份证、域名、主机名、密钥会替换成 `IP_1` 之类的占位符再发送，结果在本地还原 |

配置完按 `T` 测试连接，再按 `S` 保存。下次启动会自动读取。

常用配置参考：

| 厂商 | 协议 | base_url | model_name 示例 |
|---|---|---|---|
| DeepSeek | openai | `https://api.deepseek.com/v1` | `deepseek-chat` |
| OpenAI | openai | `https://api.openai.com/v1` | `gpt-4o` |
| Anthropic | anthropic | `https://api.anthropic.com` | 以官方文档为准 |
| 本地 Ollama / vLLM | openai | `http://内网IP:11434/v1` | 本地部署的模型名 |

> DeepSeek、Kimi、通义千问兼容模式、本地 vLLM / Ollama 等都可以走 OpenAI 兼容协议。

#### 2. 分析模式

| 菜单 | 模式 | 适用场景 |
|---|---|---|
| `10` → `1` | 单条快速分析 | 粘贴一条日志或告警（单独一行输入 `END` 结束），返回攻击类型、风险等级、研判依据、处置建议 |
| `10` → `2` | 批量溯源（采集日志 + 工具输出） | **先跑 `1` 一键全量检测，或者 `7` + `8`**，再执行这一项 |
| `10` → `3` | 批量溯源（导入外部日志） | 分析从别处拷来的日志文件或目录，多个路径用 `;` 分隔 |
| `10` → `4` | AI 对话 | 多轮追问溯源结论或自由提问，对话可新建、打开历史、重命名、删除、导出 |

批量溯源的输出包括：**攻击入口点、首次入侵时间、权限提升路径、横向移动轨迹、攻击者操作清单、遗留风险点、完整时间轴**，并写入报告。发送前会显示数据量和请求次数，确认后才会执行。批量溯源结束后会询问是否直接基于结论进入对话追问。

**AI 对话**

- 新建对话时选择上下文：空白（自由提问）/ 本次会话的溯源结论 + 本地告警 / 挂载文件（`batch_result.json`、`session.json`、任意日志）
- 对话列表：输入编号打开历史对话，`N` 新建，`R 编号` 重命名，`D 编号` 删除（支持 `D 1,3,5`），`X` 清空全部
- 对话内命令：`/help` 帮助、`/q` 返回列表、`/new` 新建、`/title 名称` 重命名、`/ctx` 查看上下文、`/attach 路径` 追加文件、`/undo` 撤销上一轮、`/clear` 清空消息、`/export` 导出 Markdown；多行输入用单独一行 `"""` 开始和结束
- 脱敏开启时，多轮之间同一个 IP / 账号始终对应同一个占位符，回复在本地还原
- 对话记录加密保存在 `%APPDATA%\BlueOps\chats\`（Windows）或 `~/.config/blueops/chats/`（Linux）

#### 3. 多日志 / 多服务器联合分析

`10` → `3` 可以一次导入多个文件或目录：

```
D:\case\app.log;D:\case\mysql.log;D:\case\secure
```

多台服务器的日志建议**按主机分文件夹**放，然后只填上层目录：

```
D:\case\
  ├─ web01_10.0.0.5\   access.log  secure  .bash_history
  ├─ app01_10.0.0.8\   catalina.out
  └─ db01_10.0.0.9\    mysql.log   secure
```

发给 AI 的内容会带上完整文件路径，所以 AI 能看出每条日志来自哪台机器，并串起跨主机的横向移动。

> 注意：导入的日志不会经过本地规则预筛，会整份发送，单次最多分析 40 块（每块约 24000 字）。日志很大时，建议只保留攻击时间段前后的内容。

### 第三方工具

把工具放在程序同目录的 `tools\` 下，程序会自动识别（递归 3 层，文件名不区分大小写）。查找顺序是：**工具目录 → 内置资源 → 系统 PATH**。

```
BlueOps/
├── BlueOps-Toolkit.exe
├── BlueOps-Toolkit
└── tools/
    ├── windows/
    │   ├── SysinternalsSuite/   autorunsc64.exe  sigcheck64.exe  tcpvcon64.exe  pslist64.exe ...
    │   ├── ProcessHacker/       ProcessHacker.exe
    │   ├── PCHunter/            PCHunter64.exe
    │   ├── D盾/                 D_Safe_Manage.exe
    │   ├── LogParser/           LogParser.exe
    │   └── ashro.exe
    └── linux/
        ├── ashro
        ├── rkhunter/  chkrootkit/  lynis/  uac/
        └── narayanastra.sh
```

| 系统 | 工具 | 运行方式 |
|---|---|---|
| Windows | Ashro、Autorunsc、Sigcheck、Tcpvcon、PsList、ListDLLs、Handle、LogonSessions、Log Parser | 静默执行，自动解析分级并写入报告 |
| Windows | Process Hacker、Process Explorer、Autoruns、TCPView、PC Hunter、D盾 | 图形界面一键启动，供人工复核 |
| Linux | Ashro、rkhunter、chkrootkit、Lynis、UAC、Narayanastra、lsof、tcpdump、strace | 静默执行并解析（tcpdump 抓包 60 秒） |
| Linux | htop、iftop | 前台交互运行，退出后回到菜单 |

在菜单 `9` 里会列出所有可用工具，输入编号就能启动。命令行模式下用 `--tools` 运行全部 CLI 工具。

---

## 结果导出

### 输出目录结构

每次运行会在输出根目录下（默认 `<程序目录>/BlueOps_Output/`，可用 `--out` 修改）新建一个会话目录：

```
BlueOps_Output/
└── <主机名>_<日期>_<时间>_<会话ID>/
    ├── BlueOps_Report_<主机名>_<时间>.html   ← 应急排查报告, 浏览器直接打开
    ├── session.json                          ← 全部检测结果, 可用 --load 重新加载
    ├── logs/                                 ← 采集归档的原始日志
    ├── raw/                                  ← 第三方工具原始输出
    └── errors.log                            ← 单项检测异常记录 (如有)
```

报告是一个离线单文件，不依赖任何外部资源，包含：

> 检测概览 → 系统基础信息 → 风险分级统计 → 攻击时间线 → 多源关联攻击链 → 各模块检测详情（可折叠、按等级筛选）→ 第三方工具结果 → AI 溯源结论 → 处置建议清单

需要 PDF 的话，在浏览器里用"打印 → 另存为 PDF"即可。

### 从靶机 / 内网服务器导出

会话目录归 root 所有，其中的日志文件普通用户读不了。用普通账号走 SFTP 直接下载会失败，建议**先打包再下载**：

```bash
cd /path/to/BlueOps_Output

# 1. 查看大小
sudo du -sh <会话目录>

# 2. 打包成单个文件
sudo tar czf /tmp/blueops_result.tgz <会话目录>

# 3. 把所有者改成当前登录用户, 否则 SFTP 读不了
sudo chown $(whoami):$(whoami) /tmp/blueops_result.tgz

# 4. 用 SFTP / FinalShell / WinSCP 下载 /tmp/blueops_result.tgz

# 5. 下载完成后清理
sudo rm -f /tmp/blueops_result.tgz
```

> 只需要报告的话，直接下载 `BlueOps_Report_*.html` 就行，这个文件所有人都可读。

Windows 服务器可以直接复制会话目录，或者在 PowerShell 中压缩：

```powershell
Compress-Archive -Path .\BlueOps_Output\<会话目录> -DestinationPath .\blueops_result.zip
```

### 在分析机上继续分析

服务器在内网、连不了 AI 接口时，可以把结果拷到能联网的机器上继续分析，这一步不需要 root：

```bash
# 加载检测结果, 继续 AI 分析或重新生成报告
./BlueOps-Toolkit --load /case/<会话目录>/session.json

# 对拷回来的日志目录单独做攻击链分析
./BlueOps-Toolkit --chain-dir /case/<会话目录>/logs --out /case/out
```

也可以在分析机上直接进入菜单 `10` → `3`，导入整个会话目录让 AI 分析。

另一种做法是用 SSH 反向隧道，让内网服务器通过你的电脑访问 AI 接口：

```bash
# 在你的电脑上执行 (保持窗口不关)
ssh -R 443:api.deepseek.com:443 root@内网服务器IP

# 在服务器上执行
echo "127.0.0.1 api.deepseek.com" >> /etc/hosts

# 用完后清理
sed -i '/api.deepseek.com/d' /etc/hosts
```

> 应急现场修改 hosts 会留下痕迹，请在报告中记录。

---

## 典型场景

**场景一：Web 服务器疑似被植入 Webshell**

```bash
sudo ./BlueOps-Toolkit --modules webshell,malware,chain --web-dir /var/www/html
```

**场景二：完整应急排查并出报告**

```bash
sudo ./BlueOps-Toolkit --all --tools --out /data/ir
```

**场景三：多台服务器联合溯源**

1. 在每台服务器上运行 `sudo ./BlueOps-Toolkit --modules logs,chain`
2. 按上面的方法打包导出，在分析机上按主机名分文件夹解压
3. 打开 BlueOps，选择 `10` → `3`，填入上层目录，由 AI 还原跨主机攻击链

---

## 常见问题

<details>
<summary><b>启动后提示"权限不足"然后退出</b></summary>

这是设计上的强制要求。Linux 请用 `sudo` 或 root 运行；Windows 请在 UAC 弹窗中选"是"，或右键"以管理员身份运行"。
</details>

<details>
<summary><b>Linux 报 GLIBC_2.xx not found</b></summary>

编译机的 glibc 比目标机新。请在 CentOS 7 或 manylinux2014 容器中重新编译，详见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。
</details>

<details>
<summary><b>Linux 报 Permission denied</b></summary>

先 `chmod +x BlueOps-Toolkit`。如果放在 `/tmp` 这类 `noexec` 挂载点，换到 `/root` 等目录运行，或者设置 `TMPDIR=/root/tmp`。
</details>

<details>
<summary><b>Windows 被杀毒软件拦截</b></summary>

Nuitka 单文件程序和内嵌的 Sysinternals 工具容易被启发式检测误报。请把程序加入 EDR 白名单，或者用代码签名证书签名。
</details>

<details>
<summary><b>AI 提示"网络错误 / Name or service not known"</b></summary>

服务器连不了外网，域名解析失败。参考上面的[在分析机上继续分析](#在分析机上继续分析)，或者配置内网部署的 Ollama / vLLM。
</details>

<details>
<summary><b>AI 提示"模型未返回有效 JSON"</b></summary>

通常是模型名不对或输出被截断。DeepSeek 请把 `model_name` 设为 `deepseek-chat`。新版本已加入截断修复和精简重试；日志量很大时可以调小分块大小。
</details>

<details>
<summary><b>AI 提示 401 / 403</b></summary>

`api_key` 填错或协议选错。国内厂商如果提供 OpenAI 兼容地址，优先用 `openai` 协议。
</details>

<details>
<summary><b>AI 批量分析之前必须先做全量检测吗？</b></summary>

`10` → `2` 需要先有检测结果和采集的日志（先跑 `1`，或 `7` + `8`）。`10` → `3` 导入外部日志就不需要。
</details>

<details>
<summary><b>SFTP 下载日志失败</b></summary>

日志文件属于 root，普通用户没有读权限。请按[从靶机 / 内网服务器导出](#从靶机--内网服务器导出)先打包，再改所有者后下载。
</details>

<details>
<summary><b>第三方工具显示"未找到"</b></summary>

检查文件名是否和上面的目录说明一致、是否放在 `tools/` 下 3 层以内；Linux 工具需要有执行权限。
</details>

<details>
<summary><b>中文乱码</b></summary>

程序会自动切换到 UTF-8。如果还是乱码，先执行 `chcp 65001`，或改用 Windows Terminal。
</details>

<details>
<summary><b>报告里看不到水印</b></summary>

正常，水印本身是不可见的。可以用 `--decode-watermark 报告.html` 验证。
</details>

---

## 编译与开发

架构、AI 对话设计、编译打包、内置工具、水印与构建台账、扩展方法，详见 **[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)**。

上传到 GitHub 私有仓库、用 Actions 云端自动构建 exe / Linux 程序、打 tag 发布 Release，详见 **[docs/GITHUB.md](docs/GITHUB.md)**（本机无需任何构建环境）。

快速编译（只有构建机需要 Python 3.8+，目标服务器直接运行可执行程序，无需 Python）：

- **Windows**：双击 `build\build_windows.bat`，或在命令行运行 `build\build_windows.bat 领用人姓名`，产物为 `dist\BlueOps-Toolkit.exe`
- **Linux**：`bash build/build_linux.sh 领用人姓名`（基线为 glibc 2.17，兼容 CentOS 7+），产物为 `dist/BlueOps-Toolkit`
- **通用**：`python build/build_exe.py --owner 领用人姓名`

脚本会自动安装 PyInstaller（默认源失败时依次切换清华、阿里镜像）。构建日志写入 `build/build_<os>.log`，构建失败时窗口不会自动关闭。

备选方案（Nuitka，体积更小、更难逆向，需要 MSVC 或 gcc）：`python build/build.py --owner 领用人姓名`

开发时直接运行源码：

```bash
sudo python3 main.py
```

---

## 声明

- 本工具仅限**授权范围内**的应急响应、安全检测与攻防演练使用
- 本项目为内部闭源工具，禁止对外分发；每个分发版本都带有可追溯的身份水印
- 检测结果仅供研判参考，最终结论请结合人工复核
