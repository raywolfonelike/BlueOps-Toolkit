# -*- coding: utf-8 -*-
"""
blueops.tools.registry —— 第三方蓝队工具注册表
功能: 声明每个工具的 名称/适用系统/候选可执行文件名/类型 (cli 静默执行+解析 | gui 交互启动)/默认参数/解析器/超时,
      新增工具只需在 TOOLS 中追加一项; 参数中 {out} 会替换为本次会话该工具的输出目录, {web} 替换为首个 Web 目录
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolSpec:
    key: str
    name: str
    os: str                      # windows | linux
    exes: list[str]              # 候选文件名 (按顺序查找: 工具目录 → 内置资源 → PATH)
    kind: str = "cli"            # cli | gui
    args: list[str] = field(default_factory=list)
    parser: str = "generic"
    timeout: int = 900
    desc: str = ""
    embedded: str = ""           # 内置资源路径 (resources/tools/...), 存在则随主程序释放
    needs_tty: bool = False      # 需要交互终端 (htop/iftop 等), 前台运行不捕获输出
    fixed: bool = False          # 定时采集类 (tcpdump/strace): 到时结束视为正常完成


TOOLS: list[ToolSpec] = [
    # ------------------------------------------------------------ Windows
    ToolSpec("ashro_w", "Ashro", "windows", ["ashro.exe", "Ashro.exe", "ashro_windows_amd64.exe", "Ashro_windows.bat", "ashro.bat", "Ashro_windows.ps1"], "cli", [], "ashro", 1800,
             "Ashro 开源主机应急检测工具 (内置)", embedded="tools/windows/ashro.exe"),
    ToolSpec("autorunsc", "Autoruns (命令行)", "windows", ["autorunsc64.exe", "autorunsc.exe"], "cli",
             ["-accepteula", "-nobanner", "-a", "*", "-c", "-h", "-s", "-m", "*"], "autorunsc", 1200, "全量启动项 + 签名 + 哈希",
             embedded="tools/windows/autorunsc64.exe"),
    ToolSpec("autoruns", "Autoruns (GUI)", "windows", ["Autoruns64.exe", "Autoruns.exe"], "gui", ["-accepteula"], desc="启动项图形化复核"),
    ToolSpec("sigcheck", "Sigcheck 未签名文件扫描", "windows", ["sigcheck64.exe", "sigcheck.exe"], "cli",
             ["-accepteula", "-nobanner", "-u", "-e", "-s", "-c", "-h", r"C:\Windows\System32"], "sigcheck", 1800, "System32 未签名可执行文件",
             embedded="tools/windows/sigcheck64.exe"),
    ToolSpec("tcpvcon", "TCPView (命令行 tcpvcon)", "windows", ["tcpvcon64.exe", "tcpvcon.exe"], "cli", ["-accepteula", "-nobanner", "-a", "-c", "-n"],
             "tcpvcon", 60, "网络连接快照", embedded="tools/windows/tcpvcon64.exe"),
    ToolSpec("tcpview", "TCPView (GUI)", "windows", ["tcpview64.exe", "Tcpview.exe"], "gui", ["-accepteula"], desc="实时网络连接"),
    ToolSpec("pslist", "PsList 进程树", "windows", ["pslist64.exe", "pslist.exe"], "cli", ["-accepteula", "-nobanner", "-t"], "raw", 120,
             "Sysinternals 进程树"),
    ToolSpec("listdlls", "ListDLLs 未签名 DLL", "windows", ["Listdlls64.exe", "Listdlls.exe"], "cli", ["-accepteula", "-nobanner", "-u"], "listdlls", 600,
             "所有进程加载的未签名 DLL"),
    ToolSpec("handle", "Handle", "windows", ["handle64.exe", "handle.exe"], "cli", ["-accepteula", "-nobanner"], "raw", 300, "进程打开的文件句柄"),
    ToolSpec("logonsessions", "LogonSessions", "windows", ["logonsessions64.exe", "logonsessions.exe"], "cli", ["-accepteula", "-nobanner", "-p"],
             "raw", 120, "当前登录会话与进程"),
    ToolSpec("procexp", "Process Explorer", "windows", ["procexp64.exe", "procexp.exe"], "gui", ["-accepteula"], desc="进程深度分析 (VirusTotal 校验)"),
    ToolSpec("processhacker", "Process Hacker / System Informer", "windows", ["ProcessHacker.exe", "SystemInformer.exe"], "gui", desc="进程/内核对象"),
    ToolSpec("pchunter", "PC Hunter", "windows", ["PCHunter64.exe", "PCHunter32.exe"], "gui", desc="内核钩子/驱动/隐藏进程 (ARK)"),
    ToolSpec("dshield", "D盾 Web 查杀", "windows", ["D_Safe_Manage.exe", "WebShellKill.exe", "D盾.exe"], "gui", desc="Webshell 查杀 (图形化)"),
    ToolSpec("logparser", "Log Parser 2.2 (RDP 登录统计)", "windows", ["LogParser.exe"], "cli",
             ["-i:EVT", "-direction:BW", "-o:CSV", "-q:ON", "-stats:OFF",
              "SELECT TOP 20000 TimeGenerated, EventID, EXTRACT_TOKEN(Strings,5,'|') AS User, "
              "CASE EventID WHEN 4625 THEN EXTRACT_TOKEN(Strings,10,'|') ELSE EXTRACT_TOKEN(Strings,8,'|') END AS LogonType, "
              "CASE EventID WHEN 4625 THEN EXTRACT_TOKEN(Strings,19,'|') ELSE EXTRACT_TOKEN(Strings,18,'|') END AS SrcIP "
              "FROM Security WHERE EventID IN (4624;4625)"], "logparser", 300, "最近 2 万条登录成功/失败事件"),
    # ------------------------------------------------------------ Linux
    ToolSpec("ashro_l", "Ashro", "linux", ["ashro", "ashro_linux_amd64", "Ashro_linux.sh", "ashro_linux.sh", "ashro.sh"], "cli", [], "ashro", 1800, "Ashro 开源主机应急检测工具 (内置)",
             embedded="tools/linux/ashro"),
    ToolSpec("rkhunter", "rkhunter", "linux", ["rkhunter"], "cli", ["--check", "--sk", "--nocolors", "--rwo", "--noappend-log"], "rkhunter", 1800,
             "Rootkit 检测"),
    ToolSpec("chkrootkit", "chkrootkit", "linux", ["chkrootkit"], "cli", ["-q"], "chkrootkit", 1200, "Rootkit 检测"),
    ToolSpec("lynis", "Lynis", "linux", ["lynis"], "cli", ["audit", "system", "--quick", "--no-colors", "--report-file", "{out}/lynis-report.dat"],
             "lynis", 1800, "安全基线审计"),
    ToolSpec("uac", "UAC (Unix-like Artifacts Collector)", "linux", ["uac"], "cli", ["-p", "ir_triage", "{out}"], "uac", 3600, "取证证据采集"),
    ToolSpec("narayanastra", "Narayanastra", "linux", ["narayanastra", "narayanastra.sh"], "cli", [], "generic", 1800, "Linux 应急排查脚本"),
    # -b/-w: 避免卡死在失联的 NFS/CIFS 挂载上
    ToolSpec("lsof_net", "lsof 网络文件", "linux", ["lsof"], "cli", ["-b", "-w", "-nP", "-i"], "lsof", 120, "进程网络句柄"),
    ToolSpec("lsof_del", "lsof 已删除仍打开文件", "linux", ["lsof"], "cli", ["-b", "-w", "-nP", "+L1"], "lsof_deleted", 120, "无文件木马线索"),
    ToolSpec("tcpdump", "tcpdump 抓包 (60 秒)", "linux", ["tcpdump"], "cli", ["-i", "any", "-nn", "-s", "0", "-w", "{out}/capture.pcap"],
             "tcpdump", 60, "抓取 60 秒流量供 Wireshark 分析", fixed=True),
    ToolSpec("strace", "strace 跟踪指定进程", "linux", ["strace"], "cli", ["-f", "-tt", "-s", "256", "-o", "{out}/strace.log", "-p", "{pid}"],
             "strace", 60, "跟踪可疑进程 60 秒 (运行时输入 PID)", fixed=True),
    ToolSpec("htop", "htop", "linux", ["htop"], "gui", needs_tty=True, desc="交互式进程查看"),
    ToolSpec("iftop", "iftop", "linux", ["iftop"], "gui", ["-nNP"], needs_tty=True, desc="实时流量 TOP"),
]


def for_os(os_name: str) -> list[ToolSpec]:
    return [t for t in TOOLS if t.os == os_name]
