# GitHub 上线教程

本教程把 BlueOps-Toolkit 放到 **GitHub 私有仓库**，并用 GitHub Actions 云端自动构建 Windows exe 与 Linux 可执行程序。这样就不需要自己在本机装 Python、PyInstaller、编译环境，也不用分别准备 Windows 和 Linux 构建机。

> 本项目为内部闭源工具，**仓库必须设为 Private**。下文所有操作都基于私有仓库。

---

## 目录

1. [准备工作](#一准备工作)
2. [创建私有仓库](#二创建私有仓库)
3. [上传代码](#三上传代码)
4. [云端自动构建](#四云端自动构建)
5. [发布正式版本 Release](#五发布正式版本-release)
6. [日常更新](#六日常更新)
7. [团队协作与权限](#七团队协作与权限)
8. [安全注意事项](#八安全注意事项)
9. [常见问题](#九常见问题)

---

## 一、准备工作

| 项 | 说明 |
|---|---|
| GitHub 账号 | 个人账号即可；团队使用建议创建 Organization |
| Git | Windows 安装 [Git for Windows](https://git-scm.com/download/win)，安装时一路默认；Linux `yum install git` / `apt install git` |
| （可选）GitHub Desktop | 不习惯命令行可用图形客户端 [GitHub Desktop](https://desktop.github.com/) |

首次使用 Git 先设置身份（提交记录中显示）：

```bash
git config --global user.name  "你的名字"
git config --global user.email "你的邮箱"
git config --global core.autocrlf false      # 保持 build_windows.bat 的 CRLF 不被改动
git config --global core.quotepath false     # 中文文件名正常显示
```

---

## 二、创建私有仓库

1. 登录 GitHub，右上角 **+** → **New repository**。
2. 填写：
   - **Repository name**：`BlueOps-Toolkit`
   - **Visibility**：选 **Private**（必须）
   - **不要**勾选 *Add a README*、*.gitignore*、*license*（项目里已经有了，勾了会产生冲突）
3. 点击 **Create repository**，记下仓库地址，形如 `https://github.com/你的账号/BlueOps-Toolkit.git`。

---

## 三、上传代码

### 3.1 命令行方式（推荐）

在项目根目录（能看到 `main.py`、`README.md` 的那一层）打开终端。Windows 可在文件夹地址栏输入 `cmd` 回车。

```bash
git init
git add .
git status                      # 检查：不应出现 dist/、build_ledger.jsonl、_embedded.py、*.log
git commit -m "init: BlueOps-Toolkit v1.0.0"
git branch -M main
git remote add origin https://github.com/你的账号/BlueOps-Toolkit.git
git push -u origin main
```

第一次 push 会弹出浏览器登录 GitHub 授权（Git for Windows 自带凭据管理器），授权后自动完成。

> `git status` 中如果看到了 `build/build_ledger.jsonl` 或 `dist/`，说明 `.gitignore` 没生效，先确认根目录有 `.gitignore` 文件，再执行 `git rm -r --cached dist build/build_ledger.jsonl` 后重新提交。

### 3.2 GitHub Desktop 方式

1. **File → Add local repository**，选择项目目录；提示“不是 Git 仓库”时点 **create a repository**。
2. 左下角填写 Summary（如 `init`），点 **Commit to main**。
3. 点 **Publish repository**，**勾选 Keep this code private**，点 Publish。

### 3.3 Linux 服务器上没有浏览器怎么登录

使用 Personal Access Token 代替密码：

1. GitHub 右上角头像 → **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**。
2. Repository access 选 **Only select repositories → BlueOps-Toolkit**；Permissions 中 **Contents: Read and write**、**Workflows: Read and write**。
3. 生成后复制 token（只显示一次）。push 时用户名填 GitHub 用户名，密码填 token。

或者配置 SSH 公钥：

```bash
ssh-keygen -t ed25519 -C "你的邮箱"
cat ~/.ssh/id_ed25519.pub          # 复制内容到 GitHub → Settings → SSH and GPG keys → New SSH key
git remote set-url origin git@github.com:你的账号/BlueOps-Toolkit.git
```

---

## 四、云端自动构建

仓库自带 `.github/workflows/build.yml`，在 GitHub 提供的 Windows Server 2022 与 Ubuntu 22.04 云主机上分别构建：

| 产物 | 构建环境 | 兼容目标 |
|---|---|---|
| `BlueOps-Toolkit.exe` | windows-2022 + Python 3.8 | Windows 10 / 11 / Server 2016 ~ 2022 |
| `BlueOps-Toolkit` | ubuntu-22.04 + python-build-standalone（glibc 2.17） | CentOS 7+、Ubuntu 16.04+、麒麟、统信 |

### 4.1 手动构建（按领用人分发）

1. 打开仓库页面 → 顶部 **Actions**。
2. 首次进入如提示 *Workflows aren't being run on this repository*，点 **I understand my workflows, go ahead and enable them**。
3. 左侧选择 **build-binaries** → 右侧 **Run workflow**。
4. **owner** 填写领用人（如 `张三-应急组`，会写入水印），点绿色 **Run workflow**。
5. 等待约 3 ~ 8 分钟，两个任务都变成绿色对勾。
6. 点进本次运行，页面底部 **Artifacts** 区域下载：

| Artifact | 内容 |
|---|---|
| `BlueOps-Toolkit-windows-x64` | Windows exe（zip 包裹，解压即用） |
| `BlueOps-Toolkit-linux-x64` | Linux 可执行程序（zip 包裹；解压后需 `chmod +x`） |
| `build-ledger-windows` / `build-ledger-linux` | 本次构建的 BUILD_ID ↔ 领用人记录，**下载后归档保管，用于水印溯源** |

Artifacts 默认保留 30 天，只有仓库成员能下载。

### 4.2 部署到服务器

```bash
# Linux
unzip BlueOps-Toolkit-linux-x64.zip
chmod +x BlueOps-Toolkit
sudo ./BlueOps-Toolkit
```

Windows：解压后双击 `BlueOps-Toolkit.exe`，同意 UAC 即可。第三方工具按 README「第三方工具」一节放到 exe 同级的 `tools/` 目录。

---

## 五、发布正式版本 Release

打 tag 会自动触发构建，并创建一个 **Release**，附带两个平台的产物，方便团队统一下载最新版。

```bash
# 1. 修改 blueops/__init__.py 中的 __version__ = "1.1.0" 并提交
git add -A && git commit -m "release: v1.1.0" && git push

# 2. 打 tag 并推送
git tag v1.1.0
git push origin v1.1.0
```

推送后到 **Actions** 观察进度，完成后在仓库右侧 **Releases** 中看到 `v1.1.0`，包含：

```
BlueOps-Toolkit-v1.1.0-windows-x64.exe
BlueOps-Toolkit-v1.1.0-linux-x64
SHA256SUMS.txt
```

- tag 构建的领用人统一为 `release`；需要按人追溯时仍用 4.1 手动构建。
- 私有仓库的 Release 只有仓库成员可见、可下载。
- 下载后可校验完整性：Linux `sha256sum -c SHA256SUMS.txt`，Windows `certutil -hashfile BlueOps-Toolkit-v1.1.0-windows-x64.exe SHA256`。
- 发错版本：在 Releases 页面删除该 Release，再执行 `git push origin :refs/tags/v1.1.0 && git tag -d v1.1.0` 删除 tag。

---

## 六、日常更新

```bash
git pull                                  # 先同步别人的修改
# ...修改代码...
git add -A
git commit -m "feat: 新增 xxx 检测"
git push
```

建议的提交信息前缀：`feat` 新功能、`fix` 修复、`docs` 文档、`rule` 规则更新、`build` 构建相关、`release` 发版。

多人协作建议用分支 + Pull Request：

```bash
git checkout -b feat/redis-detect
# ...修改并提交...
git push -u origin feat/redis-detect
# 然后在 GitHub 页面点 Compare & pull request，审核后合并到 main
```

---

## 七、团队协作与权限

| 场景 | 设置位置 | 建议 |
|---|---|---|
| 添加成员 | 仓库 **Settings → Collaborators**（个人账号）或 Organization → Teams | 只给需要的人；仅需下载产物的人给 **Read** 权限 |
| 保护 main 分支 | **Settings → Branches → Add branch ruleset** | 勾选 *Require a pull request before merging*、禁止 force push |
| 成员离职 | Collaborators 中移除 | 同时检查并吊销其创建的 Personal Access Token |
| Actions 额度 | **Settings → Billing** | 私有仓库免费额度每月 2000 分钟，单次完整构建约消耗 10 ~ 20 分钟（Windows 计费按 2 倍） |

---

## 八、安全注意事项

1. **仓库必须 Private**，不要 Fork 到个人公开仓库；Organization 中可在 Settings 里禁止成员 fork 私有仓库。
2. **以下文件禁止提交**（已写入 `.gitignore`）：
   - `build/build_ledger.jsonl` 构建台账（等同于“水印 ↔ 人”的对照表）
   - `blueops/_embedded.py` 加密资源中间文件
   - `dist/`、`build/*.log`、构建临时目录
   - 会话输出目录、客户日志、`session.json`、报告 HTML
3. **AI 的 api_key 不在代码里**，只存在各自电脑的 `ai.dat` 中；绝不要把 key 写进 `strings.json` 或提交到仓库。万一误提交，立即到模型厂商后台吊销该 key —— 从 Git 历史中删除并不能阻止已泄露的 key 被使用。
4. **Sysinternals、PC Hunter、D盾等第三方工具二进制**不建议提交到仓库（体积大、有授权条款）。需要内嵌时放 `resources/tools/` 并在团队内部渠道分发；确需入库请使用 Git LFS（`git lfs install && git lfs track "resources/tools/**"`）。
5. 开启 **Settings → Code security → Secret scanning / Push protection**（私有仓库是否可用取决于账号套餐），可在 push 时拦截误提交的密钥。

---

## 九、常见问题

| 现象 | 处理 |
|---|---|
| `git push` 报 `Failed to connect to github.com port 443` | 国内网络问题。有代理时：`git config --global http.proxy http://127.0.0.1:7890`（端口按代理软件实际填写），用完 `git config --global --unset http.proxy` |
| push 报 `Permission denied` / `403` | 用的是密码而不是 token；或 token 没有该仓库 Contents 写权限；或 SSH 公钥未添加 |
| push 报 `rejected ... fetch first` | 远程有你本地没有的提交：先 `git pull --rebase` 再 push。若是新建仓库时勾选了 README 导致，执行 `git pull origin main --allow-unrelated-histories` |
| push 报 `file exceeds GitHub's file size limit of 100 MB` | 误提交了 dist 或大工具。`git rm --cached 文件` 后提交；若已在历史中，需要用 `git filter-repo` 清理 |
| Actions 页面没有 **Run workflow** 按钮 | workflow 文件不在默认分支 main 上；或仓库 Actions 被禁用（Settings → Actions → General → Allow all actions） |
| Actions 中 Windows 任务失败 | 点进失败步骤查看日志；构建日志也会作为 `build-log-windows` artifact 上传 |
| 下载的 artifact 是 zip | GitHub 规定 artifact 一律打包为 zip，解压即可 |
| Linux 运行报 `cannot execute binary file` | 下载成了 Windows 版，或目标机是 ARM（当前只构建 x86_64） |
| 打 tag 后没有生成 Release | tag 名必须以 `v` 开头（如 `v1.1.0`）；检查 Settings → Actions → General → Workflow permissions 是否为 **Read and write permissions** |
| bat 构建在本地正常、拉取后却闪退 | Git 改写了换行符。执行 `git config --global core.autocrlf false`，删除本地仓库重新 clone；仓库中的 `.gitattributes` 已强制 bat 使用 CRLF |
