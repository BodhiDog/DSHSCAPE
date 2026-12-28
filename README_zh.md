# DSHSCAPE

[English](README.md) | **简体中文**

DSHSCAPE 是 **D**eepSeek **H**arness **S**essions **C**onverter (to Codex) **A**nd **P**rivacy **E**liminator 的缩写：DeepSeek Harness 会话转换为 Codex 格式，并进行隐私清理。

这里有两个本地脚本：一个负责转换格式，一个负责生成去除隐私信息的副本。脚本本身不会上传或发布任何内容。

## 脚本介绍

### `dsh_to_codex.py` — 格式转换

把本机的 DeepSeek Harness（DSH）v4 会话日志转换为 Codex rollout JSONL。

- 从 `DSH_HOME/sessions`（默认 `~/.dsh/sessions`）读取，输出到 `--out` 指定的目录。
- 默认跳过工作目录名为 `chat` 的文件夹中的会话。
- 默认包含主会话、subagent 和 side-chat；只想要主会话时加 `--root-only`。
- 保留用户提示、推理、工具调用/结果，可选保留图片；DSH 内部事件和系统提示不会写入。
- 不修改原始 DSH 日志。
- **转换结果是原始数据，尚未清洗。**

不指定 `--out` 时，默认写入 Codex 主目录（`CODEX_HOME` 或 `~/.codex`）。建议先用 `--out ./codex-raw` 单独输出一份。

### `privacy_eliminator.py` — 隐私清理

读取转换后的 Codex JSONL，并把清洗后的副本写到新目录；原始输入不会改变。

- 把隐私标识替换为前后一致的占位符：UUID、会话/设备 ID、个人 GitHub 账号/仓库、本机用户名、项目路径与名称、邮箱、手机号、令牌、私有 IP、MAC 地址、机器名等。
- 删除或中和敏感的软件/使用痕迹：远程控制工具、代理/VPN、网盘、游戏、快捷方式、注册表 Run 项等。
- 把精确时间模糊为日期。
- 默认移除嵌入图片；只有你愿意逐张人工检查时，才使用 `--keep-images`。
- 输出 `sessions/sanitized/session-0001.jsonl` 等文件，以及只含计数、不含原文的 `privacy_report.json`。
- 它是较强的确定性过滤工具，但**不能保证完全匿名**。发布前必须通读清洗后的内容。

## 环境要求

- Python 3.10+
- Node.js，需支持多帧 Zstandard 解压（已用 Node.js v26.15 测试；旧版可能只解出第一帧）
- 仅在需要上传/发布时安装并登录 `commontraces`

不需要安装额外的 Python 包。脚本可在 Windows、macOS 和 Linux 上运行。

## 快速开始（macOS / Linux）

```bash
# 可选：只估算输出大小，不写文件
python3 dsh_to_codex.py --estimate

# 1. 把 DSH 会话转换为原始 Codex JSONL
python3 dsh_to_codex.py --out ./codex-raw

# 2. 生成去隐私副本
python3 privacy_eliminator.py ./codex-raw -o ./codex-clean

# 3. 让 commontraces 使用清洗后的目录
export CODEX_HOME="$PWD/codex-clean"
commontraces list --agent codex --since 6mo -n 100
```

Windows PowerShell 中把 `python3` 换成 `python`，环境变量这样设置：

```powershell
$env:CODEX_HOME = (Resolve-Path .\codex-clean).Path
```

常用选项：`dsh_to_codex.py --root-only`、`--exclude-folder NAME`、`--no-images`、`--overwrite`；`privacy_eliminator.py --dry-run`、`--keep-images`、`--github-user ACCOUNT`、`--extra-term TEXT`、`--extra-software-term TEXT`、`--overwrite`。

## 发布前注意

只能上传经过 `privacy_eliminator.py` 清洗并人工检查的文件，不能直接上传 `codex-raw`：

```bash
commontraces prep <number-or-path> --json
# 阅读返回的 review 文件、清洗后文件的每一行，以及全部图片。
commontraces upload "<path-to-cleaned-file>" --publish --yes --json \
  --title "What the agent was asked to do" \
  --notes "What worked, what failed, and any known omissions" \
  --outcome worked
```

去掉 `--publish --yes` 会先上传为私有草稿。commontraces 上正式发布的内容属于公有领域（CC0）。
