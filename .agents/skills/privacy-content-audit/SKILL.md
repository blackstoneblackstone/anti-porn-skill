---
name: privacy-content-audit
description: >-
  Strictly read-only macOS privacy and adult-content audit skill. Use when the
  user asks to scan their Mac or local/external drives for pornographic, NSFW,
  adult videos, images, JAV codes, torrents, browser/player/chat traces, or
  hidden/disguised media, and organize findings into a structured decision
  report for hiding or deleting — without modifying, moving, or deleting any
  scanned files.
---

# Privacy Content Audit（本机隐私与敏感内容只读审计）

在严格**不修改、不移动、不删除任何现有文件**的前提下，对 macOS 本机磁盘、外接存储及常见应用本地痕跡进行系统化只读扫描，整理出带风险分级与空间占用的**决策清单**，交由用户自行决定「保留」「加密隐藏」或「彻底删除」。

---

## 铁律：严格只读（Read-Only Contract）

1. **绝不触碰目标文件**：禁止对扫描目标执行任何 `rm`、Trash、`mv`、`rename`、`chflags hidden`、`chmod`、写回数据库或清空缓存操作。
2. **安全读取应用数据库**：对运行中的浏览器、照片库、备忘录等 SQLite 数据库，优先以只读字节流读入内存反序列化（`sqlite3.deserialize`），避免产生 `-wal`/`-shm` 锁文件或触发修改时间戳。
3. **不随符号链接乱跳**：目录遍历严格禁用 `followlinks`，跳过 `/Volumes/Macintosh HD`（指向 `/` 的符号链接）、Time Machine 备份卷及只读 `.dmg` 安装镜像挂载点。
4. **仅本地输出报告**：扫描结果仅写入 `--out-dir`（默认 `./reports`）下的 `audit-report-<timestamp>.json`、`audit-report-<timestamp>.md` 与离线可视化网页 `audit-report-<timestamp>.html`，绝不外传或联网上报。脚本自动排除自身技能目录与报告输出目录，防止自激误报。

---

## 重点扫描范围（10 大高危区域）

很多人只删了 `~/Downloads` 或桌面文件，却忽视了系统与应用在别处保留的副本或轨迹。详细路径与原理见 [macos-hotspots.md](./references/macos-hotspots.md)。

| # | 高危区域 | 典型遗留形式 | 隐私泄露风险 |
| :--- | :--- | :--- | :--- |
| 1 | 磁盘显性目录、隐藏目录与加密映像 | `~/Movies`、`~/Downloads`、`.` 隐藏目录、伪装后缀、`.dmg`/`.sparsebundle` | 体积大、Finder 按 `Cmd+Shift+.` 即现形 |
| 2 | 下载工具、BT 客户端与网盘缓存 | `.torrent` 备份、`BT_backup`、`.aria2`、迅雷/夸克/PikPak 缓存 | 即使删了视频，`.torrent` 仍暴露片名与番号 |
| 3 | 聊天与社交软件本地缓存 | Telegram、微信、QQ、Discord、WhatsApp 接收的视频与图包 | 自动下载并长期驻留 `Containers` 目录 |
| 4 | 浏览器历史、书签、下载记录与自动补全 | Safari、Chrome/Edge/Brave/Arc/Firefox/Ego `History`、`Bookmarks` | 地址栏自动补全、历史记录直接暴露 |
| 5 | 播放器记录与系统“最近使用” | IINA `watch_later`、VLC/MPV 播放列表、`com.apple.sharedfilelist` | 右键菜单或“最近项目”直接显示已删文件名 |
| 6 | 系统照片库与 iCloud Drive | `Photos.sqlite` 原文件名与隐藏相册计数、`Mobile Documents` | 删本地文件前若曾同步，云端/隐藏相册仍在 |
| 7 | 文档、笔记、清单与漫画电子书 | `.txt`/`.md` 磁力链清单、`.cbz`/`.cbr` 本子、Obsidian/Apple Notes | 纯文本里的 `magnet:?` 与番号易被忽略 |
| 8 | 本地 AI 生图与角色扮演 | ComfyUI/SD WebUI/Fooocus/Draw Things 输出与 LoRA、SillyTavern | 模型名与生成输出目录直接暴露偏好 |
| 9 | 废纸篓、Shell 历史与扩展属性元数据 | `~/.Trash`、`.zsh_history`、`kMDItemWhereFroms`、QuickLook 缩略图 | 未清空废纸篓或 `WhereFroms` 保留原始下载 URL |
| 10 | macOS TCC 权限盲区 | 未获 Full Disk Access 时静默无法读取的受保护目录 | 若不核对盲区清单，可能误以为“已扫干净” |

---

## 执行工作流（Workflow）

### Step 1：与用户确认扫描范围与权限

在执行真实扫描前，向用户确认以下选项（可使用简短提问）：
1. **扫描模式**：
   - `quick`（默认推荐）：扫描常用用户目录（`Desktop`、`Downloads`、`Documents`、`Movies`、`Pictures`、`Music`、家目录顶层隐藏目录）+ 全套应用痕迹扫描（浏览器、下载器、聊天缓存、播放器、照片库、AI/笔记、废纸篓与 Shell 历史）。
   - `full`：额外遍历整个 `~`（排除受专用扫描器覆盖的 `~/Library` 冗余目录）与已挂载的外接数据卷 `/Volumes/*`，并自动开启 `--deep-magic`（伪装后缀视频魔数探测）与 `--scan-text`（文本磁力链/域名扫描）。
2. **外接硬盘 / U 盘 / 网络共享**：是否包含本地 `/Volumes/*`（`full` 模式默认包含本地外接卷，可用 `--no-volumes` 关闭；`quick` 模式可用 `--include-volumes` 开启；`smbfs`/`nfs` 等网络共享卷默认跳过，如需扫描可显式加 `--include-network-volumes`）。
3. **隐私脱敏**：输出报告时是否启用 `--redact`（对文件名与 URL 中间字符打码）。
4. **macOS 完全磁盘访问权限（Full Disk Access）提醒**：读取 Safari 历史、系统照片库、Apple Notes、聊天 App `Containers` 以及部分 `Desktop/Documents` 时，终端/IDE 可能需要系统「隐私与安全性 -> 完全磁盘访问权限」。若无权限，脚本会继续运行并把无权读取的路径记录在报告末尾的「权限盲区」中，绝不静默跳过。

### Step 2：运行只读扫描脚本

```bash
# 快速扫描（默认输出到 ./reports）
python3 "<skill_dir>/scripts/scan_privacy.py" --mode quick --out-dir "./reports"

# 全盘深度扫描（含外接硬盘、伪装视频魔数识别、文本磁力链扫描）
python3 "<skill_dir>/scripts/scan_privacy.py" --mode full --out-dir "./reports"

# 仅扫描指定目录（便于测试或定向排查）
python3 "<skill_dir>/scripts/scan_privacy.py" --roots "/path/to/dir1" "/path/to/dir2" --deep-magic --scan-text --out-dir "./reports"

# 从已有 JSON 报告重新生成离线 HTML 可视化报告（不重扫磁盘）
python3 "<skill_dir>/scripts/scan_privacy.py" --from-json "./reports/audit-report-<timestamp>.json"
```

### Step 3：整理与复核结果

读取生成的 `audit-report-<timestamp>.md` / `.json`（并可让用户直接在浏览器打开 `audit-report-<timestamp>.html` 可视化页面），重点做三件事：
1. **核对聚合项**：脚本已自动折叠 HLS `.ts` 分片目录、同目录大量疑似图片集以及同域名的浏览器历史访问；向用户说明总体体积与命中类别。
2. **人工复核中低置信度项**：对 `🟡 中置信度`（例如伪装文件夹名称 `学习资料` 下的大视频、聊天软件里无明确命名的 `>=20MB` 缓存视频、加密 `.dmg`/`.sparsebundle` 容器）结合上下文提示用户自行确认，不要武断定性。
3. **高亮权限盲区**：如果报告中有 `skipped_permission_denied` 条目，明确告知用户哪些关键位置（如 Safari、Messages、Photos、某些外接盘）因为 TCC 权限未能检查，并给出授权指引。

### Step 4：呈现决策清单（旗帜鲜明、去噪直给，由用户拍板）

向用户汇报或生成可视化看板时，**只围绕以下 3 个核心部分展开**（默认过滤掉已核实的误报噪音，除非用户明确要看原始完整日志）：
1. **🔴 旗帜鲜明列出已发现的涉黄内容与精确位置**：直接说明找到了什么、具体在哪个文件/文件夹/浏览器书签目录，不掺杂无关工程文件。
2. **⚠️ 未查找的部分（盲区清单）**：明确列出因 TCC 权限受限未能读取的位置（如 Safari、照片库、备忘录、废纸篓）及默认跳过的网络盘。
3. **🛠️ 处理方案对比与决策**：直接给出可执行方案选项，交由用户拍板：
   - **方案 A：全部彻底删除**（不留备份，彻底清除痕迹）。
   - **方案 B：移入加密隐私目录（支持后续一键恢复）**（先将原文件或书签导出备份移入带 AES-256 密码的隐藏 `.sparsebundle` / 加密映像，再移除明文或原记录；平时隐形，需要时挂载即可一键恢复）。
   - **方案 C：逐条混合处理**（按条目自选删除 / 移入隐私目录备份 / 保留）。

---

## 自定义规则与排除路径

- **扩充规则**：编辑 [rules.json](./references/rules.json)，可按需增减 `domains`、`keywords_high_*`、`keywords_context`、`jav_prefixes`、`jav_false_positive_prefixes` 或 `suspicious_folder_names`。
- **跳过已知无害目录**：通过 `--exclude-paths /path/to/work /path/to/dataset` 排除工作代码库或素材盘。

---

## 验证方式

使用内置自检与合成目录单元测试（全程在内存与临时沙盒目录运行，不接触用户真实文件）：

```bash
python3 "<skill_dir>/scripts/scan_privacy.py" --self-test
python3 -m unittest discover -s "<skill_dir>/scripts" -p "test_*.py" -v
```
