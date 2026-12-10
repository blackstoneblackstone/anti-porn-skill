# 扫黄 Skill (`anti-porn-skill`)

> **Strictly Read-Only macOS Privacy & NSFW Content Audit Skill**  
> 严格只读的 macOS 隐私与涉黄内容审计技能：全面排查本机 10 大隐私高危区，旗帜鲜明地输出可视化决策报告，帮你决定「彻底删除」还是「移入加密隐私目录以便一键恢复」。

---

## 为什么做这个 Skill？

把电脑借给朋友、投屏演示、或者送修/转交之前，很多人以为把 `下载` 和 `桌面` 里的视频删掉就万事大吉了——结果恰恰在这些地方最容易“社死”：

- 浏览器地址栏一敲字母，自动弹出**以前收藏过或访问过的成人网站书签/历史**；
- 视频删了，但 qBittorrent / 迅雷里留着的 **`.torrent` 种子文件**还写着完整片名和番号；
- 微信 / Telegram 自动缓存的本地视频和图包仍安静地躺在 `Containers` 目录里；
- 系统「最近使用的项目」、IINA 播放记录、`kMDItemWhereFroms` 下载来源元数据，甚至没清空的废纸篓都在保留痕迹；
- 为了防别人看把视频改成了 `.dat` / `.bin` 后缀，或者丢在「学习资料」「新建文件夹」里时间一长自己都忘了。

**`anti-porn-skill`** 就是为此设计的 AI Agent Skill（同时可作为零依赖 Python CLI 独立运行）：**只扫描、不瞎动**，精准找出所有风险点与未扫描盲区，再把决定权交还给你。

---

## 核心特性

- **铁律只读（Zero-Mutation）**：绝不删除、移动、重命名、隐藏或锁定任何被扫描的文件；SQLite 数据库（浏览器历史、Apple Photos、备忘录等）采用内存只读反序列化（`sqlite3.deserialize`），**不生成 `-wal`/`-shm` 锁文件、不改修改时间戳**。
- **零外部依赖**：纯 Python 3.10+ 标准库实现，无需 `pip install` 任何第三方包，安全可控、源码可审计。
- **10 大高危区域全覆盖**：覆盖本地磁盘、外接硬盘、BT/网盘、聊天缓存、主流浏览器、播放器/系统最近使用、照片库/iCloud、笔记/漫画/磁力链、本地 AI 生图/角色卡、废纸篓/Shell 历史与扩展属性。
- **深度识别与抗误报**：
  - 支持 `--deep-magic` 文件头魔数识别（抓出改后缀伪装的视频，同时豁免 `.LRF`、`.m4a`、`.partial` 等合法格式）；
  - 支持 `.torrent` bencode 元数据解析与文本 `magnet:?` 磁力链接检测；
  - 严格单词/域名边界与常见技术词白名单（不会把 `RFC-2616`、`ISO-8601`、`facial_mask.frag`、`candidate-start-017.000s.jpg` 或 TypeScript `.ts` 误报成涉黄内容）；
  - 默认跳过符号链接、Time Machine 备份卷、只读 `.dmg` 安装镜像及 `smbfs`/`nfs` 网络共享卷（可用 `--include-network-volumes` 显式开启）。
- **三段式离线可视化报告**：
  1. **🔴 旗帜鲜明列结果**：直接列出命中条目的精确路径、浏览器书签文件夹与网址；
  2. **⚠️ 明确交代未查找盲区**：如实报告因 macOS TCC 权限受限未能读取的位置（如 Safari、照片库、备忘录、废纸篓），绝不静默跳过；
  3. **🛠️ 一键决策工作台**：支持「方案 A：全部彻底删除」「方案 B：移入加密隐私目录（支持一键恢复）」「方案 C：逐条混合处理」，并带剪贴板自动复制与全选兜底。

---

## 覆盖的 10 大 macOS 隐私高危区域

| # | 高危区域 | 扫描目标与检测点 |
| :--- | :--- | :--- |
| 1 | 磁盘显性/隐藏目录与伪装文件 | `~/Downloads`、`~/Movies`、`~/Desktop`、`.` 隐藏目录、外接 `/Volumes/*`、`.sparsebundle` 加密容器、HLS `.ts` 分片折叠、改后缀视频魔数 |
| 2 | 下载工具、BT 与网盘缓存 | qBittorrent `BT_backup`、Transmission `Torrents`、Aria2、Motrix、Folx、迅雷、PikPak（解析 `.torrent` 内部真实片名） |
| 3 | 聊天软件本地媒体缓存 | Telegram、微信（WeChat）、QQ、Discord、WhatsApp 的 `Containers` / `Group Containers` 与 `>=20MB` 大体积缓存视频 |
| 4 | 浏览器历史、书签与下载记录 | Safari、Chrome、Edge、Brave、Arc、Vivaldi、Opera、Firefox、Zen、Ego Browser（按目录提取书签路径、按域名聚合历史） |
| 5 | 播放器记录与系统“最近使用” | IINA `watch_later`/plist、VLC、MPV、QuickTime、macOS `com.apple.sharedfilelist/*.sfl2\|.sfl3` |
| 6 | 系统照片库与 iCloud Drive | `Photos.sqlite` 原文件名与「已隐藏」相簿项目数统计、`~/Library/Mobile Documents/` |
| 7 | 文档、笔记、漫画与磁力链 | `.txt`/`.md`/`.webloc`/`.url` 磁力链清单、`.cbz`/`.cbr`/`.epub`、Apple 备忘录 `NoteStore.sqlite` |
| 8 | 本地 AI 生图与角色扮演 | ComfyUI、Stable Diffusion WebUI、Fooocus、Draw Things、SillyTavern 输出与模型目录 |
| 9 | 废纸篓、Shell 历史与扩展属性 | `~/.Trash`、`/Volumes/*/.Trashes`、`~/.zsh_history`、`~/.bash_history`、`kMDItemWhereFroms` 下载源 URL、QuickLook 缓存体积提醒 |
| 10 | macOS TCC 权限盲区审计 | 自动捕获 `PermissionError` / `Operation not permitted` 并生成完整盲区与授权指引清单 |

---

## 安装与使用

### 方式一：作为 AI Agent Skill 安装（推荐）

仓库内技能位于 [`.agents/skills/privacy-content-audit`](./.agents/skills/privacy-content-audit)：

```bash
# 克隆仓库
git clone https://github.com/blackstoneblackstone/anti-porn-skill.git

# 1) 在 Antigravity 全局启用（软链接到 ~/.gemini/config/skills/）
mkdir -p ~/.gemini/config/skills
ln -s "$(pwd)/anti-porn-skill/.agents/skills/privacy-content-audit" ~/.gemini/config/skills/privacy-content-audit

# 2) 如果你也使用 Claude Code / Codex，可同理软链到对应目录：
# ln -s "$(pwd)/anti-porn-skill/.agents/skills/privacy-content-audit" ~/.claude/skills/privacy-content-audit
```

启用后，直接在对话中对 Agent 说：
> “帮我用 `privacy-content-audit` 扫描一下我的 Mac，整理一份决策报告，不要修改任何文件。”

### 方式二：作为独立 Python CLI 运行

```bash
# 快速扫描（常用个人目录 + 全部浏览器/下载器/聊天/播放器/Shell 痕迹）
python3 .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode quick --out-dir ./reports

# 全盘深度扫描（含家目录、本地外接盘、伪装视频魔数探测与文本磁力链扫描）
python3 .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode full --out-dir ./reports

# 对报告中的敏感文件名/URL 打码脱敏
python3 .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode quick --redact --out-dir ./reports

# 仅定向扫描指定目录（可配合 --exclude-paths 跳过工作目录）
python3 .agents/skills/privacy-content-audit/scripts/scan_privacy.py --roots ~/Downloads ~/Movies --deep-magic --scan-text

# 从已有 JSON 报告重新生成离线 HTML 可视化报告
python3 .agents/skills/privacy-content-audit/scripts/scan_privacy.py --from-json ./reports/audit-report-YYYYMMDD-HHMMSS.json
```

每次扫描会在 `--out-dir`（默认 `./reports`，已在 `.gitignore` 中严格忽略）同时生成三份文件：
- `audit-report-<timestamp>.html`：离线交互式可视化决策报告（推荐直接用浏览器打开）
- `audit-report-<timestamp>.md`：Markdown 摘要报告
- `audit-report-<timestamp>.json`：完整结构化数据

---

## macOS 完全磁盘访问权限（Full Disk Access）说明

受 macOS TCC 隐私保护机制限制，未授权的终端/IDE 无法读取以下 5 类受保护路径：
- `~/Library/Safari/History.db`（Safari 历史）
- `~/Pictures/Photos Library.photoslibrary/database/Photos.sqlite`（系统照片库与已隐藏相簿）
- `~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite`（Apple 备忘录）
- `~/.Trash` 与 `/Volumes/*/.Trashes`（废纸篓）

如果希望一并覆盖这些位置，请在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中授权你当前使用的终端 App（如 Terminal / iTerm2 / Warp / Ghostty），然后再重跑一次扫描即可。

---

## 自定义规则与本地测试

- **自定义规则**：按需编辑 [`.agents/skills/privacy-content-audit/references/rules.json`](./.agents/skills/privacy-content-audit/references/rules.json) 中的成人域名、多语言关键词、番号前缀或误报白名单。
- **运行内置自检与合成沙盒测试**（全程仅使用临时目录，绝不触碰真实个人文件）：

```bash
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --self-test
python3 -B -m unittest discover -s .agents/skills/privacy-content-audit/scripts -p "test_*.py" -v
```

---

## 目录结构

```text
anti-porn-skill/
├── .gitignore                                      # 严格屏蔽 reports/ 等所有本地扫描产物
├── LICENSE                                         # MIT License
├── README.md
└── .agents/skills/privacy-content-audit/
    ├── SKILL.md                                    # Agent 技能主规范与工作流
    ├── references/
    │   ├── macos-hotspots.md                       # macOS 10 大隐私高危区详述
    │   └── rules.json                              # 可扩充的多语言/番号/域名/误报规则库
    └── scripts/
        ├── scan_privacy.py                         # 纯标准库只读审计扫描器 + 离线 HTML 生成器
        └── test_scan_privacy.py                    # 合成临时目录单元测试
```

---

## 免责与安全声明

- 本工具为**本地隐私自查与整理工具**，仅用于用户排查并管理自己设备上的个人文件与浏览器残留，全部逻辑在本地离线执行，不采集、不上传任何数据。
- 所有自动检测规则（包括高/中/低置信度分级）仅作辅助提示，执行删除或移入加密盘前请务必自行确认，作者不对误删数据承担责任。

License: [MIT](./LICENSE)
