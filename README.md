<div align="center">

<img src="./docs/assets/logo.png" width="140" alt="anti-porn-skill logo" />

# 扫黄 Skill (`anti-porn-skill`)

**在别人借你 Mac 或会议室投屏前，先把地址栏和角落里的社死炸弹排干净（严格只读 · 绝不乱删）**

![macOS](https://img.shields.io/badge/macOS-12%2B-0f172a?style=flat-square&logo=apple&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B%20%7C%20Zero%20Deps-2563eb?style=flat-square&logo=python&logoColor=white)
![Mode](https://img.shields.io/badge/Mode-Strictly%20Read--Only-16a34a?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-475569?style=flat-square)

[社死现场](#第一版扫描差点把工程毁掉906-的误报从哪来) · [报告截图](#为什么推翻了第一版大而全的可视化看板) · [四个隐藏坑](#mac-上真正容易漏掉的几个坑) · [扫描清单](#这个-skill-具体会扫哪些地方) · [安装与使用](#安装运行与验证)

</div>

---

在笔记本上扫完 `780,394` 个文件后，结果跟我想的不一样：硬盘里一个涉黄视频都没有，真正的漏洞藏在半年没打开过的 Chrome 书签里——它们分别被塞在名字完全正常的文件夹中，只要会议室投屏时你在地址栏敲一个字母 `p`，联想框就会在同事注视下把这些陈年书签弹到投影幕布上。

![投屏地址栏社死瞬间](./docs/assets/meme-screenshare.png)

我写这个工具给经常把 Mac 借人、投屏演示或送修的开发者与重度 Mac 用户看。你早知道怎么清空 `~/Downloads` 和浏览器历史，但你缺一套只读审计脚本，在不碰坏工作代码库和素材盘的前提下，把「别人按 `Cmd+Shift+.` 或敲地址栏就能看到的残留」拎出来，并老实告诉你系统到底还有哪些地方没权扫描。

**核心判断只有一条：个人隐私审计工具绝不能提供自动删除，必须严格只读，并把系统权限盲区摊在结果第一屏。** 因为我在真实 Mac 上跑第一版全盘扫描时，首次命中的 `128` 项里足足有 `116` 项是误报（占比 `90.6%`），任何“一键清理”脚本都会顺手把工程素材和软件安装包一起毁掉。

---

## 第一版扫描差点把工程毁掉：90.6% 的误报从哪来

做这个 skill 的时候，我先写了一套看似合理的关键词、番号正则和文件头魔数检测规则，然后在自己的主力 Mac（系统盘 + 一块 `290` 万 inode 的本地外接盘）上跑了第一次 `--mode full`。结果直接暴露了两个工程问题：

1. **挂载了一块 SMB 网络盘，扫描卡死超过 3 分钟**。`os.walk` 默认跟着 `/Volumes/*` 往外走，把家里 `5.4 TiB` 的 SMB NAS（已用 `1.0 TiB`）也扫进去了，加上每扫一个文件都要调一次 `Path.resolve()`，CPU 跑了快三分钟还没出结果。后来我在遍历前先解析 macOS `mount` 输出跳过 `smbfs`/`nfs`/`afpfs` 等网络卷，并把 `os.walk` 换成带预计算前缀的 `os.scandir` 栈，遍历 `780,394` 个文件最终压到了 `125.9` 秒。
2. **魔数识别与番号正则在真实工作目录里批量误杀**。第一版扫出 `19.8 GB` 疑似文件，我逐条翻完发现全是正常素材：
   - 大疆相机的 `.LRF` 低分辨率预览文件和剪辑提取的 `.m4a` 音频底层都是 MP4 `ftyp` 封装，结果被当成了“故意改后缀隐藏的视频”（光 `.LRF` 就占了 `3.06 GB`）；
   - 视频评测帧截图 `*-start-017.000s.jpg` 撞上了番号前缀 `START-017`；
   - 剪映特效缓存里的 `facial_mask.frag` 撞上了英文词 `facial`；
   - 某篇内网技术文章因为正文有「触手可及」撞上了「触手」；
   - Python 自带标准库 `idlelib/NEWS2x.txt` 里的编号撞上了番号格式；
   - 还有 `12` 个总计 `2.45 GB` 的常规软件 `.dmg` 安装包被当成了待核查加密容器。

为了把误报压下来，我在 [rules.json](./.agents/skills/privacy-content-audit/references/rules.json) 和 [scan_privacy.py](./.agents/skills/privacy-content-audit/scripts/scan_privacy.py) 里加了几条过滤规则：番号正则后缀排除 `.\d+s` 时间戳；`--deep-magic` 跳过 `.lrf`/`.m4a`/`.heic`/`.partial` 等合法 `ftyp` 扩展名；`.dmg` 只有在文件名命中敏感规则或位于隐藏目录时才告警；像 `facial` 和泛用词退回上下文规则，不单独在代码或着色器文件上报警。改完这一轮之后，我更加确定这个工具永远不能加 `--auto-delete` 参数——因为规则再细也会有未知项目命名撞车，判断真假的只能是文件主人。

---

## Mac 上真正容易漏掉的几个坑

很多人只盯着显眼的 `.mp4`，实际最容易暴露隐私的却是清理不彻底的系统与应用副产物。在写和测这套流程的过程中，我踩实了四个最隐蔽的坑：

![自以为藏得很好 vs 现实](./docs/assets/meme-study-folder.png)

### 1. macOS 扩展属性留着原始下载网址，而 Python 标准库读不到它

就算你把视频重命名成 `会议记录.mp4`，macOS 下载文件时写进扩展属性 `com.apple.metadata:kMDItemWhereFroms` 里的原始域名 URL 依然还在。但跑在 macOS 上的 Python 压根没有 `os.getxattr`，所以脚本里直接通过 `ctypes` 调用 `/usr/lib/libSystem.B.dylib` 的 `getxattr`（强制带 `XATTR_NOFOLLOW = 0x0001` 防止跟踪符号链接），并用 `plistlib` 解析来源 URL。

### 2. 浏览器正在运行时，直接打开 SQLite 会失败或留下锁文件

Safari、Chrome 或 Firefox 开着时，直接用普通方式打开 `History` 数据库要么报锁死，要么在同目录生成 `-wal`/`-shm` 临时文件改变修改时间。我在 `open_sqlite_readonly()` 里选了另一条路：对 `<= 150 MiB` 的数据库直接用二进制只读流读入内存，再调用 `sqlite3.Connection.deserialize()` 在 `:memory:` 里查询，对磁盘上的原始数据库做到零写入、零时间戳改动。

### 3. 删掉 Chrome 书签之后，还有三道“复活”机关

实际动手清理命中的 `12` 条 Chrome 书签时我才发现，光改 `Bookmarks` 文件还不够：
- 同目录下还有一个 `Bookmarks.bak` 存着上一份副本，必须两边一起删（实测分别从 `847 → 835` 和 `845 → 833`）；
- Chromium 会校验书签树的 MD5 `checksum`（按 UTF-8 `id` + UTF-16-LE `name` + 类型 + URL 依次更新），改完不算回合法校验和，浏览器下次启动可能直接按损坏处理或用备份覆盖；
- 如果这个配置登录过 Google 账号并开着同步，下次打开 Chrome 时云端仍可能把旧书签重新拉回本地，所以删完本地之后必须在重新打开 Chrome 时按 `Cmd + Option + B` 复查一遍。

### 4. 改扩展名和建 `.` 隐藏目录都防不住人，只有加密映像靠谱

很多男生习惯把 `.mp4` 改成 `report.dat`，或者塞进 `Study_2026` 和 `.hidden` 目录，觉得自己稳如老狗。实际上前一种做法看一眼体积和前 `16` 字节魔数就会穿帮，后一种做法别人借你 Mac 随手按一下 `Cmd + Shift + .` 就全飘在屏幕上了。如果真不想彻底删掉某些文件，最稳妥的做法是用系统「磁盘工具」或 `hdiutil` 建一个带 AES-256 密码的 `.sparsebundle` 加密映像，把明文或导出的书签备份塞进去后再删掉原文件——没密码谁也打不开，想要时挂载映像就能恢复。

---

## 为什么推翻了第一版“大而全”的可视化看板

我最初生成的可视化报告做成了包含 4 个 KPI 卡片、10 大区域覆盖矩阵、柱状图和三大标签页的仪表盘，结果自己看了一遍就决定全部删掉重写。没人会打开一份隐私报告来欣赏「`116` 项误报分别占多少 GB」，多余的图表只会把真正要处理的内容淹没掉。

![离线可视化决策报告预览](./docs/assets/report-preview.png)

所以现在的离线 HTML 报告只保留三块内容：

1. **🔴 已发现的涉黄/敏感内容与精确位置**：按分类和书签文件夹直接列出标题、网址、本地路径和命中原因；
2. **⚠️ 未查找的部分（权限盲区与跳过卷）**：因为未授权终端「完全磁盘访问权限（Full Disk Access）」而被 macOS TCC 拦截的路径——包括 `~/Library/Safari/History.db`、`Photos.sqlite`（含照片库「已隐藏」相簿）、Apple 备忘录 `NoteStore.sqlite`、`~/.Trash` 与外接盘 `.Trashes`——必须和跳过扫描的网络盘一起明明白白列在第二栏，否则用户会误以为那些地方已经扫干净了；
3. **🛠️ 处理方案（由你拍板）**：每条记录旁边直接放「彻底删除 / 移入隐私目录备份 / 保留」三个按钮，同时提供一键全选和「导出当前决策清单」。这里还踩过一个小坑：在部分容器的沙盒预览 iframe 里，`navigator.clipboard.writeText()` 会被静默拦截，所以我在导出按钮里加了 `document.execCommand("copy")` 回退，并附带一个自动展开全选的只读文本框，保证按下 `Cmd + C` 就能带走。

---

## 这个 Skill 具体会扫哪些地方

如果你自己懒得一条条翻 macOS 目录，下面是脚本默认覆盖的 `10` 个高危位置，所有读取逻辑都在 [scan_privacy.py](./.agents/skills/privacy-content-audit/scripts/scan_privacy.py) 里，代码可直接核对：

| 检查区域 | 实际读取的文件与位置 | 为什么要查这里 |
| :--- | :--- | :--- |
| 磁盘目录与伪装视频 | `~/Downloads`、`~/Movies`、`~/Desktop`、顶层 `.` 隐藏目录、本地 `/Volumes/*`、`--deep-magic` 视频头 | 抓出普通目录、隐藏目录、HLS `.ts` 分片目录与改后缀视频 |
| 下载器与 BT 残留 | qBittorrent `BT_backup`、Transmission `Torrents`、Aria2、Motrix、Folx、迅雷、PikPak | 删了视频，`.torrent` 内部 bencode 依然保留片名与 Tracker |
| 聊天软件本地缓存 | Telegram、微信、QQ、Discord、WhatsApp 的 `Containers` / `Group Containers` | 汇总提示关键词命中项与 `>= 20 MB` 的无标签缓存视频 |
| 浏览器历史与书签 | Safari、Chrome/Edge/Brave/Arc/Vivaldi/Opera/Ego、Firefox、Zen | 地址栏自动补全最容易暴露，提取准确书签文件夹层级 |
| 播放器与最近使用 | IINA `watch_later`、VLC/QuickTime plist、MPV、`com.apple.sharedfilelist/*.sfl2\|.sfl3` | 右键菜单和「最近打开的项目」会在删文件后继续留名 |
| 系统照片库与 iCloud | `Photos.sqlite`（检查原文件名 `ZORIGINALFILENAME` 与 `ZISHIDDEN = 1` 计数）、`Mobile Documents` | 防止原文件删了但照片库隐藏相簿或 iCloud 同步副本还在 |
| 文本清单与电子书 | `.txt`/`.md`/`.webloc`/`.url` 中的 `magnet:?` 链接、`.cbz`/`.cbr`/`.epub`、Apple Notes | 排查磁力链清单和本子合集 |
| 本地 AI 生图与角色卡 | ComfyUI、SD WebUI、Fooocus、Draw Things、SillyTavern | 检查输出图目录和 NSFW 模型/LoRA 命名 |
| 废纸篓、Shell 与元数据 | `~/.Trash`、`/Volumes/*/.Trashes`、`.zsh_history` / `.bash_history`、`kMDItemWhereFroms`、QuickLook | 抓出下载命令历史、文件原始来源域名，并提示刷新缩略图缓存 |
| TCC 权限盲区清单 | 捕获所有 `PermissionError` / `Operation not permitted` | 明确标出没扫到的位置，避免误判 |

---

## 安装、运行与验证

整个扫描器只用 Python 3.10+ 标准库，不需要 `pip install` 任何依赖，你可以把它挂成 AI Agent Skill，也可以直接当命令行工具跑。

### 1. 作为 Agent Skill 安装

```bash
git clone https://github.com/blackstoneblackstone/anti-porn-skill.git

# 在 Antigravity 全局启用
mkdir -p ~/.gemini/config/skills
ln -s "$(pwd)/anti-porn-skill/.agents/skills/privacy-content-audit" ~/.gemini/config/skills/privacy-content-audit

# 如果使用 Claude Code / Codex，软链到对应 skills 目录即可：
# ln -s "$(pwd)/anti-porn-skill/.agents/skills/privacy-content-audit" ~/.claude/skills/privacy-content-audit
```

然后在对话里让 Agent 调用 `privacy-content-audit` 扫描并汇报；如果你需要补扫 Safari、照片库、备忘录和废纸篓，提前在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 里给终端 App 勾选授权。

### 2. 直接作为独立命令行运行

```bash
# 快速扫描（个人常用目录 + 全部浏览器/下载器/聊天/播放器/Shell 痕迹）
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode quick --out-dir ./reports

# 全盘深度扫描（含家目录、本地外接盘、--deep-magic 与 --scan-text）
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode full --out-dir ./reports

# 需要连同 SMB/NFS 网络共享盘一起扫描时显式开启
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode full --include-network-volumes --out-dir ./reports

# 输出前对文件名与 URL 打码脱敏
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --mode quick --redact --out-dir ./reports
```

每次运行会在 `./reports`（已在 `.gitignore` 屏蔽，不会进 Git）输出 `.html`、`.md` 和 `.json` 三份报告；如果你改过规则或者想验证行为，下面两条测试命令全程只跑在内存和临时沙盒目录里，不会碰你的任何个人文件：

```bash
python3 -B .agents/skills/privacy-content-audit/scripts/scan_privacy.py --self-test
python3 -B -m unittest discover -s .agents/skills/privacy-content-audit/scripts -p "test_*.py" -v
```

想扩充词库、把某类软件的误报文件加进白名单，或者补充新的国产/海外下载器缓存路径，欢迎直接改 [rules.json](./.agents/skills/privacy-content-audit/references/rules.json) 提 PR；本项目采用 [MIT](./LICENSE) 协议开源。
