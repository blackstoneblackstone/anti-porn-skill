# macOS 隐私与敏感内容 10 大高危扫描区域说明

在 macOS 上排查涉黄或高度隐私的媒体与使用痕迹时，只检查「下载」和「桌面」往往会留下大量盲区。系统缓存、跨应用同步以及历史数据库都会在原文件删除后继续暴露线索。以下是本技能重点覆盖的 10 个核心位置及原因：

---

## 1. 磁盘显性媒体、隐藏目录与加密/伪装容器

- **常见路径**：
  - `~/Downloads`、`~/Movies`、`~/Desktop`、`~/Documents`、`~/Pictures`、`~/Music`
  - 家目录及各目录下的 `.` 开头隐藏目录（如 `~/.hidden`、`/Volumes/<Drive>/.secret`），在 Finder 中按 `Cmd + Shift + .` 即可直接显示
  - 外接硬盘与 U 盘：`/Volumes/*`（排除指向 `/` 的 `Macintosh HD`、Time Machine 备份盘与只读安装包挂载点）
- **常见隐匿手法**：
  - 伪装目录名（如 `学习资料`、`新建文件夹`、`备份`、`Study`、`Private`、`NSFW`）
  - 加密容器与压缩包：`.dmg`、`.sparsebundle`、`.sparseimage`、`.zip`、`.rar`、`.7z`（即便本身加密，容器文件名或所在路径也可能暴露内容）
  - **修改扩展名伪装**：将 `.mp4`/`.mkv`/`.avi` 改为 `.dat`、`.bin`、`.log` 或无后缀，体积往往很大；通过 `--deep-magic` 读取文件头 16 字节视频魔数（如 `ftyp`、EBML `\x1a\x45\xdf\xa3`、`RIFF...AVI `）即可精准识别。
  - **HLS 分片目录**：包含大量 `.ts` 小文件与 `.m3u8` 索引的离线网页视频缓存目录。

---

## 2. 下载工具、BT 客户端与网盘缓存

即使视频已被移动或删掉，下载器仍会把原始 `.torrent` 种子文件（内含真实片名、番号与 Tracker URL）或未完成任务记录留在应用目录中：

- **qBittorrent**：`~/Library/Application Support/qBittorrent/BT_backup/`（大量以 infohash 命名的 `.torrent` 与 `.fastresume`）
- **Transmission**：`~/Library/Application Support/Transmission/Torrents/`、`Resume/`
- **Aria2 / Motrix**：`~/.aria2/`、`~/Library/Application Support/Motrix/`（`.aria2` 控制文件、session 记录）
- **Folx / Downie / Permute**：`~/Library/Application Support/Folx/`、`~/Library/Containers/com.charliemonroe.Downie*`
- **迅雷（Thunder）**：`~/Library/Application Support/Thunder/`、`~/Library/Containers/com.xunlei.Thunder/`
- **网盘本地缓存/同步目录**：百度网盘、阿里云盘、夸克网盘、PikPak 本地下载与缓存文件夹

---

## 3. 聊天与社交软件本地媒体缓存

聊天软件默认自动缓存接收过的图片、表情包与短视频，体积大且名称多为随机哈希：

- **Telegram**：`~/Library/Group Containers/*.keepcoder.Telegram/`、`~/Library/Application Support/Telegram Desktop/`
- **微信（WeChat）**：`~/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/`（`MessageTemp` 下的 Image / Video / File）
- **QQ**：`~/Library/Containers/com.tencent.qq/Data/Library/Application Support/QQ/`
- **Discord**：`~/Library/Application Support/discord/Cache/`
- **WhatsApp**：`~/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/`

> **处理策略**：此类目录既有命中关键词的文件，也常出现大量无明确文件名的大视频（`>= 20MB`），扫描器会将其汇总标注为「中置信度疑似缓存」提示抽样确认。

---

## 4. 浏览器历史、书签、下载记录与地址栏自动补全

仅清空本地文件无法阻止别人在你借用浏览器输入网址时弹出自动补全：

- **Safari**：`~/Library/Safari/History.db`、`~/Library/Safari/Bookmarks.plist`、`~/Library/Safari/Downloads.plist`（需 Full Disk Access）
- **Chromium 内核浏览器**（Chrome、Edge、Brave、Arc、Vivaldi、Opera、Ego Browser）：
  - `~/Library/Application Support/Google/Chrome/<Profile>/History`（`urls` 与 `downloads` 表）及 `Bookmarks` JSON
  - 对应 Chrome Beta / Edge / BraveSoftware / Arc / Vivaldi / Opera / Ego 目录下所有 `Default` 和 `Profile *`
- **Firefox / Zen**：`~/Library/Application Support/Firefox/Profiles/*/places.sqlite`（`moz_places` 与 `moz_bookmarks`）

---

## 5. 播放器播放记录与系统“最近使用”

Mac 播放器与 macOS 系统级菜单常在后台默默记录播放过的文件绝对路径：

- **IINA**：`~/Library/Application Support/com.colliderli.iina/watch_later/` 与 `~/Library/Preferences/com.colliderli.iina.plist`
- **VLC**：`~/Library/Preferences/org.videolan.vlc.plist`、`~/Library/Application Support/org.videolan.vlc/`
- **MPV**：`~/.config/mpv/watch_later/`、`~/.local/state/mpv/watch_later/`
- **QuickTime Player**：`~/Library/Preferences/com.apple.QuickTimePlayerX.plist`
- **macOS 系统“最近使用的项目”列表**：`~/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl2`（及 `.sfl3`、各应用 `ApplicationRecentDocuments/*.sfl2|.sfl3`）

---

## 6. 系统照片库与 iCloud Drive

- **Apple Photos（照片库）**：
  - `~/Pictures/Photos Library.photoslibrary/database/Photos.sqlite`（以及非默认路径下的 `.photoslibrary`）
  - 即使删掉原始下载文件，导入过照片库的视频/图片仍可能存在主图库或「已隐藏」相簿中（`ZASSET.ZISHIDDEN = 1`）。扫描器只读检查原始文件名 `ZORIGINALFILENAME` 并统计隐藏相册数量作为隐私提醒。
- **iCloud Drive**：`~/Library/Mobile Documents/`（跨设备同步的文件夹与文档可能会把旧电脑或手机上的隐藏目录带到当前 Mac）。

---

## 7. 文档、笔记、清单、漫画与磁力链接

- **纯文本清单与网页快捷方式**：`.txt`、`.md`、`.csv`、`.webloc`、`.url` 中的 `magnet:?xt=urn:btih:` 磁力链接、批量番号列表、成人站点书签。
- **电子书与漫画包**：`.cbz`、`.cbr`、`.epub`、`.pdf` 格式的同人志、画集、漫画单行本。
- **笔记软件**：Obsidian Vault（按常规 Markdown 扫描）、Apple Notes（`~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite`）。

---

## 8. 本地 AI 生图与角色扮演（NSFW 模型与输出）

近年来本地 AI 工具也是极易忽略的隐私源头：

- **ComfyUI / Stable Diffusion WebUI / Forge / Fooocus**：`output/`、`outputs/` 生成图目录，以及 `models/checkpoints/`、`models/loras/` 中包含 NSFW/R18 特征的模型名称。
- **Draw Things**（macOS 原生 App）：`~/Library/Containers/com.liuliu.draw-things/Data/Documents/`
- **SillyTavern**：`data/` 中的角色卡（`.png` / `.json`）与聊天记录目录。

---

## 9. 废纸篓、Shell 历史与扩展属性元数据

- **废纸篓（未彻底清空）**：`~/.Trash` 以及每个外接磁盘根目录的 `/Volumes/*/.Trashes`。
- **Shell 命令历史**：`~/.zsh_history`、`~/.bash_history`（曾经用 `curl`、`yt-dlp`、`aria2c`、`ffmpeg`、`open` 访问或下载敏感 URL 的命令痕迹）。
- **macOS 下载来源元数据（`kMDItemWhereFroms`）**：哪怕用户把 `SSIS-123.mp4` 重命名成了 `report.mp4`，macOS 下载文件时写入的扩展属性 `com.apple.metadata:kMDItemWhereFroms` 依然可能保存着原始下载域名 URL。
- **QuickLook 缩略图缓存（仅作体积/清理提示）**：系统在 `$(getconf DARWIN_USER_CACHE_DIR)/com.apple.QuickLook.thumbnailcache` 中为预览过的文件生成缩略图缓存；扫描器只报告其存在与占用大小，提醒用户如需彻底消痕可自行运行 `qlmanage -r cache`。

---

## 10. macOS TCC 权限盲区说明

macOS 的隐私保护机制（TCC）会阻止未获授权的终端或 IDE 读取某些目录（例如 `~/Library/Safari`、`~/Library/Messages`、`~/Pictures/Photos Library.photoslibrary`、`~/Library/Group Containers/group.com.apple.notes` 或其他用户的挂载目录）。

- **遇到权限拒绝时**：本技能绝不会尝试绕过系统权限，也不会假装该位置“一切正常”。它会将所有遇到 `PermissionError` / `Operation not permitted` 的路径精确列在报告的「权限盲区」章节中。
- **如何补全扫描**：如果希望一次性完整覆盖 Safari、照片库与微信等容器目录，可在「系统设置 -> 隐私与安全性 -> 完全磁盘访问权限（Full Disk Access）」中为您当前使用的终端 App 开启权限后重跑扫描。
