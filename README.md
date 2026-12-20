# CairnOS Browser Assistant（成蹊 AI 助手浏览器扩展）

[![Version](https://img.shields.io/badge/version-v3.6.23-blue.svg)](https://github.com/getcairnos/extension/releases)
[![Manifest](https://img.shields.io/badge/Chrome-Manifest%20V3-green.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)

> **[English](#english) | [中文说明](#中文说明)**

---

## 中文说明

连接局域网内的成蹊（CairnOS）AI 路由器，在 Chrome / Edge 浏览器中提供以下能力：

- **工具栏实时出口角标**：实时展示当前标签页的出口线路、国家/地区与一致性状态。
- **快捷分流与固定出口保护**：一键为当前域名配置分流规则或锁定固定出口，支持关联域名同进同出，每次修改均返回白盒变更回执并可一键撤回。
- **内置随身 AI 助手侧边栏**：支持流式对话（SSE）、多模态图片/视频关键帧上传（支持拖拽、Ctrl+V 粘贴与一键截取当前网页）、安全 Markdown 渲染与当前页面诊断建议。
- **自适应深浅色主题**：默认跟随操作系统明暗主题自动切换，亦可在设置页手动固定浅色或深色外观。
- **本地 AI 用量概览**：查看本机当日经路由器 AI 服务发出的请求数、费用与缓存命中率。
- **按需网页元素净化与常驻只读协同**：零内置第三方规则、按站点最小权限授权、所有受控动作均透明可查可撤回。

### 快速安装（Chrome / Edge）

1. 前往本仓库 [Releases](https://github.com/getcairnos/extension/releases) 页面，下载最新版本的 `cairn-browser-assistant-v*.zip` 压缩包。
2. 将压缩包解压到本地固定文件夹（请勿移动或删除该文件夹）。
3. 在 Chrome 地址栏打开 `chrome://extensions`（Microsoft Edge 打开 `edge://extensions`）。
4. 开启右上角 **「开发者模式」**。
5. 点击左上角 **「加载已解压的扩展程序」**，选择刚刚解压出的文件夹即可完成安装。
   - 扩展固定 ID 为 `njekkogjoepclckgldbhpmfijgnaabab`（由 `manifest.json` 内置公钥决定，用于与路由器建立安全跨域白名单）。

### 配对使用

#### 方式一：无码一键配对（推荐）
1. 点击浏览器工具栏中的「成蹊 AI 助手」图标（或打开侧边栏）。
2. 输入局域网路由器地址（留空则自动探测常见地址如 `192.168.101.1`），点击 **「发起配对」**。
3. 在浏览器弹出的权限提示中允许访问该路由器地址，随后在路由器管理后台弹出的设备审批提示中点击 **「批准」** 即可自动完成配对。

#### 方式二：配对码配对
1. 在成蹊路由器管理后台进入 **「设置 → 密码与升级 → 访问与安全 → 浏览器助手配对」**，点击 **「生成配对码」**（60 秒内单次有效）。
2. 点击扩展图标，填写路由器地址与配对码，点击 **「确认配对」** 即可完成。
   - 凭证仅保存在本机 `chrome.storage.local`，仅通过 `X-Ext-Token` 请求头发送，且严格绑定配对时的局域网设备 IP；可在路由器后台随时一键吊销。

### 权限与安全模型

- **安装零全站权限**：仅声明最小必需 API（`storage`、`tabs`、`sidePanel`、`scripting`、`contextMenus`、`activeTab`、`alarms`），不使用 `host_permissions`，所有主机访问均通过 `optional_host_permissions` 按需逐站申请。
- **设备级作用域**：本扩展仅可调整本机的域名分流规则（`scope=device`），全局策略仍由路由器管理员统一管控。

### 本地运行测试与校验

需要 Node.js 20+（零外部依赖）：

```bash
npm test
npm run ci:check
```

### 兼容性要求

- Chrome 116+ 或基于 Chromium 116+ 的现代浏览器（如 Microsoft Edge）。
- 需搭配局域网内运行的成蹊（CairnOS）AI 路由器使用。

---

## English

Official Manifest V3 browser extension for **CairnOS AI Router** (Chrome / Edge):

- **Real-time Egress Badge**: Displays the active egress line, region, and exit consistency status for the current tab.
- **Quick Domain Routing & Fixed-Exit Lock**: Configure per-domain routing or lock fixed egress lines with white-box change receipts and one-click undo.
- **Built-in AI Assistant Side Panel**: Streaming AI chat (SSE), multimodal image/video keyframe upload (drag-and-drop, Ctrl+V paste, and one-click tab screenshot), safe Markdown rendering, and contextual network diagnostics.
- **Adaptive Light/Dark Theme**: Follows OS appearance automatically with optional manual light/dark override.
- **Per-Device AI Usage Overview**: View today's local AI request count, cost, and prompt-cache hit rate from the router ledger.
- **Minimal-Privilege Security**: Zero `host_permissions` on install; router and site permissions are requested strictly on demand via `optional_host_permissions`.

### Installation (Chrome / Edge)

1. Download the latest `cairn-browser-assistant-v*.zip` from [Releases](https://github.com/getcairnos/extension/releases).
2. Extract the archive to a permanent local directory.
3. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
4. Click **Load unpacked** and select the extracted folder.
   - The extension pins its ID to `njekkogjoepclckgldbhpmfijgnaabab` via the public key in `manifest.json`.

### Pairing with CairnOS Router

1. Click the **Cairn AI Assistant** toolbar icon and enter your router LAN address (or leave blank for auto-discovery, e.g. `192.168.101.1`).
2. Approve the browser host permission prompt for your router address.
3. Either approve the **code-free pairing request** in the router WebUI, or generate a 60-second one-time pairing code under **Settings → Access & Security → Browser Assistant Pairing** and submit it in the extension.

### Running Tests & Checks

Requires Node.js 20+ (zero external dependencies):

```bash
npm test
npm run ci:check
```

### Requirements

- Chrome 116+ or Chromium 116+ browsers (e.g. Microsoft Edge).
- A CairnOS AI Router running on your LAN.
