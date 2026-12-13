# 会话连接 MCP 教程（以 Google Gemini 为例）

本指南演示如何在云端 AI 会话客户端（以 **Google Gemini 网页版**为例）中关联 `visuhive-mcp` 统一网关，并在对话中按需调用工具。

---

## 一、准备 MCP 接入地址

根据你的会话场景选择对应的 HTTPS 接入路由（将 `https://mcp.example.com` 替换为你的实际网关域名，将 `mcpk_your_token_here` 替换为你在账号后台生成的 MCP 密钥）：

| 接入地址格式 | 激活的命名空间 | 适用场景 |
| --- | --- | --- |
| `https://mcp.example.com/mcpk_your_token_here` | `core`, `github`, `assistant`, `studio` | 全量接入：同时访问个人端记事本、Studio 协作空间与授权的 GitHub 仓库 |
| `https://mcp.example.com/assistant/mcpk_your_token_here` | `core`, `github`, `assistant` | 个人端视图：仅暴露 AI 记事本与授权的 GitHub 工具 |
| `https://mcp.example.com/studio/mcpk_your_token_here` | `core`, `github`, `studio` | 工作区视图：仅暴露 Studio 协作/文件浏览与授权的 GitHub 工具 |

> **安全提示**：MCP 密钥等同于该网关路由的访问凭据，请勿提交到代码仓库或在公开截图、日志中暴露。一旦泄露请立即在账号后台撤销并重新生成。

---

## 二、在 Gemini 中关联自定义 MCP 服务器

### 第 1 步：进入「关联应用」并点击「+ 自定义」

登录 Gemini 网页版，在左侧导航栏点击 **更多 → 自定义**（或直接打开「关联应用」标签页），点击右上角的 **`+ 自定义`**（创建自定义应用）：

![在 Gemini 关联应用页点击自定义](./images/gemini-1-connectors.png)

### 第 2 步：填入 MCP 服务器网址

在弹出的 **「连接到 MCP 服务器」** 对话框中，粘贴以 `https://` 开头的完整 MCP 接入地址，点击 **「下一步」**：

![填入 MCP 服务器网址](./images/gemini-2-enter-url.png)

随后勾选信任与风险确认复选框并点击 **「关联」**，Gemini 会自动拉取工具清单（`initialize` → `tools/list`）并默认将应用命名为 **`Visuhive Mcp`**（标识名 `@Visuhive Mcp`，也可自行改名），点击保存完成关联。

### 第 3 步（推荐）：将「只读」操作设为「始终允许」

`visuhive-mcp` 对所有查询工具强制标注了 `readOnlyHint: true, destructiveHint: false`，对写入与批量事务工具（如 `visuhive_batch_write`）标注了写入提示。因此 Gemini 会自动将工具拆分为 **「只读」** 与 **「写入/删除」** 两组：

1. 在「自定义应用」列表中点击刚关联的 **`Visuhive Mcp`** 进入详情页；
2. 在 **「可执行的操作」** 下，将 **「只读」** 右侧下拉菜单切换为 **「始终允许」**（查询时免除每次确认弹窗）；
3. 将 **「写入/删除」** 保持为 **「始终询问」**——跨文档、跨表格的多步修改会通过 `visuhive_batch_write` 合并为单次确认弹窗。

![将只读工具批量设置为始终允许](./images/gemini-3-permissions.png)

---

## 三、在对话中挂载并使用 MCP（关键注意事项）

在 Gemini 新建会话并调用自定义 MCP 时，请务必遵循以下三条规则：

1. **必须先 `@连接器名称` 才会加载工具**：在输入框中输入 `@`（例如 `@Visuhive`），从弹出的关联应用列表中点选 **`Visuhive Mcp`** 生成应用标签后再输入问题。若未 `@` 点名连接器，当前轮次不会挂载任何自定义 MCP 工具。
2. **模型推荐选择 `Carbon`**：在输入框右下角模式选择器中切换至 **`Carbon`** 模型（默认的轻量模式 `Hydrogen` 可能会直接拒答外部工具请求而不发起 `tools/call`）。
3. **保持在「对话」模式**：使用默认的 **「对话」** 模式发起提问（切勿切到「任务」模式，否则可能绕过自定义 MCP 转而检索云端硬盘）。

![在对话输入框中切换 Carbon 模型并通过 @ 挂载连接器](./images/gemini-4-chat-mention.png)

### 连通性自检提示词示例

挂载 `@Visuhive Mcp` 标签后，可发送以下只读提示词验证网关与各端插件是否正常响应：

```text
@Visuhive Mcp 请调用 visuhive_gateway_info 查看当前网关激活的命名空间与可见工具数量，只读查询即可。
```
