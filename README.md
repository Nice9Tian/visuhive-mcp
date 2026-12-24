# visuhive-mcp

VisuHive unified MCP gateway, shared SDK contracts, two-phase atomic batch write engine (`visuhive_batch_write`), and GitHub REST connector.

- **Runtime**: Node.js `>= 24` (ESM)
- **Dependencies**: Zero third-party dependencies (pure Node.js built-ins)
- **Transport**: Streamable HTTP (JSON-RPC 2.0 single & batch requests)

---

## Architecture

```text
visuhive-mcp/
├── package.json              # Exports "." (SDK/gateway) and "./github" (GitHub connector)
├── server.mjs                # Unified gateway entrypoint (createApp() + CLI startup + optional dynamic plugin loading)
├── docs/
│   ├── gemini-mcp-guide.md   # Step-by-step illustrated tutorial for connecting sessions (Google Gemini example)
│   └── images/               # Redacted UI screenshots for the connection tutorial
├── src/
│   ├── index.mjs             # Frozen public SDK exports
│   ├── schema.mjs            # defineTool(), annotation normalization, Gemini-safe schema checks, runtime validation
│   ├── auth.mjs              # Account resolver (mcpk_...), timing-safe static token resolver (sec_...), composite resolver
│   ├── gateway.mjs           # Streamable HTTP router, rate limiting, sanitized JSON access logs
│   ├── batch.mjs             # visuhive_batch_write shared two-phase (prepare -> commit) engine
│   ├── base-tools.mjs        # Shared core read-only tools (visuhive_gateway_info)
│   └── connectors/
│       └── github.mjs        # GitHub REST API connector (8 read + 2 write tools, strict allowlists)
└── test/
    ├── gateway.test.mjs
    ├── batch.test.mjs
    └── github.test.mjs
```

Client repositories mount into `visuhive-mcp` via one-way plugin imports (`import { defineTool, ToolError } from 'visuhive-mcp'`) without reverse-coupling client code into this repository.

---

## URL Routing & Namespace Isolation

All MCP endpoints accept `POST` with JSON-RPC 2.0 payloads (trailing `/` optional).

**Recommended authentication (CLI / bridge / HTTP clients)**: pass the token in the HTTP header `Authorization: Bearer <token>` on clean tokenless endpoints (`POST /`, `POST /assistant`, `POST /studio`).

**Backward-compatible fallback (web connectors without custom header support)**: pass the token in the URL path (`/<token>`, `/assistant/<token>`, `/studio/<token>`) or query string (`?token=<token>`).

| Endpoint | Route | Active Namespaces |
| --- | --- | --- |
| `POST /` (`Authorization: Bearer <token>`), `POST /<token>`, or `POST /?token=<token>` | `all` | `core`, `github`, `assistant`, `studio` |
| `POST /assistant` (`Authorization: Bearer <token>`), `POST /assistant/<token>`, or `POST /assistant?token=<token>` | `assistant` | `core`, `github`, `assistant` |
| `POST /studio` (`Authorization: Bearer <token>`), `POST /studio/<token>`, or `POST /studio?token=<token>` | `studio` | `core`, `github`, `studio` |
| `GET /healthz` | health check | Returns `200 {"ok":true}` without token |

- **Credential precedence & conflict rules**:
  - When an `Authorization` header is present, it must use strict `Bearer <token>` syntax (case-insensitive scheme, single token). Malformed `Authorization` headers immediately return `401` and never silently fall back to URL tokens.
  - If both `Authorization: Bearer <token>` and a URL path/`?token=` credential are provided, they must match; mismatches return `401`.
- **Reverse-proxy hygiene**: when clients use URL path or `?token=` fallbacks behind a reverse proxy (e.g., nginx or Caddy), disable access logging on the MCP location (`access_log off;`) or strip/redact the request URI token so credentials are never written to proxy logs.
- Unknown paths (including `/.well-known/oauth-protected-resource`) return `404 {"error":"not-found"}`.
- Non-`POST` requests on known MCP routes return `405` with `Allow: POST`.
- Access logs emit single-line JSON without raw tokens, `Authorization` headers, query strings, request bodies, or tool arguments.

---

## Connecting AI Sessions (Google Gemini Tutorial)

For a full step-by-step illustrated walkthrough on connecting an AI chat session to this gateway (using **Google Gemini** custom MCP connectors as an example), see **[docs/gemini-mcp-guide.md](./docs/gemini-mcp-guide.md)**:

1. **Add Custom Connector**: Open Gemini **Customize → Connected Apps** (`关联应用`), click **`+ 自定义`**, and paste your `https://<gateway-host>/<token>` (or `/assistant/<token>` / `/studio/<token>`) endpoint URL.
2. **Configure Tool Permissions**: Because all read tools emit `readOnlyHint: true, destructiveHint: false`, Gemini separates **Read-only (`只读`)** tools from **Write/Delete (`写入/删除`)** tools (`visuhive_batch_write`, issue creation, collab posting). Set **Read-only** to **Always allow (`始终允许`)** and keep **Write/Delete** on **Always ask (`始终询问`)**.
3. **Mount in Chat with `@` + `Carbon` Model**: Start a chat in **Conversation (`对话`)** mode, select the **`Carbon`** model, and explicitly mention **`@Visuhive Mcp`** via the `@` menu so Gemini loads the connector tools for that session.

---

## Tool Definition & Annotation Rules

Use `defineTool(spec)` from `visuhive-mcp` to declare tools:

```js
import { defineTool, ToolError } from 'visuhive-mcp';

const exampleTool = defineTool({
  name: 'example_read_item',
  title: 'Example Read Item',
  description: 'Reads an item by ID.',
  mode: 'read', // 'read' | 'write-additive' | 'write-destructive'
  inputSchema: {
    type: 'object',
    required: ['id'],
    properties: {
      id: { type: 'string', description: 'Target item ID' },
    },
  },
  isVisible: (ctx) => Boolean(ctx.account?.id),
  async handler(args, ctx) {
    if (!args.id.trim()) {
      throw new ToolError('Item ID must not be empty.');
    }
    return `Loaded ${args.id}`;
  },
});
```

### Mandatory Annotation Invariants

| `mode` | Forced `readOnlyHint` | Forced `destructiveHint` | Default `idempotentHint` | Default `openWorldHint` |
| --- | --- | --- | --- | --- |
| `read` | `true` (cannot override) | `false` (cannot override) | `true` | `false` |
| `write-additive` | `false` (cannot override) | `false` (cannot override) | `false` | `false` |
| `write-destructive` | `false` (cannot override) | `true` (cannot override) | `false` | `false` |

### Gemini / ChatGPT Schema Compatibility

- Top-level `inputSchema` must have `type: "object"`.
- Combinators `oneOf`, `anyOf`, and `allOf` are rejected at tool definition time across the entire schema tree.

---

## Client Plugin Mounting Contract

Plugins loaded dynamically by `server.mjs` (via `ASSISTANT_PLUGIN_MODULE` / `STUDIO_PLUGIN_MODULE`) or passed into `createMcpGateway({ plugins })` implement `PluginDescriptor`:

```js
{
  namespace: 'assistant', // 'core' | 'github' | 'assistant' | 'studio'
  instructions: 'Optional client instructions included in initialize when visible.',
  tools: [/* defineTool(...) instances */],
  batchHandlers: [
    {
      target: 'notebook',
      ops: ['doc_create', 'doc_patch'],
      opProperties: { /* optional flat JSON Schema properties (no oneOf/anyOf/allOf) */ },
      description: 'Notebook batch operations',
      isVisible: (ctx) => true,
      async prepare(entries, ctx) {
        // Phase 1: snapshot & validate in memory, zero disk/API writes.
        // Throw ToolError on any failure to abort the entire batch.
        return { entries };
      },
      async commit(prepared, ctx) {
        // Phase 2: persist validated changes and return per-index summaries.
        return prepared.entries.map((e) => ({ index: e.index, summary: 'committed' }));
      },
    },
  ],
  createContext: (ctx) => ({ /* optional per-request context fields */ }),
}
```

`visuhive_batch_write` is automatically registered per route when at least one `batchHandler` is visible to the current request context, and hidden automatically otherwise.

---

## GitHub Connector Security Model

`createGithubPlugin` exposes 8 read-only tools (`github_list_repos`, `github_repo_tree`, `github_read_file`, `github_search_code`, `github_list_commits`, `github_get_commit`, `github_list_issues`, `github_get_issue`) and 2 write tools (`github_create_issue`, `github_update_issue`).

- **Account allowlist (mandatory)**: `GITHUB_ALLOWED_ACCOUNTS` must be non-empty. If `GITHUB_PAT_FILE` is set without `GITHUB_ALLOWED_ACCOUNTS`, the connector refuses to activate. Any account outside the allowlist sees zero `github_*` tools in `tools/list` and receives JSON-RPC `-32602` on `tools/call`.
- **Repository allowlist (optional)**: `GITHUB_ALLOWED_REPOS` accepts comma-separated patterns (`owner/repo` or `owner/*`, case-insensitive) enforced across listing, search, and per-repo operations.
- **Read safety**: `github_repo_tree` filters dependency/build directories (`node_modules`, `.git`, `dist`, `build`, `target`, `__pycache__`, `.venv`, `venv`, `.next`, `coverage`). `github_read_file` rejects binaries and directories, adds 1-based line numbers, and caps output at 64 KB on line boundaries.

---

## Configuration (Environment Variables)

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_HOST` | `127.0.0.1` | Listen host |
| `MCP_PORT` | `8862` | Listen port |
| `MCP_RATE_LIMIT_PER_MIN` | `120` | Per-token-hash requests per minute |
| `MCP_PREAUTH_RATE_LIMIT_PER_MIN` | `300` | Pre-auth per-client-IP requests per minute (checked before token hashing/resolution) |
| `MCP_GLOBAL_PREAUTH_RATE_LIMIT_PER_MIN` | `1200` | Global pre-auth requests per minute across all clients |
| `MCP_TRUST_PROXY` | `false` | Set to `1` or `true` to honor `X-Forwarded-For` / `X-Real-IP` only from loopback reverse proxies |
| `MCP_KEEP_ALIVE_TIMEOUT_MS` | `5000` | HTTP server keep-alive timeout in milliseconds |
| `MCP_HEADERS_TIMEOUT_MS` | `15000` | HTTP server headers timeout in milliseconds (at least `keepAliveTimeout + 1000`) |
| `MCP_REQUEST_TIMEOUT_MS` | `60000` | HTTP server request timeout in milliseconds |
| `ACCOUNT_ORIGIN` | `http://127.0.0.1:8790` | Internal VisuHive account service origin |
| `MCP_INTERNAL_SECRET_FILE` | *(unset)* | Path to shared internal secret file (min 16 ASCII bytes) |
| `MCP_STATIC_TOKEN_FILE` | *(unset)* | Path to local static token file (`sec_...`, min 16 ASCII bytes) |
| `GITHUB_PAT_FILE` | *(unset)* | Path to GitHub PAT file (requires `GITHUB_ALLOWED_ACCOUNTS`) |
| `GITHUB_ALLOWED_ACCOUNTS` | *(unset)* | Comma-separated account IDs allowed to use GitHub tools (e.g. `acc_owner_example`) |
| `GITHUB_ALLOWED_REPOS` | *(unset)* | Optional comma-separated repo patterns (e.g. `example-org/*,example-user/demo`) |
| `GITHUB_APP_CLIENT_ID` | *(unset)* | Optional GitHub App Client ID (or fallback `GITHUB_APP_ID`) for startup permission self-check (`GET /app`); requires `GITHUB_APP_PRIVATE_KEY_FILE` |
| `GITHUB_APP_PRIVATE_KEY_FILE` | *(unset)* | Optional path to GitHub App RSA private key PEM file used with `GITHUB_APP_CLIENT_ID` to verify `Contents: Read-only` and `Issues: Read and write` at startup (non-blocking) |
| `ASSISTANT_PLUGIN_MODULE` | `./plugins/assistant/index.mjs` | Optional assistant plugin module path (`createAssistantPlugin(env)`) |
| `STUDIO_PLUGIN_MODULE` | `./plugins/studio/index.mjs` | Optional studio plugin module path (`createStudioPlugin(env)`) |

At least one authentication backend (`MCP_INTERNAL_SECRET_FILE` or `MCP_STATIC_TOKEN_FILE`) must be configured when running `server.mjs`.

---

## Development & Testing

```bash
npm test
npm start
```
