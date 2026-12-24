import { AuthError, UpstreamError, keyHash } from './auth.mjs';
import { createBaseTools } from './base-tools.mjs';
import { createBatchWriteEngine } from './batch.mjs';

const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_PREAUTH_RATE_LIMIT_PER_MIN = 300;
const DEFAULT_GLOBAL_PREAUTH_RATE_LIMIT_PER_MIN = 1200;
const TOKEN_FORMAT_RE = /^[A-Za-z0-9_-]{16,256}$/;
const BEARER_HEADER_RE = /^\s*Bearer\s+(\S+)\s*$/i;
const VALID_NAMESPACES = new Set(['core', 'github', 'assistant', 'studio']);

const ROUTE_NAMESPACES = Object.freeze({
  all: new Set(['core', 'github', 'assistant', 'studio']),
  assistant: new Set(['core', 'github', 'assistant']),
  studio: new Set(['core', 'github', 'studio']),
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Fixed-window per-key rate limiter.
 */
export function createRateLimiter({
  limitPerMin = 120,
  windowMs = 60_000,
  now = Date.now,
  maxKeys = 5000,
} = {}) {
  if (!Number.isInteger(limitPerMin) || limitPerMin < 1) {
    throw new Error('createRateLimiter requires limitPerMin to be a positive integer.');
  }

  const buckets = new Map();

  function prune(currentTime) {
    for (const [key, entry] of buckets.entries()) {
      if (entry.resetAt <= currentTime) {
        buckets.delete(key);
      }
    }
    while (buckets.size >= maxKeys) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  }

  function check(key) {
    const currentTime = now();
    let entry = buckets.get(key);
    if (!entry || entry.resetAt <= currentTime) {
      if (buckets.size >= maxKeys) {
        prune(currentTime);
      }
      entry = { count: 0, resetAt: currentTime + windowMs };
      buckets.set(key, entry);
    }

    entry.count += 1;
    if (entry.count > limitPerMin) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - currentTime) / 1000));
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec,
        resetAt: entry.resetAt,
      };
    }

    return {
      allowed: true,
      remaining: Math.max(0, limitPerMin - entry.count),
      retryAfterSec: 0,
      resetAt: entry.resetAt,
    };
  }

  return {
    check,
    reset() {
      buckets.clear();
    },
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders,
  });
  res.end(body);
}

function isLoopbackAddress(addr) {
  if (typeof addr !== 'string' || !addr) return false;
  const normalized = addr.trim().toLowerCase();
  if (normalized === '127.0.0.1' || normalized === '::1' || normalized === '::ffff:127.0.0.1') {
    return true;
  }
  return normalized.startsWith('127.') || normalized.startsWith('::ffff:127.');
}

function extractClientIp(req, trustProxy) {
  const remoteAddr = req.socket?.remoteAddress || 'unknown';
  const allowProxyHeaders = trustProxy === 'any' || (trustProxy === true && isLoopbackAddress(remoteAddr));
  if (allowProxyHeaders) {
    const xff = req.headers?.['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const first = xff
        .split(',')
        .map((s) => s.trim())
        .find(Boolean);
      if (first) return first;
    }
    const realIp = req.headers?.['x-real-ip'];
    if (typeof realIp === 'string' && realIp.trim()) {
      return realIp.trim();
    }
  }
  return remoteAddr;
}

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return {
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error: err,
  };
}

function jsonRpcResult(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function safeDecodeSegment(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

/**
 * Parses incoming HTTP request URL into:
 * - healthz
 * - not_found
 * - mcp route ('all' | 'assistant' | 'studio') + extracted token (if any)
 */
function parseRequestTarget(req) {
  let url;
  try {
    url = new URL(req.url || '/', 'http://localhost');
  } catch {
    return { kind: 'not_found' };
  }

  const pathname = url.pathname;
  const queryToken = url.searchParams.get('token');

  if (pathname === '/healthz') {
    return { kind: 'healthz' };
  }

  if (pathname.startsWith('/.well-known/') || pathname === '/.well-known') {
    return { kind: 'not_found' };
  }

  const trimmed = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
  const parts = trimmed === '/' ? [] : trimmed.slice(1).split('/');

  // POST / or POST /?token=<token>
  if (parts.length === 0) {
    return { kind: 'mcp', route: 'all', pathToken: null, queryToken };
  }

  if (parts.length === 1) {
    const seg = safeDecodeSegment(parts[0]);
    if (seg === null) return { kind: 'not_found' };

    if (seg === 'assistant') {
      return { kind: 'mcp', route: 'assistant', pathToken: null, queryToken };
    }
    if (seg === 'studio') {
      return { kind: 'mcp', route: 'studio', pathToken: null, queryToken };
    }

    // Explicit non-MCP static files / dotfiles (e.g. /favicon.ico, /robots.txt, /.env)
    if (seg.includes('.') || seg.startsWith('.')) {
      return { kind: 'not_found' };
    }

    // For non-POST requests on a single segment that does not look like a token, treat as 404.
    if (req.method !== 'POST' && !TOKEN_FORMAT_RE.test(seg)) {
      return { kind: 'not_found' };
    }

    // POST /<token> (or GET /<token-like> -> 405)
    return { kind: 'mcp', route: 'all', pathToken: seg, queryToken };
  }

  if (parts.length === 2) {
    const [prefix, rawToken] = parts;
    const token = safeDecodeSegment(rawToken);
    if (token === null) return { kind: 'not_found' };

    if (prefix === 'assistant') {
      return { kind: 'mcp', route: 'assistant', pathToken: token, queryToken };
    }
    if (prefix === 'studio') {
      return { kind: 'mcp', route: 'studio', pathToken: token, queryToken };
    }
    return { kind: 'not_found' };
  }

  return { kind: 'not_found' };
}

function resolveRequestToken(req, target) {
  const rawAuth = req.headers?.authorization;
  const pathToken = typeof target.pathToken === 'string' && target.pathToken.length > 0 ? target.pathToken : null;
  const queryToken = typeof target.queryToken === 'string' && target.queryToken.length > 0 ? target.queryToken : null;

  if (rawAuth !== undefined) {
    if (typeof rawAuth !== 'string') {
      return {
        ok: false,
        error: 'invalid_token_format',
        message: '请求头 Authorization 格式无效，请使用 Bearer <token>。',
      };
    }
    const match = BEARER_HEADER_RE.exec(rawAuth);
    if (!match) {
      return {
        ok: false,
        error: 'invalid_token_format',
        message: '请求头 Authorization 格式无效，请使用 Bearer <token>。',
      };
    }
    const headerToken = match[1];
    if ((pathToken !== null && headerToken !== pathToken) || (queryToken !== null && headerToken !== queryToken)) {
      return {
        ok: false,
        error: 'conflicting_tokens',
        message: '请求头 Authorization 与 URL 中的 MCP 密钥不一致。',
      };
    }
    if (!TOKEN_FORMAT_RE.test(headerToken)) {
      return {
        ok: false,
        error: 'invalid_token_format',
        message: '未提供有效格式的 MCP 密钥。',
      };
    }
    return { ok: true, token: headerToken };
  }

  const urlToken = pathToken ?? queryToken;
  if (typeof urlToken !== 'string' || !TOKEN_FORMAT_RE.test(urlToken)) {
    return {
      ok: false,
      error: 'invalid_token_format',
      message: '未提供有效格式的 MCP 密钥。',
    };
  }
  return { ok: true, token: urlToken };
}

class PayloadTooLargeError extends Error {
  constructor() {
    super('Payload too large');
    this.name = 'PayloadTooLargeError';
  }
}

async function readBodyWithLimit(req, maxBytes) {
  const clHeader = req.headers?.['content-length'];
  if (clHeader !== undefined) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.resume();
      throw new PayloadTooLargeError();
    }
  }

  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      req.resume();
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks, total).toString('utf8');
}

function normalizePlugin(raw, idx) {
  if (!isPlainObject(raw)) {
    throw new Error(`Plugin at index ${idx} must be a PluginDescriptor object.`);
  }
  if (typeof raw.namespace !== 'string' || !VALID_NAMESPACES.has(raw.namespace)) {
    throw new Error(
      `Plugin at index ${idx} has invalid namespace "${String(raw.namespace)}". Expected one of: core, github, assistant, studio.`,
    );
  }

  const tools = Array.isArray(raw.tools) ? raw.tools : [];
  for (const tool of tools) {
    if (!tool || typeof tool.name !== 'string' || typeof tool.execute !== 'function' || typeof tool.toMcpTool !== 'function') {
      throw new Error(`Plugin "${raw.namespace}" contains an invalid tool definition (must be created via defineTool).`);
    }
  }

  let batchHandlers = [];
  if (Array.isArray(raw.batchHandlers)) {
    batchHandlers = raw.batchHandlers;
  } else if (isPlainObject(raw.batchHandlers)) {
    batchHandlers = [raw.batchHandlers];
  } else if (raw.batchHandlers !== undefined && raw.batchHandlers !== null) {
    throw new Error(`Plugin "${raw.namespace}" batchHandlers must be an object or array of objects.`);
  }

  if (raw.createContext !== undefined && typeof raw.createContext !== 'function') {
    throw new Error(`Plugin "${raw.namespace}" createContext must be a function when provided.`);
  }

  return {
    namespace: raw.namespace,
    instructions: typeof raw.instructions === 'string' ? raw.instructions.trim() : '',
    tools,
    batchHandlers,
    createContext: raw.createContext ?? null,
  };
}

function defaultLog(entry) {
  console.log(JSON.stringify(entry));
}

/**
 * Creates the Streamable HTTP MCP gateway request handler.
 * Returned value is both a Node `http.RequestListener` function and exposes `.handler`, `.handleRequest`, and `.getRouteConfig(route)`.
 */
export function createMcpGateway({
  resolver,
  plugins = [],
  includeBaseTools = true,
  rateLimiter,
  rateLimitPerMin = 120,
  preAuthRateLimiter,
  preAuthRateLimitPerMin = DEFAULT_PREAUTH_RATE_LIMIT_PER_MIN,
  globalPreAuthRateLimiter,
  globalPreAuthRateLimitPerMin = DEFAULT_GLOBAL_PREAUTH_RATE_LIMIT_PER_MIN,
  trustProxy = false,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  serverInfo = { name: 'visuhive-mcp', version: '0.1.0' },
  log = defaultLog,
  now = Date.now,
} = {}) {
  if (!resolver || typeof resolver.resolve !== 'function') {
    throw new Error('createMcpGateway requires a resolver with an async resolve(token) method.');
  }

  const effectiveRateLimiter = rateLimiter ?? createRateLimiter({ limitPerMin: rateLimitPerMin, now });
  const effectivePreAuthLimiter = preAuthRateLimiter !== undefined
    ? preAuthRateLimiter
    : (preAuthRateLimitPerMin === null || preAuthRateLimitPerMin === 0
      ? null
      : createRateLimiter({ limitPerMin: preAuthRateLimitPerMin, now }));
  const effectiveGlobalPreAuthLimiter = globalPreAuthRateLimiter !== undefined
    ? globalPreAuthRateLimiter
    : (globalPreAuthRateLimitPerMin === null || globalPreAuthRateLimitPerMin === 0
      ? null
      : createRateLimiter({ limitPerMin: globalPreAuthRateLimitPerMin, now }));

  const normalizedPlugins = [];
  if (includeBaseTools) {
    normalizedPlugins.push(
      normalizePlugin(
        {
          namespace: 'core',
          tools: createBaseTools({ serverInfo }),
        },
        -1,
      ),
    );
  }
  for (let i = 0; i < plugins.length; i += 1) {
    if (!plugins[i]) continue;
    normalizedPlugins.push(normalizePlugin(plugins[i], i));
  }

  // Pre-build route-specific plugin lists and batch engines so each route only exposes its own batch operations.
  const routeConfigs = {};
  for (const [routeName, allowedNamespaces] of Object.entries(ROUTE_NAMESPACES)) {
    const activePlugins = normalizedPlugins.filter((p) => allowedNamespaces.has(p.namespace));
    const activeNamespaces = [...new Set(activePlugins.map((p) => p.namespace))];
    const batchHandlers = activePlugins.flatMap((p) => p.batchHandlers);
    const batchEngine = createBatchWriteEngine({ handlers: batchHandlers });

    // Detect duplicate tool names on this route early.
    const seenToolNames = new Set();
    for (const plugin of activePlugins) {
      for (const tool of plugin.tools) {
        if (seenToolNames.has(tool.name)) {
          throw new Error(`Duplicate tool name "${tool.name}" on route "${routeName}".`);
        }
        seenToolNames.add(tool.name);
      }
    }
    if (batchHandlers.length > 0 && seenToolNames.has(batchEngine.tool.name)) {
      throw new Error(`Tool name "${batchEngine.tool.name}" conflicts with the built-in batch engine on route "${routeName}".`);
    }

    routeConfigs[routeName] = {
      route: routeName,
      activePlugins,
      activeNamespaces,
      batchEngine,
    };
  }

  function computeVisibleTools(routeConfig, ctx) {
    const visible = [];
    for (const plugin of routeConfig.activePlugins) {
      for (const tool of plugin.tools) {
        if (tool.isVisible(ctx) !== false) {
          visible.push(tool);
        }
      }
    }
    if (routeConfig.batchEngine.tool.isVisible(ctx) !== false) {
      visible.push(routeConfig.batchEngine.tool);
    }
    return visible;
  }

  function buildInstructions(routeConfig, ctx) {
    const parts = [];
    for (const plugin of routeConfig.activePlugins) {
      if (!plugin.instructions) continue;
      const hasVisibleTool = plugin.tools.some((t) => t.isVisible(ctx) !== false);
      const hasVisibleBatch = plugin.batchHandlers.some((h) => h.isVisible(ctx) !== false);
      if (hasVisibleTool || hasVisibleBatch) {
        parts.push(plugin.instructions);
      }
    }
    return parts.join('\n\n');
  }

  async function dispatchRpcMessage(msg, routeConfig, ctx, visibleTools, visibleByName, telemetry) {
    const hasId = isPlainObject(msg) && Object.prototype.hasOwnProperty.call(msg, 'id');
    const id = hasId ? msg.id : undefined;

    if (!isPlainObject(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || !msg.method) {
      return jsonRpcError(hasId ? id : null, -32600, 'Invalid Request');
    }

    telemetry.rpcMethods.push(msg.method);

    // Notifications (no id): handle silently with no response object.
    if (!hasId) {
      return null;
    }

    switch (msg.method) {
      case 'initialize': {
        const clientVersion = typeof msg.params?.protocolVersion === 'string' && msg.params.protocolVersion.trim()
          ? msg.params.protocolVersion.trim()
          : DEFAULT_PROTOCOL_VERSION;
        const instructions = buildInstructions(routeConfig, ctx);
        const result = {
          protocolVersion: clientVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: serverInfo.name,
            version: serverInfo.version,
          },
        };
        if (instructions) {
          result.instructions = instructions;
        }
        return jsonRpcResult(id, result);
      }

      case 'ping': {
        return jsonRpcResult(id, {});
      }

      case 'tools/list': {
        return jsonRpcResult(id, {
          tools: visibleTools.map((t) => t.toMcpTool()),
        });
      }

      case 'tools/call': {
        const params = msg.params;
        if (!isPlainObject(params) || typeof params.name !== 'string' || !params.name.trim()) {
          return jsonRpcError(id, -32602, 'Invalid params: 缺少工具名称 name。');
        }
        const toolName = params.name;
        const tool = visibleByName.get(toolName);
        if (!tool) {
          return jsonRpcError(id, -32602, `没有这个工具：${toolName}`);
        }
        try {
          const toolResult = await tool.execute(params.arguments ?? {}, ctx);
          if (toolResult?.isError) {
            telemetry.toolErrors += 1;
          }
          return jsonRpcResult(id, toolResult);
        } catch {
          telemetry.toolErrors += 1;
          telemetry.error = 'tool_internal_error';
          return jsonRpcError(id, -32603, '工具执行发生内部错误。');
        }
      }

      default:
        return jsonRpcError(id, -32601, `Method not found: ${msg.method}`);
    }
  }

  async function handleRequest(req, res) {
    const startMs = now();
    const target = parseRequestTarget(req);

    // Health check bypasses token auth and access log noise.
    if (target.kind === 'healthz') {
      if (req.method === 'GET') {
        sendJson(res, 200, { ok: true });
      } else {
        sendJson(res, 405, { error: 'method-not-allowed' }, { allow: 'GET' });
      }
      return;
    }

    let status = 500;
    let route = target.kind === 'mcp' ? target.route : null;
    let auth = null;
    const telemetry = {
      rpcMethods: [],
      toolErrors: 0,
      error: null,
    };

    try {
      if (target.kind === 'not_found') {
        status = 404;
        telemetry.error = 'not_found';
        sendJson(res, 404, { error: 'not-found' });
        return;
      }

      if (req.method !== 'POST') {
        status = 405;
        telemetry.error = 'method_not_allowed';
        sendJson(
          res,
          405,
          jsonRpcError(null, -32000, 'Method Not Allowed: use POST'),
          { allow: 'POST' },
        );
        return;
      }

      if (effectivePreAuthLimiter) {
        const clientIp = extractClientIp(req, trustProxy);
        const ipRl = effectivePreAuthLimiter.check(clientIp);
        if (!ipRl.allowed) {
          status = 429;
          telemetry.error = 'preauth_rate_limited';
          sendJson(
            res,
            429,
            jsonRpcError(null, -32029, '请求过于频繁，请稍后重试。'),
            { 'retry-after': String(ipRl.retryAfterSec) },
          );
          return;
        }
      }

      if (effectiveGlobalPreAuthLimiter) {
        const globalRl = effectiveGlobalPreAuthLimiter.check('global');
        if (!globalRl.allowed) {
          status = 429;
          telemetry.error = 'preauth_rate_limited';
          sendJson(
            res,
            429,
            jsonRpcError(null, -32029, '请求过于频繁，请稍后重试。'),
            { 'retry-after': String(globalRl.retryAfterSec) },
          );
          return;
        }
      }

      const tokenResult = resolveRequestToken(req, target);
      if (!tokenResult.ok) {
        status = 401;
        telemetry.error = tokenResult.error;
        sendJson(res, 401, jsonRpcError(null, -32001, tokenResult.message));
        return;
      }
      const token = tokenResult.token;

      const tokenDigest = keyHash(token);
      const rl = effectiveRateLimiter.check(tokenDigest);
      if (!rl.allowed) {
        status = 429;
        telemetry.error = 'rate_limited';
        sendJson(
          res,
          429,
          jsonRpcError(null, -32029, '请求过于频繁，请稍后重试。'),
          { 'retry-after': String(rl.retryAfterSec) },
        );
        return;
      }

      let rawBody;
      try {
        rawBody = await readBodyWithLimit(req, maxBodyBytes);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          status = 413;
          telemetry.error = 'payload_too_large';
          sendJson(res, 413, jsonRpcError(null, -32013, `请求体超过 ${maxBodyBytes} 字节限制。`));
          return;
        }
        status = 400;
        telemetry.error = 'body_read_error';
        sendJson(res, 400, jsonRpcError(null, -32700, '读取请求体失败。'));
        return;
      }

      try {
        auth = await resolver.resolve(token);
      } catch (err) {
        if (err instanceof AuthError || err?.isAuthError) {
          status = 401;
          telemetry.error = 'auth_failed';
          sendJson(res, 401, jsonRpcError(null, -32001, err.message || 'MCP 密钥无效、已过期或已撤销。'));
          return;
        }
        if (err instanceof UpstreamError || err?.isUpstreamError) {
          status = 502;
          telemetry.error = 'upstream_auth_error';
          sendJson(res, 502, jsonRpcError(null, -32002, err.message || '上游认证服务暂时不可用。'));
          return;
        }
        status = 500;
        telemetry.error = 'auth_internal_error';
        sendJson(res, 500, jsonRpcError(null, -32603, '鉴权内部错误。'));
        return;
      }

      let parsed;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        status = 400;
        telemetry.error = 'parse_error';
        sendJson(res, 400, jsonRpcError(null, -32700, 'Parse error: 无效的 JSON 请求体。'));
        return;
      }

      const isBatch = Array.isArray(parsed);
      if (isBatch && parsed.length === 0) {
        status = 400;
        telemetry.error = 'empty_batch';
        sendJson(res, 400, jsonRpcError(null, -32600, 'Invalid Request: 批量 JSON-RPC 数组不能为空。'));
        return;
      }
      if (!isBatch && !isPlainObject(parsed)) {
        status = 400;
        telemetry.error = 'invalid_request';
        sendJson(res, 400, jsonRpcError(null, -32600, 'Invalid Request: JSON-RPC 请求体必须是对象或非空数组。'));
        return;
      }

      const routeConfig = routeConfigs[route];
      const ctx = {
        route,
        auth,
        account: auth.account,
        activeNamespaces: routeConfig.activeNamespaces,
        serverInfo,
        log,
      };

      for (const plugin of routeConfig.activePlugins) {
        if (plugin.createContext) {
          const extra = await plugin.createContext(ctx);
          if (isPlainObject(extra)) {
            Object.assign(ctx, extra);
          }
        }
      }

      const visibleTools = computeVisibleTools(routeConfig, ctx);
      const visibleByName = new Map(visibleTools.map((t) => [t.name, t]));
      ctx.getVisibleTools = () => visibleTools;

      const messages = isBatch ? parsed : [parsed];
      const responses = [];
      for (const msg of messages) {
        const reply = await dispatchRpcMessage(msg, routeConfig, ctx, visibleTools, visibleByName, telemetry);
        if (reply !== null) {
          responses.push(reply);
        }
      }

      if (responses.length === 0) {
        status = 202;
        res.writeHead(202, {
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        res.end();
        return;
      }

      status = 200;
      sendJson(res, 200, isBatch ? responses : responses[0]);
    } catch {
      status = 500;
      telemetry.error = 'internal_error';
      if (!res.headersSent) {
        sendJson(res, 500, jsonRpcError(null, -32603, '网关内部错误。'));
      }
    } finally {
      // Sanitized single-line JSON log: NEVER logs raw token, URL query, request body, or tool args.
      log({
        t: new Date(startMs).toISOString(),
        method: req.method,
        route,
        status,
        ms: Math.max(0, now() - startMs),
        key: auth?.keyId ?? null,
        account: auth?.account?.id ?? null,
        rpc: telemetry.rpcMethods,
        toolErrors: telemetry.toolErrors,
        error: telemetry.error,
      });
    }
  }

  handleRequest.handler = handleRequest;
  handleRequest.handleRequest = handleRequest;
  handleRequest.getRouteConfig = (routeName) => routeConfigs[routeName] ?? null;

  return handleRequest;
}
