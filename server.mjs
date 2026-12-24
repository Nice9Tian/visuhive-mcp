import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  checkGithubAppPermissions,
  createAccountResolver,
  createCompositeResolver,
  createGithubPlugin,
  createMcpGateway,
  createStaticTokenResolver,
  readSecretFile,
} from './src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function parsePositiveInt(raw, fallback, label) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const parsed = Number.parseInt(String(raw), 10);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`Invalid ${label}: expected a positive integer.`);
  }
  return parsed;
}

function parseCsv(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

const LOOPBACK_IPV4_RE = /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

function isLoopbackHostname(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]' || LOOPBACK_IPV4_RE.test(h);
}

function readGithubAppPrivateKeyFile(filePath, { warn } = {}) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read GITHUB_APP_PRIVATE_KEY_FILE${err?.code ? ` (${err.code})` : ''}.`);
  }

  if (process.platform !== 'win32' && typeof warn === 'function') {
    try {
      const st = fs.statSync(filePath);
      if ((st.mode & 0o077) !== 0) {
        warn(
          `[visuhive-mcp] Security warning: GITHUB_APP_PRIVATE_KEY_FILE has permissive file mode 0${(st.mode & 0o777).toString(8).padStart(3, '0')}; expected 0600 or 0400.`,
        );
      }
    } catch {
      // Ignore stat errors after successful read.
    }
  }

  const pem = raw.trim();
  if (!pem || !pem.includes('PRIVATE KEY')) {
    throw new Error('GITHUB_APP_PRIVATE_KEY_FILE does not contain a valid PEM private key.');
  }
  return pem;
}

async function loadOptionalPlugin({ modulePath, exportName, env, warn }) {
  const resolved = path.isAbsolute(modulePath)
    ? modulePath
    : path.resolve(__dirname, modulePath);

  if (!fs.existsSync(resolved)) {
    return null;
  }

  const mod = await import(pathToFileURL(resolved).href);
  const factory = mod[exportName];
  if (typeof factory !== 'function') {
    warn(`Plugin module "${resolved}" does not export function "${exportName}"; skipping.`);
    return null;
  }

  const descriptor = await factory(env);
  if (!descriptor) {
    return null;
  }
  return descriptor;
}

/**
 * Builds the configured VisuHive MCP gateway and HTTP server.
 * Supports dependency injection (`resolver`, `plugins`, `fetchImpl`, `env`, `log`, `warn`)
 * for integration tests as well as direct CLI startup.
 */
export async function createApp({
  env = process.env,
  resolver,
  plugins,
  extraPlugins = [],
  includeBaseTools = true,
  loadDynamicPlugins = true,
  checkGithubApp = true,
  fetchImpl = fetch,
  rateLimiter,
  rateLimitPerMin,
  preAuthRateLimiter,
  preAuthRateLimitPerMin,
  globalPreAuthRateLimiter,
  globalPreAuthRateLimitPerMin,
  trustProxy,
  maxBodyBytes,
  serverInfo,
  log,
  warn = (msg) => console.warn(msg),
  now = Date.now,
} = {}) {
  const host = env.MCP_HOST || '127.0.0.1';
  const port = parsePositiveInt(env.MCP_PORT, 8862, 'MCP_PORT');
  const effectiveRateLimit = rateLimitPerMin ?? parsePositiveInt(
    env.MCP_RATE_LIMIT_PER_MIN,
    120,
    'MCP_RATE_LIMIT_PER_MIN',
  );
  const effectivePreAuthRateLimit = preAuthRateLimitPerMin !== undefined
    ? preAuthRateLimitPerMin
    : parsePositiveInt(env.MCP_PREAUTH_RATE_LIMIT_PER_MIN, 300, 'MCP_PREAUTH_RATE_LIMIT_PER_MIN');
  const effectiveGlobalPreAuthRateLimit = globalPreAuthRateLimitPerMin !== undefined
    ? globalPreAuthRateLimitPerMin
    : parsePositiveInt(env.MCP_GLOBAL_PREAUTH_RATE_LIMIT_PER_MIN, 1200, 'MCP_GLOBAL_PREAUTH_RATE_LIMIT_PER_MIN');
  const effectiveTrustProxy = trustProxy !== undefined
    ? trustProxy
    : /^(?:1|true)$/i.test(String(env.MCP_TRUST_PROXY ?? '').trim());

  // 1. Resolve authentication strategy (account service and/or local static token).
  let effectiveResolver = resolver ?? null;
  if (!effectiveResolver) {
    let accountResolver = null;
    let staticResolver = null;

    if (env.MCP_INTERNAL_SECRET_FILE) {
      const internalSecret = readSecretFile(env.MCP_INTERNAL_SECRET_FILE, {
        label: 'MCP_INTERNAL_SECRET_FILE',
        warn,
      });
      const accountOrigin = env.ACCOUNT_ORIGIN || 'http://127.0.0.1:8790';
      const parsedOrigin = new URL(accountOrigin);
      if (parsedOrigin.protocol === 'http:' && !isLoopbackHostname(parsedOrigin.hostname) && typeof warn === 'function') {
        warn(
          '[visuhive-mcp] Security warning: ACCOUNT_ORIGIN uses plaintext http:// on a non-loopback host; use https:// or a loopback address.',
        );
      }
      accountResolver = createAccountResolver({
        accountOrigin,
        internalSecret,
        fetchImpl,
        now,
      });
    }

    if (env.MCP_STATIC_TOKEN_FILE) {
      const staticToken = readSecretFile(env.MCP_STATIC_TOKEN_FILE, {
        label: 'MCP_STATIC_TOKEN_FILE',
        warn,
      });
      staticResolver = createStaticTokenResolver({
        staticToken,
        accountId: env.MCP_STATIC_ACCOUNT_ID || 'local_static',
        accountName: env.MCP_STATIC_ACCOUNT_NAME || 'Local Static Token',
      });
    }

    if (!accountResolver && !staticResolver) {
      throw new Error(
        'No authentication backend configured: set MCP_INTERNAL_SECRET_FILE and/or MCP_STATIC_TOKEN_FILE (or pass a resolver to createApp).',
      );
    }

    effectiveResolver = createCompositeResolver({ accountResolver, staticResolver });
  }

  // 2. Assemble plugins (explicit override or dynamic env-driven loading).
  const assembledPlugins = [];
  if (Array.isArray(plugins)) {
    assembledPlugins.push(...plugins);
  } else {
    // GitHub connector: supports per-account GitHub credentials resolved via accountResolver
    // (`ctx.auth.github`), plus optional static GITHUB_PAT_FILE + GITHUB_ALLOWED_ACCOUNTS fallback.
    let staticPat = '';
    let allowedAccounts = [];
    if (env.GITHUB_PAT_FILE) {
      allowedAccounts = parseCsv(env.GITHUB_ALLOWED_ACCOUNTS);
      if (allowedAccounts.length === 0) {
        warn(
          '[visuhive-mcp] GITHUB_PAT_FILE is configured but GITHUB_ALLOWED_ACCOUNTS is empty; ignoring static PAT file.',
        );
      } else {
        staticPat = readSecretFile(env.GITHUB_PAT_FILE, { label: 'GITHUB_PAT_FILE', warn });
      }
    }
    const allowedRepos = parseCsv(env.GITHUB_ALLOWED_REPOS);
    if (staticPat || env.MCP_INTERNAL_SECRET_FILE) {
      assembledPlugins.push(
        createGithubPlugin({
          pat: staticPat || undefined,
          allowedAccounts,
          allowedRepos,
          apiBase: env.GITHUB_API_BASE || undefined,
          fetchImpl,
          warn,
        }),
      );
    }

    if (loadDynamicPlugins) {
      const assistantModule = env.ASSISTANT_PLUGIN_MODULE || './plugins/assistant/index.mjs';
      const assistantPlugin = await loadOptionalPlugin({
        modulePath: assistantModule,
        exportName: 'createAssistantPlugin',
        env,
        warn,
      });
      if (assistantPlugin) {
        assembledPlugins.push(assistantPlugin);
      }

      const studioModule = env.STUDIO_PLUGIN_MODULE || './plugins/studio/index.mjs';
      const studioPlugin = await loadOptionalPlugin({
        modulePath: studioModule,
        exportName: 'createStudioPlugin',
        env,
        warn,
      });
      if (studioPlugin) {
        assembledPlugins.push(studioPlugin);
      }
    }
  }

  if (Array.isArray(extraPlugins) && extraPlugins.length > 0) {
    assembledPlugins.push(...extraPlugins);
  }

  const gateway = createMcpGateway({
    resolver: effectiveResolver,
    plugins: assembledPlugins,
    includeBaseTools,
    rateLimiter,
    rateLimitPerMin: effectiveRateLimit,
    preAuthRateLimiter,
    preAuthRateLimitPerMin: effectivePreAuthRateLimit,
    globalPreAuthRateLimiter,
    globalPreAuthRateLimitPerMin: effectiveGlobalPreAuthRateLimit,
    trustProxy: effectiveTrustProxy,
    maxBodyBytes,
    serverInfo,
    log,
    now,
  });

  const server = http.createServer(gateway);
  server.keepAliveTimeout = parsePositiveInt(env.MCP_KEEP_ALIVE_TIMEOUT_MS, 5_000, 'MCP_KEEP_ALIVE_TIMEOUT_MS');
  server.headersTimeout = parsePositiveInt(
    env.MCP_HEADERS_TIMEOUT_MS,
    Math.max(15_000, server.keepAliveTimeout + 1_000),
    'MCP_HEADERS_TIMEOUT_MS',
  );
  if (server.headersTimeout <= server.keepAliveTimeout) {
    server.headersTimeout = server.keepAliveTimeout + 1_000;
  }
  server.requestTimeout = parsePositiveInt(env.MCP_REQUEST_TIMEOUT_MS, 60_000, 'MCP_REQUEST_TIMEOUT_MS');

  const githubAppIssuer = String(env.GITHUB_APP_CLIENT_ID || env.GITHUB_APP_ID || '').trim();
  const githubAppPrivateKeyFile = String(env.GITHUB_APP_PRIVATE_KEY_FILE || '').trim();
  const effectiveLog = typeof log === 'function' ? log : (entry) => console.log(JSON.stringify(entry));
  let githubAppChecked = false;

  async function runGithubAppPermissionCheck() {
    if (checkGithubApp === false || !githubAppIssuer || !githubAppPrivateKeyFile) {
      return null;
    }

    let privateKeyPem;
    try {
      privateKeyPem = readGithubAppPrivateKeyFile(githubAppPrivateKeyFile, { warn });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err ?? 'Unknown error');
      if (typeof warn === 'function') {
        warn(
          JSON.stringify({
            t: new Date(now()).toISOString(),
            level: 'warn',
            event: 'github_app_check_failed',
            status: null,
            message,
          }),
        );
      }
      return {
        ok: false,
        reason: 'request_failed',
        status: null,
        message,
      };
    }

    return checkGithubAppPermissions({
      appIssuer: githubAppIssuer,
      privateKeyPem,
      apiBase: env.GITHUB_API_BASE || undefined,
      fetchImpl,
      now,
      warn,
      log: effectiveLog,
    });
  }

  async function start({ host: listenHost = host, port: listenPort = port } = {}) {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(listenPort, listenHost, () => {
        server.off('error', reject);
        resolve();
      });
    });
    let githubAppCheck = null;
    if (!githubAppChecked) {
      githubAppChecked = true;
      githubAppCheck = await runGithubAppPermissionCheck();
    }
    const addr = server.address();
    const actualHost = typeof addr === 'object' && addr ? addr.address : listenHost;
    const actualPort = typeof addr === 'object' && addr ? addr.port : listenPort;
    return {
      host: actualHost,
      port: actualPort,
      url: `http://${actualHost}:${actualPort}`,
      ...(githubAppCheck ? { githubAppCheck } : {}),
    };
  }

  async function close() {
    if (!server.listening) return;
    await new Promise((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }

  return {
    gateway,
    server,
    resolver: effectiveResolver,
    plugins: assembledPlugins,
    start,
    close,
  };
}

const isDirectExecution = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectExecution) {
  const app = await createApp();
  const info = await app.start();
  console.log(
    JSON.stringify({
      t: new Date().toISOString(),
      event: 'listening',
      host: info.host,
      port: info.port,
      plugins: app.plugins.map((p) => p.namespace),
    }),
  );

  const shutdown = async (signal) => {
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'shutdown', signal }));
    try {
      await app.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}
