import crypto from 'node:crypto';

import { ToolError, defineTool } from '../schema.mjs';

const DEFAULT_API_BASE = 'https://api.github.com';
const DEFAULT_MAX_BYTES = 65536; // 64 KiB
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_APP_CHECK_TIMEOUT_MS = 8_000;
const REPO_SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;
const SEARCH_SCOPE_QUALIFIER_RE = /(?:^|[\s(+!"'])[-+]?(?:repo|org|user)\s*:/i;
const SEARCH_INVALID_PATH_RE = /[\s\x00-\x1f\x7f"]/;

const IGNORED_TREE_SEGMENTS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  '.next',
  'coverage',
]);

function normalizeList(input) {
  if (!input) return [];
  if (input instanceof Set) {
    return [...input].map((s) => String(s).trim()).filter(Boolean);
  }
  if (Array.isArray(input)) {
    return input.map((s) => String(s).trim()).filter(Boolean);
  }
  if (typeof input === 'string') {
    return input
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function compileRepoPatterns(allowedRepos) {
  if (allowedRepos === undefined || allowedRepos === null) {
    return [];
  }
  let rawList;
  if (allowedRepos instanceof Set || Array.isArray(allowedRepos)) {
    rawList = [];
    for (const item of allowedRepos) {
      if (typeof item !== 'string' || !item.trim()) {
        throw new Error('Invalid allowedRepos entry: expected non-empty string.');
      }
      rawList.push(item.trim());
    }
  } else if (typeof allowedRepos === 'string') {
    rawList = allowedRepos
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  } else {
    throw new Error('Invalid allowedRepos: expected array, Set, or comma-separated string.');
  }

  const patterns = [];
  for (const raw of rawList) {
    const lower = raw.toLowerCase();
    const slashIdx = lower.indexOf('/');
    if (slashIdx <= 0 || slashIdx === lower.length - 1 || lower.indexOf('/', slashIdx + 1) !== -1) {
      throw new Error(`Invalid allowedRepos pattern "${raw}". Expected "owner/repo" or "owner/*".`);
    }
    patterns.push({
      raw,
      owner: lower.slice(0, slashIdx),
      repo: lower.slice(slashIdx + 1),
    });
  }
  return patterns;
}

function matchesRepoPatterns(patterns, fullName) {
  if (patterns.length === 0) return true;
  if (typeof fullName !== 'string') return false;
  const lower = fullName.toLowerCase();
  const slashIdx = lower.indexOf('/');
  if (slashIdx <= 0 || slashIdx === lower.length - 1) return false;
  const owner = lower.slice(0, slashIdx);
  const repo = lower.slice(slashIdx + 1);
  return patterns.some(
    (p) => (p.owner === '*' || p.owner === owner) && (p.repo === '*' || p.repo === repo),
  );
}

function matchesOwnerPatterns(patterns, owner) {
  if (patterns.length === 0) return true;
  const lowerOwner = String(owner ?? '').toLowerCase();
  return patterns.some((p) => p.owner === '*' || p.owner === lowerOwner);
}

function assertSafeSegment(value, field) {
  if (typeof value !== 'string' || !value.trim() || !REPO_SEGMENT_RE.test(value) || value === '.' || value === '..') {
    throw new ToolError(`参数 ${field} 格式无效。`, {
      code: 'GITHUB_INVALID_PARAM',
      details: { field },
    });
  }
}

function encodeRepoPath(filePath) {
  const cleaned = String(filePath ?? '').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!cleaned) {
    throw new ToolError('文件路径不能为空。', { code: 'GITHUB_INVALID_PATH' });
  }
  const segments = cleaned.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new ToolError(`非法的文件路径："${filePath}"。`, { code: 'GITHUB_INVALID_PATH' });
  }
  return {
    cleaned,
    encoded: segments.map((s) => encodeURIComponent(s)).join('/'),
  };
}

function truncateUtf8(str, maxBytes) {
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) {
    return { text: str, truncated: false };
  }
  if (maxBytes <= 0) {
    return { text: '', truncated: true };
  }
  const buf = Buffer.from(str, 'utf8');
  let end = maxBytes;
  // Walk back past UTF-8 continuation bytes (10xxxxxx) so we never split a multibyte char.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return {
    text: buf.subarray(0, end).toString('utf8'),
    truncated: true,
  };
}

function hasIgnoredSegment(entryPath) {
  const parts = String(entryPath ?? '').split('/');
  return parts.some((seg) => IGNORED_TREE_SEGMENTS.has(seg));
}

function formatLineNumber(num, width) {
  return `${String(num).padStart(width, ' ')} | `;
}

function sanitizeAppCheckError(err) {
  const raw = err instanceof Error ? err.message : String(err ?? 'Unknown error');
  if (/BEGIN[\s\w-]*PRIVATE KEY/i.test(raw) || /Bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/i.test(raw)) {
    return 'GitHub App credential error (details redacted).';
  }
  return raw.slice(0, 300);
}

/**
 * Checks a GitHub App's configured repository permissions via `GET /app` using a
 * self-signed RS256 JWT (pure `node:crypto`). Never throws: network, timeout,
 * credential, or non-200 errors emit a structured warning and return
 * `{ ok: false, reason: 'request_failed', ... }` so gateway startup is never blocked.
 */
export async function checkGithubAppPermissions({
  appIssuer,
  privateKeyPem,
  apiBase = DEFAULT_API_BASE,
  fetchImpl = fetch,
  timeoutMs = DEFAULT_APP_CHECK_TIMEOUT_MS,
  now = Date.now,
  warn = (msg) => console.warn(msg),
  log,
} = {}) {
  const emitWarn = (payload) => {
    if (typeof warn === 'function') {
      warn(JSON.stringify(payload));
    }
  };
  const timestamp = () => new Date(now()).toISOString();

  try {
    const issuer = typeof appIssuer === 'string' || typeof appIssuer === 'number'
      ? String(appIssuer).trim()
      : '';
    if (!issuer) {
      const message = 'Missing GitHub App issuer (appIssuer).';
      emitWarn({
        t: timestamp(),
        level: 'warn',
        event: 'github_app_check_failed',
        status: null,
        message,
      });
      return { ok: false, reason: 'request_failed', status: null, message };
    }

    const pem = typeof privateKeyPem === 'string' ? privateKeyPem.trim() : '';
    if (!pem || !pem.includes('PRIVATE KEY')) {
      const message = 'Invalid GitHub App private key PEM.';
      emitWarn({
        t: timestamp(),
        level: 'warn',
        event: 'github_app_check_failed',
        status: null,
        message,
      });
      return { ok: false, reason: 'request_failed', status: null, message };
    }

    const nowSec = Math.floor(now() / 1000);
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
    const payloadB64 = Buffer.from(
      JSON.stringify({
        iat: nowSec - 30,
        exp: nowSec + 120,
        iss: issuer,
      }),
      'utf8',
    ).toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const signatureB64 = crypto
      .sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), pem)
      .toString('base64url');
    const jwt = `${signingInput}.${signatureB64}`;

    const baseUrl = String(apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
    const url = `${baseUrl}/app`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'GET',
        headers: {
          authorization: `Bearer ${jwt}`,
          accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28',
          'user-agent': 'visuhive-mcp/0.1.0',
        },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    const text = await res.text();
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }

    if (!res.ok) {
      const message = typeof json?.message === 'string' && json.message.trim()
        ? json.message.trim()
        : `HTTP ${res.status}`;
      emitWarn({
        t: timestamp(),
        level: 'warn',
        event: 'github_app_check_failed',
        status: res.status,
        message,
      });
      return {
        ok: false,
        reason: 'request_failed',
        status: res.status,
        message,
      };
    }

    if (!json || typeof json !== 'object' || Array.isArray(json)) {
      const message = 'Invalid JSON payload returned from GitHub /app endpoint.';
      emitWarn({
        t: timestamp(),
        level: 'warn',
        event: 'github_app_check_failed',
        status: res.status,
        message,
      });
      return {
        ok: false,
        reason: 'request_failed',
        status: res.status,
        message,
      };
    }

    const appSlug = typeof json.slug === 'string' ? json.slug : null;
    const appId = json.id ?? null;
    const permissions = json.permissions && typeof json.permissions === 'object' && !Array.isArray(json.permissions)
      ? json.permissions
      : {};

    const missing = [];
    if (permissions.contents !== 'read' && permissions.contents !== 'write') {
      missing.push('contents:read');
    }
    if (permissions.issues !== 'write') {
      missing.push('issues:write');
    }

    if (missing.length > 0) {
      emitWarn({
        t: timestamp(),
        level: 'warn',
        event: 'github_app_permission_warning',
        appSlug,
        appId,
        missing,
        permissions,
      });
      return {
        ok: false,
        reason: 'missing_permissions',
        appSlug,
        appId,
        permissions,
        missing,
      };
    }

    if (typeof log === 'function') {
      log({
        t: timestamp(),
        event: 'github_app_permission_ok',
        appSlug,
        appId,
      });
    }

    return {
      ok: true,
      appSlug,
      appId,
      permissions,
      missing: [],
    };
  } catch (err) {
    const message = sanitizeAppCheckError(err);
    emitWarn({
      t: timestamp(),
      level: 'warn',
      event: 'github_app_check_failed',
      status: null,
      message,
    });
    return {
      ok: false,
      reason: 'request_failed',
      status: null,
      message,
    };
  }
}

/**
 * Creates the GitHub REST API connector plugin (`namespace: 'github'`) with 8 read tools
 * and 2 write tools, strictly gated by an account allowlist and optional repo allowlist.
 */
export function createGithubPlugin({
  pat,
  allowedAccounts,
  allowedRepos,
  apiBase = DEFAULT_API_BASE,
  fetchImpl = fetch,
  maxReadBytes = DEFAULT_MAX_BYTES,
  maxPatchBytes = DEFAULT_MAX_BYTES,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  warn = (msg) => console.warn(msg),
} = {}) {
  const normalizedPat = typeof pat === 'string' ? pat.trim() : '';
  const allowedAccountSet = new Set(normalizeList(allowedAccounts));
  const repoPatterns = compileRepoPatterns(allowedRepos);
  const baseUrl = String(apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  const effectiveMaxReadBytes = Math.min(Math.max(1024, maxReadBytes), DEFAULT_MAX_BYTES);
  const effectiveMaxPatchBytes = Math.min(Math.max(1024, maxPatchBytes), DEFAULT_MAX_BYTES);

  function resolveGithubAuth(ctx, { checkOnly = false } = {}) {
    const dyn = ctx?.auth?.github;
    const dynToken = typeof dyn?.token === 'string' ? dyn.token.trim() : '';
    if (dynToken) {
      let dynPatterns = [];
      if (!checkOnly) {
        try {
          dynPatterns = compileRepoPatterns(dyn?.allowedRepos);
        } catch {
          throw new ToolError('当前账号的 GitHub 仓库白名单配置格式无效，已拒绝访问。', {
            code: 'GITHUB_INVALID_ALLOWLIST',
          });
        }
      }
      return {
        kind: typeof dyn?.kind === 'string' ? dyn.kind : (dynToken.startsWith('ghu_') ? 'oauth' : 'pat'),
        token: dynToken,
        userPatterns: dynPatterns,
      };
    }
    if (!normalizedPat || allowedAccountSet.size === 0) return null;
    const accountId = ctx?.auth?.account?.id ?? ctx?.account?.id;
    if (typeof accountId === 'string' && allowedAccountSet.has(accountId)) {
      return {
        kind: normalizedPat.startsWith('ghu_') ? 'oauth' : 'pat',
        token: normalizedPat,
        userPatterns: [],
      };
    }
    return null;
  }

  function isVisible(ctx) {
    return Boolean(resolveGithubAuth(ctx, { checkOnly: true }));
  }

  function isRepoAllowed(fullName, cred) {
    if (!matchesRepoPatterns(repoPatterns, fullName)) return false;
    if (cred?.userPatterns?.length > 0 && !matchesRepoPatterns(cred.userPatterns, fullName)) return false;
    return true;
  }

  function isOwnerAllowed(owner, cred) {
    if (!matchesOwnerPatterns(repoPatterns, owner)) return false;
    if (cred?.userPatterns?.length > 0 && !matchesOwnerPatterns(cred.userPatterns, owner)) return false;
    return true;
  }

  function activePatterns(cred) {
    return cred?.userPatterns?.length > 0 ? cred.userPatterns : repoPatterns;
  }

  function assertRepoAllowed(owner, repo, ctx) {
    const cred = resolveGithubAuth(ctx);
    if (!cred) {
      throw new ToolError('当前账号尚未连接 GitHub。请先在账号设置页连接 GitHub。', { code: 'GITHUB_NOT_CONFIGURED' });
    }
    assertSafeSegment(owner, 'owner');
    assertSafeSegment(repo, 'repo');
    if (!isRepoAllowed(`${owner}/${repo}`, cred)) {
      throw new ToolError('该仓库不在允许访问的白名单内。', {
        code: 'GITHUB_REPO_FORBIDDEN',
        details: { repo: `${owner}/${repo}` },
      });
    }
    return cred;
  }

  async function githubRequest(pathname, { method = 'GET', query, body, accept, ctx } = {}) {
    const cred = resolveGithubAuth(ctx);
    if (!cred?.token) {
      throw new ToolError('当前账号尚未连接 GitHub。请先在账号设置页连接 GitHub。', { code: 'GITHUB_NOT_CONFIGURED' });
    }

    const url = new URL(`${baseUrl}${pathname.startsWith('/') ? pathname : `/${pathname}`}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const headers = {
      authorization: `Bearer ${cred.token}`,
      accept: accept || 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      'user-agent': 'visuhive-mcp/0.1.0',
    };
    let serializedBody;
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      serializedBody = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(url.toString(), {
        method,
        headers,
        body: serializedBody,
        signal: controller.signal,
      });
    } catch {
      throw new ToolError('请求 GitHub API 失败或超时，请稍后重试。', {
        code: 'GITHUB_NETWORK_ERROR',
      });
    } finally {
      clearTimeout(timer);
    }

    const text = await res.text();
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }

    if (!res.ok) {
      const apiMsg = typeof json?.message === 'string' ? json.message : '';
      if (res.status === 401) {
        throw new ToolError('GitHub PAT 鉴权失败，请检查令牌是否过期或被撤销。', {
          code: 'GITHUB_UNAUTHORIZED',
        });
      }
      if (res.status === 403) {
        const remaining = res.headers?.get?.('x-ratelimit-remaining');
        if (remaining === '0' || /rate limit/i.test(apiMsg)) {
          throw new ToolError('GitHub API 触发速率限制，请稍后重试。', {
            code: 'GITHUB_RATE_LIMITED',
          });
        }
        if (/resource not accessible by integration/i.test(apiMsg) || cred.kind === 'oauth') {
          const rawSuffix = apiMsg ? `：${apiMsg}` : '';
          throw new ToolError(
            [
              `GitHub 拒绝访问（403）${rawSuffix}。`,
              '常见原因（与“仓库是否在授权日期之后创建”无关）：',
              '1. GitHub App 自身权限未开启或安装页尚未批准权限更新：读取私有仓文件树/源码/提交需开启 Contents: Read-only，读写私有仓 Issue 需开启 Issues: Read and write（公开仓无需 Contents 也能读，因此常表现为“公开仓可读、私有仓 403”）；',
              '2. 仓库授权范围未覆盖该私有仓：用户安装 GitHub App（或创建 Fine-grained PAT）时若选了 Only select repositories，需手动将该仓加入授权范围；若已选 All repositories，未来新建仓库会自动包含，无需按日期重新授权。',
            ].join('\n'),
            {
              code: 'GITHUB_FORBIDDEN',
            },
          );
        }
        throw new ToolError(`GitHub 拒绝访问（403）${apiMsg ? `：${apiMsg}` : '。'}`, {
          code: 'GITHUB_FORBIDDEN',
        });
      }
      if (res.status === 404) {
        throw new ToolError('GitHub 上未找到目标仓库、路径、提交或 Issue。', {
          code: 'GITHUB_NOT_FOUND',
        });
      }
      if (res.status === 422) {
        throw new ToolError(`GitHub 拒绝了请求参数（422）${apiMsg ? `：${apiMsg}` : '。'}`, {
          code: 'GITHUB_UNPROCESSABLE',
        });
      }
      throw new ToolError(`GitHub API 返回异常状态 ${res.status}${apiMsg ? `：${apiMsg}` : '。'}`, {
        code: 'GITHUB_API_ERROR',
      });
    }

    return json;
  }

  // 1. github_list_repos
  const listReposTool = defineTool({
    name: 'github_list_repos',
    title: 'GitHub List Repositories',
    description: '列出当前 GitHub PAT 可访问的仓库（自动受仓库白名单过滤），支持可见性、排序与关键词筛选。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        visibility: {
          type: 'string',
          enum: ['all', 'public', 'private'],
          description: '仓库可见性筛选，默认 all',
        },
        sort: {
          type: 'string',
          enum: ['updated', 'pushed', 'full_name'],
          description: '排序方式，默认 updated',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          description: '返回数量上限（1..100，默认 30）',
        },
        query: {
          type: 'string',
          description: '按仓库名或简介做大小写不敏感子串过滤',
        },
      },
    },
    async handler(args, ctx) {
      const cred = resolveGithubAuth(ctx);
      if (!cred) {
        throw new ToolError('当前账号尚未连接 GitHub。', { code: 'GITHUB_NOT_CONFIGURED' });
      }
      const visibility = args.visibility ?? 'all';
      const sort = args.sort ?? 'updated';
      const limit = args.limit ?? 30;
      const needle = typeof args.query === 'string' ? args.query.trim().toLowerCase() : '';

      const collected = [];
      let usedInstallationList = false;

      if (cred.kind === 'oauth' || cred.token.startsWith('ghu_')) {
        try {
          const instRes = await githubRequest('/user/installations', { query: { per_page: 50 }, ctx });
          const installations = Array.isArray(instRes?.installations) ? instRes.installations : [];
          if (installations.length > 0) {
            usedInstallationList = true;
            const allInstRepos = [];
            const seenNames = new Set();
            for (const inst of installations) {
              if (!inst?.id) continue;
              const repoRes = await githubRequest(`/user/installations/${encodeURIComponent(String(inst.id))}/repositories`, {
                query: { per_page: 100 },
                ctx,
              });
              for (const r of Array.isArray(repoRes?.repositories) ? repoRes.repositories : []) {
                if (!r?.full_name || seenNames.has(r.full_name)) continue;
                seenNames.add(r.full_name);
                allInstRepos.push(r);
              }
            }
            allInstRepos.sort((a, b) => {
              if (sort === 'full_name') return String(a.full_name).localeCompare(String(b.full_name));
              const key = sort === 'pushed' ? 'pushed_at' : 'updated_at';
              return String(b[key] ?? b.updated_at ?? '').localeCompare(String(a[key] ?? a.updated_at ?? ''));
            });
            for (const repo of allInstRepos) {
              if (visibility === 'public' && repo.private) continue;
              if (visibility === 'private' && !repo.private) continue;
              if (!isRepoAllowed(repo.full_name, cred)) continue;
              if (needle) {
                const hay = `${repo.full_name ?? ''} ${repo.description ?? ''}`.toLowerCase();
                if (!hay.includes(needle)) continue;
              }
              collected.push(repo);
              if (collected.length >= limit) break;
            }
          }
        } catch (err) {
          usedInstallationList = false;
          if (typeof warn === 'function') {
            const rawMsg = err instanceof Error ? err.message : 'installations lookup failed';
            const safeMsg = cred.token && rawMsg.includes(cred.token)
              ? rawMsg.replaceAll(cred.token, '[REDACTED]')
              : rawMsg;
            warn(
              JSON.stringify({
                level: 'warn',
                event: 'github_installations_fallback',
                code: err?.code ?? null,
                message: safeMsg,
              }),
            );
          }
        }
      }

      if (!usedInstallationList) {
        const maxPages = 5;
        for (let page = 1; page <= maxPages && collected.length < limit; page += 1) {
          const pageItems = await githubRequest('/user/repos', {
            query: {
              visibility,
              sort,
              per_page: 100,
              page,
            },
            ctx,
          });
          if (!Array.isArray(pageItems) || pageItems.length === 0) break;

          for (const repo of pageItems) {
            if (!isRepoAllowed(repo.full_name, cred)) continue;
            if (needle) {
              const hay = `${repo.full_name ?? ''} ${repo.description ?? ''}`.toLowerCase();
              if (!hay.includes(needle)) continue;
            }
            collected.push(repo);
            if (collected.length >= limit) break;
          }
          if (pageItems.length < 100) break;
        }
      }

      if (collected.length === 0) {
        return '未找到符合条件的 GitHub 仓库。';
      }

      const lines = [`共找到 ${collected.length} 个仓库：`];
      for (const repo of collected) {
        const vis = repo.private ? 'private' : 'public';
        const branch = repo.default_branch ?? 'main';
        const updated = repo.updated_at ?? repo.pushed_at ?? '';
        const desc = repo.description ? ` — ${repo.description}` : '';
        lines.push(`- ${repo.full_name} [${vis}] (default: ${branch}, updated: ${updated})${desc}`);
      }
      return lines.join('\n');
    },
  });

  // 2. github_repo_tree
  const repoTreeTool = defineTool({
    name: 'github_repo_tree',
    title: 'GitHub Repository Tree',
    description: '列出指定仓库的递归文件树，自动过滤 node_modules/.git/dist/build/.venv 等构建与依赖目录。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者（用户名或组织名）' },
        repo: { type: 'string', description: '仓库名称' },
        ref: { type: 'string', description: '分支名、Tag 或 Commit SHA（缺省取默认分支）' },
        path: { type: 'string', description: '仅查看指定子目录前缀' },
        max_entries: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: '最大返回条目数（1..1000，默认 300）',
        },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const maxEntries = args.max_entries ?? 300;
      let ref = typeof args.ref === 'string' && args.ref.trim() ? args.ref.trim() : '';

      if (!ref) {
        const repoMeta = await githubRequest(
          `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}`,
          { ctx },
        );
        ref = repoMeta?.default_branch || 'main';
      }

      const treeData = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/git/trees/${encodeURIComponent(ref)}`,
        { query: { recursive: 1 }, ctx },
      );

      const prefix = typeof args.path === 'string'
        ? args.path.trim().replace(/^\/+/, '').replace(/\/+$/, '')
        : '';

      const rawEntries = Array.isArray(treeData?.tree) ? treeData.tree : [];
      const filtered = rawEntries.filter((entry) => {
        if (!entry || typeof entry.path !== 'string') return false;
        if (hasIgnoredSegment(entry.path)) return false;
        if (prefix && entry.path !== prefix && !entry.path.startsWith(`${prefix}/`)) {
          return false;
        }
        return true;
      });

      const shown = filtered.slice(0, maxEntries);
      const lines = [
        `Repository: ${args.owner}/${args.repo} @ ${ref}${prefix ? ` (path: ${prefix})` : ''}`,
        `Entries: showing ${shown.length} of ${filtered.length} filtered items`,
        '',
      ];
      for (const item of shown) {
        const suffix = item.type === 'tree' ? '/' : (typeof item.size === 'number' ? ` (${item.size} B)` : '');
        lines.push(`${item.path}${suffix}`);
      }
      if (filtered.length > maxEntries || treeData?.truncated) {
        lines.push(
          '',
          `[已截断] 共 ${filtered.length} 项（已显示前 ${shown.length} 项${treeData?.truncated ? '，且 GitHub API 返回了截断标记' : ''}）。请通过 path 参数缩小子目录范围。`,
        );
      }
      return lines.join('\n');
    },
  });

  // 3. github_read_file
  const readFileTool = defineTool({
    name: 'github_read_file',
    title: 'GitHub Read File',
    description: '读取 GitHub 仓库中的文本文件，带 1-based 行号与 64 KB 安全上限分段截断，自动拒绝二进制文件与目录。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'path'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        path: { type: 'string', description: '仓库内相对文件路径' },
        ref: { type: 'string', description: '分支名、Tag 或 Commit SHA（可选）' },
        start_line: { type: 'integer', minimum: 1, description: '起始行号（1-based，默认 1）' },
        end_line: { type: 'integer', minimum: 1, description: '结束行号（1-based，默认到末尾）' },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const { cleaned, encoded } = encodeRepoPath(args.path);
      const startLine = args.start_line ?? 1;
      const requestedEndLine = args.end_line;

      if (requestedEndLine !== undefined && requestedEndLine < startLine) {
        throw new ToolError(`end_line (${requestedEndLine}) 不能小于 start_line (${startLine})。`, {
          code: 'GITHUB_INVALID_RANGE',
        });
      }

      const data = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/contents/${encoded}`,
        { query: args.ref ? { ref: args.ref } : undefined, ctx },
      );

      if (Array.isArray(data) || data?.type === 'dir') {
        throw new ToolError(`"${cleaned}" 是一个目录，请改用 github_repo_tree 查看目录内容。`, {
          code: 'GITHUB_IS_DIRECTORY',
        });
      }
      if (!data || data.type !== 'file') {
        throw new ToolError(`不支持读取类型为 "${String(data?.type ?? 'unknown')}" 的对象。`, {
          code: 'GITHUB_UNSUPPORTED_OBJECT',
        });
      }

      let rawBuf;
      if (data.encoding === 'base64' && typeof data.content === 'string') {
        rawBuf = Buffer.from(data.content.replace(/\s+/g, ''), 'base64');
      } else if (typeof data.content === 'string') {
        rawBuf = Buffer.from(data.content, 'utf8');
      } else {
        throw new ToolError('GitHub 未返回文件内容（文件可能超过 Contents API 1 MiB 限制）。', {
          code: 'GITHUB_CONTENT_UNAVAILABLE',
        });
      }

      if (rawBuf.includes(0)) {
        throw new ToolError('检测到二进制文件（包含 NUL 字节），已拒绝读取。', {
          code: 'GITHUB_BINARY_FILE',
        });
      }

      let text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(rawBuf);
      } catch {
        throw new ToolError('检测到非 UTF-8 文本或二进制文件，已拒绝读取。', {
          code: 'GITHUB_BINARY_FILE',
        });
      }

      const normalizedText = text.replace(/\r\n/g, '\n');
      const allLines = normalizedText === ''
        ? []
        : (normalizedText.endsWith('\n')
          ? normalizedText.slice(0, -1).split('\n')
          : normalizedText.split('\n'));

      const totalLines = allLines.length;
      if (totalLines === 0) {
        return `File: ${args.owner}/${args.repo}/${cleaned}${args.ref ? ` @ ${args.ref}` : ''} (0 lines, empty file)`;
      }

      if (startLine > totalLines) {
        throw new ToolError(`start_line (${startLine}) 超出文件总行数 (${totalLines})。`, {
          code: 'GITHUB_RANGE_OUT_OF_BOUNDS',
        });
      }

      const targetEndLine = requestedEndLine !== undefined
        ? Math.min(requestedEndLine, totalLines)
        : totalLines;

      const lineNumWidth = Math.max(4, String(targetEndLine).length);
      const header = `File: ${args.owner}/${args.repo}/${cleaned}${args.ref ? ` @ ${args.ref}` : ''} (lines ${startLine}-${targetEndLine} of ${totalLines})\n`;
      const reserveFooterBytes = 256;
      const bodyBudget = Math.max(512, effectiveMaxReadBytes - Buffer.byteLength(header, 'utf8') - reserveFooterBytes);

      const outputLines = [];
      let usedBytes = 0;
      let lastIncludedLine = startLine - 1;
      let truncatedByBytes = false;

      for (let lineNum = startLine; lineNum <= targetEndLine; lineNum += 1) {
        const prefix = formatLineNumber(lineNum, lineNumWidth);
        const formattedLine = `${prefix}${allLines[lineNum - 1]}`;
        const lineBytes = Buffer.byteLength(formattedLine, 'utf8') + (outputLines.length > 0 ? 1 : 0);

        if (usedBytes + lineBytes > bodyBudget) {
          if (outputLines.length === 0) {
            // Single line exceeds budget: truncate safely at UTF-8 boundary.
            const suffix = ' ...[line truncated]';
            const allowedForLine = Math.max(32, bodyBudget - Buffer.byteLength(prefix + suffix, 'utf8'));
            const sliced = truncateUtf8(allLines[lineNum - 1], allowedForLine);
            outputLines.push(`${prefix}${sliced.text}${suffix}`);
            lastIncludedLine = lineNum;
          }
          truncatedByBytes = true;
          break;
        }

        outputLines.push(formattedLine);
        usedBytes += lineBytes;
        lastIncludedLine = lineNum;
      }

      let result = `${header}${outputLines.join('\n')}`;
      if (truncatedByBytes && lastIncludedLine < totalLines) {
        const nextStart = lastIncludedLine + 1;
        result += `\n\n[已截断：单次读取上限 ${effectiveMaxReadBytes} 字节] 已显示第 ${startLine}-${lastIncludedLine} 行，文件共 ${totalLines} 行。可继续调用 github_read_file 并设置 start_line: ${nextStart}。`;
      } else if (truncatedByBytes) {
        result += `\n\n[已截断：单次读取上限 ${effectiveMaxReadBytes} 字节] 文件共 ${totalLines} 行。`;
      }

      // Final hard guard ensuring output never exceeds effectiveMaxReadBytes.
      if (Buffer.byteLength(result, 'utf8') > effectiveMaxReadBytes) {
        result = truncateUtf8(result, effectiveMaxReadBytes).text;
      }

      return result;
    },
  });

  // 4. github_search_code
  const searchCodeTool = defineTool({
    name: 'github_search_code',
    title: 'GitHub Search Code',
    description: '在 GitHub 仓库中搜索代码片段（支持按仓库、路径过滤，并严格受仓库白名单约束）。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['query'],
      additionalProperties: false,
      properties: {
        query: { type: 'string', minLength: 1, description: '搜索关键词或 GitHub 代码搜索表达式' },
        owner: { type: 'string', description: '限定所有者/组织（可选）' },
        repo: { type: 'string', description: '限定仓库名（需同时提供 owner）' },
        path: { type: 'string', description: '限定路径前缀或目录（可选）' },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 30,
          description: '返回匹配条数上限（1..30，默认 10）',
        },
      },
    },
    async handler(args, ctx) {
      const cred = resolveGithubAuth(ctx);
      if (!cred) {
        throw new ToolError('当前账号尚未连接 GitHub。', { code: 'GITHUB_NOT_CONFIGURED' });
      }
      const baseQuery = args.query.trim();
      if (!baseQuery) {
        throw new ToolError('搜索关键词 query 不能为空。', { code: 'GITHUB_INVALID_QUERY' });
      }
      if (SEARCH_SCOPE_QUALIFIER_RE.test(baseQuery)) {
        throw new ToolError('搜索关键词 query 中不允许包含 repo:/org:/user: 范围限定符，请改用 owner / repo 参数。', {
          code: 'GITHUB_INVALID_QUERY',
        });
      }
      if (args.repo && !args.owner) {
        throw new ToolError('指定 repo 时必须同时提供 owner。', { code: 'GITHUB_INVALID_PARAM' });
      }

      const effPatterns = activePatterns(cred);
      const qualifiers = [baseQuery];
      if (args.owner && args.repo) {
        assertRepoAllowed(args.owner, args.repo, ctx);
        qualifiers.push(`repo:${args.owner}/${args.repo}`);
      } else if (args.owner) {
        assertSafeSegment(args.owner, 'owner');
        if (!isOwnerAllowed(args.owner, cred)) {
          throw new ToolError('该仓库不在允许访问的白名单内。', {
            code: 'GITHUB_REPO_FORBIDDEN',
            details: { owner: args.owner },
          });
        }
        qualifiers.push(`user:${args.owner}`);
      } else if (effPatterns.length > 0 && effPatterns.length <= 5) {
        for (const p of effPatterns) {
          if (p.owner !== '*' && p.repo === '*') {
            qualifiers.push(`user:${p.owner}`);
          } else if (p.owner !== '*' && p.repo !== '*') {
            qualifiers.push(`repo:${p.owner}/${p.repo}`);
          }
        }
      }

      if (typeof args.path === 'string' && args.path.length > 0) {
        if (SEARCH_INVALID_PATH_RE.test(args.path)) {
          throw new ToolError('参数 path 格式无效（不能包含空白或控制字符）。', {
            code: 'GITHUB_INVALID_PARAM',
          });
        }
        const cleanedPath = args.path.replace(/^\/+/, '');
        if (cleanedPath) {
          qualifiers.push(`path:${cleanedPath}`);
        }
      }

      const limit = args.limit ?? 10;
      const data = await githubRequest('/search/code', {
        query: {
          q: qualifiers.join(' '),
          per_page: Math.min(30, effPatterns.length > 0 ? Math.max(limit * 2, 20) : limit),
        },
        accept: 'application/vnd.github.text-match+json',
        ctx,
      });

      const rawItems = Array.isArray(data?.items) ? data.items : [];
      const allowedItems = rawItems.filter((item) => isRepoAllowed(item?.repository?.full_name, cred));
      const items = allowedItems.slice(0, limit);

      if (items.length === 0) {
        return `未找到匹配 "${baseQuery}" 的代码结果。`;
      }

      const hasAllowlist = repoPatterns.length > 0 || (cred.userPatterns && cred.userPatterns.length > 0);
      const droppedByAllowlist = allowedItems.length < rawItems.length;
      const header = hasAllowlist || droppedByAllowlist
        ? `代码搜索结果（白名单过滤后显示 ${items.length} 项）：`
        : `代码搜索结果（显示 ${items.length} 项，总计约 ${data?.total_count ?? items.length} 项）：`;
      const lines = [header];
      for (const item of items) {
        const repoName = item.repository?.full_name ?? '';
        lines.push(`\n- ${repoName}/${item.path}${item.html_url ? ` (${item.html_url})` : ''}`);
        const matches = Array.isArray(item.text_matches) ? item.text_matches : [];
        for (const m of matches.slice(0, 3)) {
          if (typeof m.fragment === 'string' && m.fragment.trim()) {
            const snippet = m.fragment
              .split('\n')
              .map((l) => `    ${l}`)
              .join('\n');
            lines.push(snippet);
          }
        }
      }
      return lines.join('\n');
    },
  });

  // 5. github_list_commits
  const listCommitsTool = defineTool({
    name: 'github_list_commits',
    title: 'GitHub List Commits',
    description: '列出指定仓库的提交历史（支持指定分支/SHA、路径过滤与条数限制）。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        sha: { type: 'string', description: '分支名或起始 Commit SHA（可选）' },
        path: { type: 'string', description: '仅查看涉及此路径的提交（可选）' },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 50,
          description: '返回提交数上限（1..50，默认 15）',
        },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const limit = args.limit ?? 15;
      const commits = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/commits`,
        {
          query: {
            sha: args.sha,
            path: args.path,
            per_page: limit,
          },
          ctx,
        },
      );

      if (!Array.isArray(commits) || commits.length === 0) {
        return `仓库 ${args.owner}/${args.repo} 未找到匹配的提交记录。`;
      }

      const lines = [`仓库 ${args.owner}/${args.repo} 最近 ${commits.length} 条提交：`];
      for (const c of commits) {
        const fullSha = String(c.sha ?? '');
        const shortSha = fullSha.slice(0, 7);
        const author = c.commit?.author?.name || c.author?.login || 'unknown';
        const date = c.commit?.author?.date || '';
        const title = String(c.commit?.message ?? '').split('\n')[0];
        lines.push(`- ${shortSha} (${fullSha}) | ${author} | ${date} | ${title}`);
      }
      return lines.join('\n');
    },
  });

  // 6. github_get_commit
  const getCommitTool = defineTool({
    name: 'github_get_commit',
    title: 'GitHub Get Commit',
    description: '查看指定提交的元信息、变更文件统计及 unified diff（默认 64 KB 安全截断，可用 file_filter 按文件筛选）。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'ref'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        ref: { type: 'string', description: 'Commit SHA、分支名或 Tag' },
        file_filter: { type: 'string', description: '按文件路径子串或前缀筛选变更文件（可选）' },
        max_patch_bytes: {
          type: 'integer',
          minimum: 1,
          maximum: DEFAULT_MAX_BYTES,
          description: 'patch 总字节上限（默认 65536，上限 65536）',
        },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const patchBudget = Math.min(args.max_patch_bytes ?? effectiveMaxPatchBytes, effectiveMaxPatchBytes);
      const commit = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/commits/${encodeURIComponent(args.ref)}`,
        { ctx },
      );

      const allFiles = Array.isArray(commit?.files) ? commit.files : [];
      const filterStr = typeof args.file_filter === 'string' ? args.file_filter.trim() : '';
      const files = filterStr
        ? allFiles.filter((f) => typeof f.filename === 'string' && f.filename.includes(filterStr))
        : allFiles;

      const lines = [
        `Commit: ${commit?.sha ?? args.ref}`,
        `Author: ${commit?.commit?.author?.name || commit?.author?.login || 'unknown'} <${commit?.commit?.author?.email || ''}>`,
        `Date: ${commit?.commit?.author?.date || ''}`,
        `Message: ${commit?.commit?.message || ''}`,
        `Stats: +${commit?.stats?.additions ?? 0} / -${commit?.stats?.deletions ?? 0} (${allFiles.length} files total${filterStr ? `, ${files.length} matched "${filterStr}"` : ''})`,
        '',
        'Changed Files:',
      ];

      for (const f of files) {
        lines.push(`- [${f.status ?? 'modified'}] ${f.filename} (+${f.additions ?? 0}/-${f.deletions ?? 0})`);
      }

      let patchUsed = 0;
      let patchTruncated = false;
      const patchBlocks = [];

      for (const f of files) {
        if (typeof f.patch !== 'string' || !f.patch) continue;
        const blockHeader = `\n--- ${f.filename} ---\n`;
        const fullBlock = `${blockHeader}${f.patch}`;
        const blockBytes = Buffer.byteLength(fullBlock, 'utf8');

        if (patchUsed + blockBytes <= patchBudget) {
          patchBlocks.push(fullBlock);
          patchUsed += blockBytes;
        } else {
          const remaining = patchBudget - patchUsed;
          if (remaining > Buffer.byteLength(blockHeader, 'utf8') + 32) {
            const sliced = truncateUtf8(fullBlock, remaining);
            patchBlocks.push(sliced.text);
            patchUsed += Buffer.byteLength(sliced.text, 'utf8');
          }
          patchTruncated = true;
          break;
        }
      }

      if (patchBlocks.length > 0) {
        lines.push('', 'Diff Patches:', ...patchBlocks);
      }
      if (patchTruncated) {
        lines.push(
          '',
          `[Patch 已截断：达到 ${patchBudget} 字节上限] 请使用 file_filter 参数指定单个文件或目录前缀以查看完整 diff。`,
        );
      }

      return lines.join('\n');
    },
  });

  // 7. github_list_issues
  const listIssuesTool = defineTool({
    name: 'github_list_issues',
    title: 'GitHub List Issues',
    description: '列出指定仓库的 Issue（默认过滤掉 Pull Request，可通过 include_prs: true 包含 PR）。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        state: {
          type: 'string',
          enum: ['open', 'closed', 'all'],
          description: '状态筛选，默认 open',
        },
        labels: { type: 'string', description: '逗号分隔的标签名称筛选（可选）' },
        include_prs: { type: 'boolean', description: '是否包含 Pull Request，默认 false' },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 50,
          description: '返回条数上限（1..50，默认 20）',
        },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const state = args.state ?? 'open';
      const includePrs = args.include_prs === true;
      const limit = args.limit ?? 20;

      const raw = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues`,
        {
          query: {
            state,
            labels: args.labels,
            per_page: includePrs ? limit : Math.min(100, Math.max(limit * 2, 30)),
          },
          ctx,
        },
      );

      const filtered = (Array.isArray(raw) ? raw : [])
        .filter((item) => includePrs || !item.pull_request)
        .slice(0, limit);

      if (filtered.length === 0) {
        return `仓库 ${args.owner}/${args.repo} 没有符合条件的 Issue（state=${state}）。`;
      }

      const lines = [`仓库 ${args.owner}/${args.repo} Issue 列表（共 ${filtered.length} 条，state=${state}）：`];
      for (const issue of filtered) {
        const kind = issue.pull_request ? 'PR' : 'Issue';
        const labelNames = Array.isArray(issue.labels)
          ? issue.labels.map((l) => (typeof l === 'string' ? l : l?.name)).filter(Boolean)
          : [];
        const labelStr = labelNames.length > 0 ? ` | labels: ${labelNames.join(', ')}` : '';
        lines.push(`- #${issue.number} [${kind}/${issue.state}] ${issue.title}${labelStr} | updated: ${issue.updated_at ?? ''}`);
      }
      return lines.join('\n');
    },
  });

  // 8. github_get_issue
  const getIssueTool = defineTool({
    name: 'github_get_issue',
    title: 'GitHub Get Issue',
    description: '获取指定 Issue 或 PR 的详细正文与最近评论。',
    mode: 'read',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'issue_number'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        issue_number: { type: 'integer', minimum: 1, description: 'Issue 或 PR 编号' },
        include_comments: { type: 'boolean', description: '是否附带最近评论，默认 true' },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const num = args.issue_number;
      const issue = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues/${num}`,
        { ctx },
      );

      const includeComments = args.include_comments !== false;
      let comments = [];
      if (includeComments && issue?.comments !== 0) {
        const resComments = await githubRequest(
          `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues/${num}/comments`,
          { query: { per_page: 30 }, ctx },
        );
        if (Array.isArray(resComments)) {
          comments = resComments;
        }
      }

      const kind = issue?.pull_request ? 'PR' : 'Issue';
      const labelNames = Array.isArray(issue?.labels)
        ? issue.labels.map((l) => (typeof l === 'string' ? l : l?.name)).filter(Boolean)
        : [];

      const lines = [
        `${kind} #${issue?.number ?? num}: ${issue?.title ?? ''}`,
        `State: ${issue?.state ?? 'unknown'}${issue?.state_reason ? ` (${issue.state_reason})` : ''}`,
        `Author: ${issue?.user?.login ?? 'unknown'}`,
        `Labels: ${labelNames.length > 0 ? labelNames.join(', ') : '(none)'}`,
        `URL: ${issue?.html_url ?? ''}`,
        '',
        'Body:',
        issue?.body ? String(issue.body) : '(empty)',
      ];

      if (includeComments) {
        lines.push('', `Comments (${comments.length}):`);
        if (comments.length === 0) {
          lines.push('(no comments)');
        } else {
          for (const c of comments) {
            lines.push(`\n--- @${c.user?.login ?? 'unknown'} (${c.created_at ?? ''}) ---`);
            lines.push(String(c.body ?? ''));
          }
        }
      }

      return lines.join('\n');
    },
  });

  // 9. github_create_issue
  const createIssueTool = defineTool({
    name: 'github_create_issue',
    title: 'GitHub Create Issue',
    description: '在指定仓库中新建一个 GitHub Issue，返回新建的编号与链接。',
    mode: 'write-additive',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'title'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        title: { type: 'string', minLength: 1, description: 'Issue 标题' },
        body: { type: 'string', description: 'Issue 正文（可选）' },
        labels: {
          type: 'array',
          items: { type: 'string' },
          description: '标签列表（可选）',
        },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const payload = { title: args.title };
      if (args.body !== undefined) payload.body = args.body;
      if (args.labels !== undefined) payload.labels = args.labels;

      const created = await githubRequest(
        `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues`,
        { method: 'POST', body: payload, ctx },
      );

      return `已创建 Issue #${created?.number}: ${created?.title ?? args.title}\nURL: ${created?.html_url ?? ''}`;
    },
  });

  // 10. github_update_issue
  const updateIssueTool = defineTool({
    name: 'github_update_issue',
    title: 'GitHub Update Issue',
    description: '更新指定 GitHub Issue 的字段（标题、正文、状态、标签）并可选在同一调用中追加一条评论。',
    mode: 'write-destructive',
    annotations: { openWorldHint: true },
    isVisible,
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'issue_number'],
      additionalProperties: false,
      properties: {
        owner: { type: 'string', description: '仓库所有者' },
        repo: { type: 'string', description: '仓库名称' },
        issue_number: { type: 'integer', minimum: 1, description: 'Issue 编号' },
        title: { type: 'string', description: '新标题（可选）' },
        body: { type: 'string', description: '新正文（可选）' },
        state: {
          type: 'string',
          enum: ['open', 'closed'],
          description: '新状态：open 或 closed（可选）',
        },
        state_reason: {
          type: 'string',
          enum: ['completed', 'not_planned', 'reopened'],
          description: '关闭或重开原因（可选）',
        },
        labels: {
          type: 'array',
          items: { type: 'string' },
          description: '替换后的标签列表（可选）',
        },
        comment: { type: 'string', description: '同时追加的评论正文（可选）' },
      },
    },
    async handler(args, ctx) {
      assertRepoAllowed(args.owner, args.repo, ctx);
      const num = args.issue_number;

      const patchPayload = {};
      if (args.title !== undefined) patchPayload.title = args.title;
      if (args.body !== undefined) patchPayload.body = args.body;
      if (args.state !== undefined) patchPayload.state = args.state;
      if (args.state_reason !== undefined) patchPayload.state_reason = args.state_reason;
      if (args.labels !== undefined) patchPayload.labels = args.labels;

      const hasPatch = Object.keys(patchPayload).length > 0;
      const hasComment = typeof args.comment === 'string' && args.comment.trim().length > 0;

      if (!hasPatch && !hasComment) {
        throw new ToolError('至少需要提供一个待更新字段（title/body/state/state_reason/labels）或非空 comment。', {
          code: 'GITHUB_EMPTY_UPDATE',
        });
      }

      const actions = [];
      let updatedIssue = null;
      if (hasPatch) {
        updatedIssue = await githubRequest(
          `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues/${num}`,
          { method: 'PATCH', body: patchPayload, ctx },
        );
        actions.push(`已更新字段 (${Object.keys(patchPayload).join(', ')})，当前状态：${updatedIssue?.state ?? args.state ?? 'unknown'}`);
      }

      let postedComment = null;
      if (hasComment) {
        postedComment = await githubRequest(
          `/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues/${num}/comments`,
          { method: 'POST', body: { body: args.comment }, ctx },
        );
        actions.push(`已追加评论${postedComment?.html_url ? ` (${postedComment.html_url})` : ''}`);
      }

      const issueUrl = updatedIssue?.html_url || postedComment?.html_url || '';
      return `Issue #${num} 操作完成：\n- ${actions.join('\n- ')}${issueUrl ? `\nURL: ${issueUrl}` : ''}`;
    },
  });

  const tools = [
    listReposTool,
    repoTreeTool,
    readFileTool,
    searchCodeTool,
    listCommitsTool,
    getCommitTool,
    listIssuesTool,
    getIssueTool,
    createIssueTool,
    updateIssueTool,
  ];

  return {
    namespace: 'github',
    instructions: [
      'GitHub 连接器工具说明：',
      '- 浏览仓库优先使用 github_list_repos -> github_repo_tree -> github_read_file / github_search_code。',
      '- github_read_file 单次返回上限 64 KB 且附带行号，大文件请按 start_line / end_line 分段读取。',
      '- 修改 Issue 状态并留言请优先使用一次 github_update_issue 同时完成字段更新与 comment 追加。',
    ].join('\n'),
    tools,
  };
}
