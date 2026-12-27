import crypto from 'node:crypto';
import fs from 'node:fs';

const ASCII_SECRET_RE = /^[\x21-\x7e]+$/;
const CACHE_EXPIRY_SKEW_MS = 20_000;
const CACHE_MAX_ENTRIES = 2000;

export class AuthError extends Error {
  constructor(message = 'MCP 密钥无效、已过期或已撤销。', { code = 'AUTH_ERROR', status = 401 } = {}) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.status = status;
    this.isAuthError = true;
  }
}

export class UpstreamError extends Error {
  constructor(message = '上游账号认证服务暂时不可用。', { code = 'UPSTREAM_ERROR', status = 502, cause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'UpstreamError';
    this.code = code;
    this.status = status;
    this.isUpstreamError = true;
  }
}

/**
 * Computes the SHA-256 hex digest of a secret token for safe caching and rate limiting.
 */
export function keyHash(secret) {
  return crypto.createHash('sha256').update(String(secret), 'utf8').digest('hex');
}

/**
 * Reads and validates a secret file from disk at startup.
 * Never includes the secret value in thrown error messages.
 */
export function readSecretFile(filePath, { minBytes = 16, asciiOnly = true, label = 'secret', warn } = {}) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error(`Missing file path for ${label}.`);
  }

  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read ${label} file${err?.code ? ` (${err.code})` : ''}.`);
  }

  if (process.platform !== 'win32' && typeof warn === 'function') {
    try {
      const st = fs.statSync(filePath);
      if ((st.mode & 0o077) !== 0) {
        warn(
          `[visuhive-mcp] Security warning: ${label} has permissive file mode 0${(st.mode & 0o777).toString(8).padStart(3, '0')}; expected 0600 or 0400.`,
        );
      }
    } catch {
      // Ignore stat errors after successful read.
    }
  }

  const trimmed = raw.trim();
  const byteLen = Buffer.byteLength(trimmed, 'utf8');
  if (byteLen < minBytes) {
    throw new Error(`${label} must be at least ${minBytes} bytes (got ${byteLen}).`);
  }
  if (asciiOnly && !ASCII_SECRET_RE.test(trimmed)) {
    throw new Error(`${label} contains invalid non-ASCII or whitespace characters.`);
  }
  return trimmed;
}

function parseExpiresAtMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return NaN;
}

/**
 * Resolves `mcpk_...` account secrets via the VisuHive internal account service endpoint,
 * with bounded SHA-256-keyed caching until `accessExpiresAt - 20_000`.
 * Exposes `auth.keyTier` (`'external' | 'internal'`, defaulting fail-closed to `'external'`).
 */
export function createAccountResolver({
  accountOrigin,
  internalSecret,
  fetchImpl = fetch,
  now = Date.now,
  timeoutMs = 8000,
  negativeTtlMs = 10_000,
  maxNegativeEntries = 5000,
} = {}) {
  if (typeof accountOrigin !== 'string' || !accountOrigin.trim()) {
    throw new Error('createAccountResolver requires a non-empty accountOrigin.');
  }
  if (typeof internalSecret !== 'string' || !internalSecret.trim()) {
    throw new Error('createAccountResolver requires a non-empty internalSecret.');
  }

  const origin = accountOrigin.replace(/\/+$/, '');
  const resolveUrl = `${origin}/api/account/internal/mcp/resolve`;
  const cache = new Map();
  const negativeCache = new Map();

  function pruneCache(currentTime) {
    for (const [hash, entry] of cache.entries()) {
      if (entry.cacheUntil <= currentTime) {
        cache.delete(hash);
      }
    }
    while (cache.size >= CACHE_MAX_ENTRIES) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey === undefined) break;
      cache.delete(oldestKey);
    }
  }

  function pruneNegativeCache(currentTime) {
    for (const [hash, expireAt] of negativeCache.entries()) {
      if (expireAt <= currentTime) {
        negativeCache.delete(hash);
      }
    }
    while (negativeCache.size >= maxNegativeEntries) {
      const oldestKey = negativeCache.keys().next().value;
      if (oldestKey === undefined) break;
      negativeCache.delete(oldestKey);
    }
  }

  function invalidate(secret) {
    if (typeof secret !== 'string' || !secret) return;
    const hash = keyHash(secret);
    cache.delete(hash);
    negativeCache.delete(hash);
  }

  async function resolve(secret) {
    if (typeof secret !== 'string' || !secret) {
      throw new AuthError();
    }

    const hash = keyHash(secret);
    const currentTime = now();
    const cached = cache.get(hash);
    if (cached && cached.cacheUntil > currentTime) {
      return cached.auth;
    }
    if (cached) {
      cache.delete(hash);
    }

    if (negativeTtlMs > 0) {
      const negExpireAt = negativeCache.get(hash);
      if (negExpireAt !== undefined) {
        if (negExpireAt > currentTime) {
          throw new AuthError('MCP 密钥无效、已过期或已撤销。');
        }
        negativeCache.delete(hash);
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(resolveUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'accept': 'application/json',
          'x-visuhive-internal': internalSecret,
        },
        body: JSON.stringify({ secret }),
        signal: controller.signal,
      });
    } catch (err) {
      throw new UpstreamError('账号认证服务连接失败或超时。', { cause: err });
    } finally {
      clearTimeout(timer);
    }

    if (res.status === 401) {
      if (negativeTtlMs > 0 && maxNegativeEntries > 0) {
        const t = now();
        if (negativeCache.size >= maxNegativeEntries) {
          pruneNegativeCache(t);
        }
        if (negativeCache.size < maxNegativeEntries) {
          negativeCache.set(hash, t + negativeTtlMs);
        }
      }
      throw new AuthError('MCP 密钥无效、已过期或已撤销。');
    }
    if (!res.ok) {
      throw new UpstreamError(`账号认证服务返回异常状态 ${res.status}。`, { status: 502 });
    }

    let payload;
    try {
      payload = await res.json();
    } catch (err) {
      throw new UpstreamError('账号认证服务返回了无效的 JSON 响应。', { cause: err });
    }

    const accountId = payload?.account?.id;
    const accountName = payload?.account?.name ?? '';
    const accessToken = payload?.accessToken;
    const accessExpiresAt = parseExpiresAtMs(payload?.accessExpiresAt);
    const dk = payload?.dataKey;

    if (typeof accountId !== 'string' || !accountId.trim()) {
      throw new UpstreamError('账号认证服务响应缺少有效的 account.id。');
    }
    if (typeof accessToken !== 'string' || !accessToken.trim()) {
      throw new UpstreamError('账号认证服务响应缺少有效的 accessToken。');
    }
    if (!Number.isFinite(accessExpiresAt)) {
      throw new UpstreamError('账号认证服务响应缺少有效的 accessExpiresAt。');
    }
    if (!dk || typeof dk.keyId !== 'string' || !dk.keyId.trim() || typeof dk.key !== 'string') {
      throw new UpstreamError('账号认证服务响应缺少有效的 dataKey。');
    }

    const rawKey = Buffer.from(dk.key, 'base64url');
    if (rawKey.length !== 32) {
      throw new UpstreamError(`账号认证服务返回的 dataKey 长度无效（期望 32 字节，实际 ${rawKey.length} 字节）。`);
    }

    const rawGroups = Array.isArray(payload?.groups)
      ? payload.groups
      : (Array.isArray(payload?.account?.groups) ? payload.account.groups : []);
    const groups = rawGroups
      .map((g) => (typeof g === 'string' ? g.trim() : ''))
      .filter(Boolean);

    const rawGh = payload?.github;
    const github = rawGh && typeof rawGh === 'object' && typeof rawGh.token === 'string' && rawGh.token.trim()
      ? {
          kind: typeof rawGh.kind === 'string' && rawGh.kind ? rawGh.kind : 'pat',
          login: typeof rawGh.login === 'string' ? rawGh.login : '',
          token: rawGh.token.trim(),
          allowedRepos: Array.isArray(rawGh.allowedRepos)
            ? rawGh.allowedRepos.map((s) => String(s).trim()).filter(Boolean)
            : [],
        }
      : null;

    const keyTier = payload?.keyTier === 'internal' ? 'internal' : 'external';

    const auth = {
      mode: 'account',
      account: {
        id: accountId,
        name: String(accountName),
        groups,
      },
      groups,
      github,
      keyId: String(payload.keyId ?? ''),
      keyName: String(payload.keyName ?? ''),
      keyTier,
      accessToken,
      accessExpiresAt,
      dataKey: {
        keyId: dk.keyId,
        key: rawKey,
      },
      reauth: async () => {
        invalidate(secret);
        return resolve(secret);
      },
    };

    const cacheUntil = accessExpiresAt - CACHE_EXPIRY_SKEW_MS;
    if (cacheUntil > now()) {
      if (cache.size >= CACHE_MAX_ENTRIES) {
        pruneCache(now());
      }
      cache.set(hash, { auth, cacheUntil });
    }

    return auth;
  }

  return {
    resolve,
    invalidate,
    get cacheSize() {
      return cache.size;
    },
    get negativeCacheSize() {
      return negativeCache.size;
    },
  };
}

/**
 * Resolves a local static secret token (`sec_...`) using constant-time comparison
 * (`crypto.timingSafeEqual`) without leaking token length via early return.
 * Exposes `auth.keyTier` (`'external' | 'internal'`, defaulting fail-closed to `'external'`).
 */
export function createStaticTokenResolver({
  staticToken,
  accountId = 'local_static',
  accountName = 'Local Static Token',
  keyTier = 'external',
} = {}) {
  if (typeof staticToken !== 'string' || !staticToken.trim()) {
    throw new Error('createStaticTokenResolver requires a non-empty staticToken.');
  }

  const normalizedTier = keyTier === 'internal' ? 'internal' : 'external';
  const expectedBuf = Buffer.from(staticToken, 'utf8');

  async function resolve(secret) {
    if (typeof secret !== 'string' || !secret) {
      crypto.timingSafeEqual(expectedBuf, expectedBuf);
      throw new AuthError();
    }

    const actualBuf = Buffer.from(secret, 'utf8');
    if (actualBuf.length !== expectedBuf.length) {
      // Perform a dummy constant-time comparison of equal length before rejecting.
      crypto.timingSafeEqual(expectedBuf, expectedBuf);
      throw new AuthError();
    }

    if (!crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      throw new AuthError();
    }

    return {
      mode: 'static',
      account: {
        id: accountId,
        name: accountName,
      },
      keyId: 'static',
      keyName: 'static',
      keyTier: normalizedTier,
      accessToken: null,
      dataKey: null,
      reauth: async () => {
        throw new AuthError();
      },
    };
  }

  return {
    resolve,
    invalidate() {},
  };
}

/**
 * Dispatches token resolution between an AccountResolver (`mcpk_...`) and a StaticTokenResolver (`sec_...`).
 */
export function createCompositeResolver({ accountResolver, staticResolver } = {}) {
  if (!accountResolver && !staticResolver) {
    throw new Error('createCompositeResolver requires at least one of accountResolver or staticResolver.');
  }

  function pickResolver(secret) {
    if (accountResolver && staticResolver) {
      if (typeof secret === 'string' && secret.startsWith('sec_')) {
        return staticResolver;
      }
      return accountResolver;
    }
    return staticResolver ?? accountResolver;
  }

  return {
    async resolve(secret) {
      return pickResolver(secret).resolve(secret);
    },
    invalidate(secret) {
      pickResolver(secret).invalidate?.(secret);
    },
  };
}
