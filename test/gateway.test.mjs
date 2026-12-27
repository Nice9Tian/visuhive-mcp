import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  AuthError,
  ToolError,
  UpstreamError,
  createAccountResolver,
  createCompositeResolver,
  createMcpGateway,
  createRateLimiter,
  createStaticTokenResolver,
  defineTool,
  normalizeAnnotations,
  readSecretFile,
  validateToolArgs,
} from '../src/index.mjs';
import { createApp } from '../server.mjs';

const TEST_STATIC_TOKEN = 'sec_test_token_1234567890abcdef';
const TEST_ACCOUNT_TOKEN = 'mcpk_test_token_abcdef1234567890';
const TEST_INTERNAL_SECRET = 'internal_test_secret_1234567890';
const TEST_DATA_KEY_B64 = crypto.randomBytes(32).toString('base64url');

async function startGatewayServer(options) {
  const gateway = createMcpGateway(options);
  const server = http.createServer(gateway);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    server,
    async close() {
      await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    },
  };
}

async function postJson(url, body, extraHeaders = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...extraHeaders },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('schema: defineTool enforces read/write annotations and rejects Gemini-incompatible combinators', async () => {
  // Even if caller tries to flip readOnlyHint/destructiveHint on mode: 'read', they are forced.
  const readTool = defineTool({
    name: 'sample_read_tool',
    title: 'Sample Read',
    description: 'Reads sample data.',
    mode: 'read',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
    async handler(args) {
      return `ok:${args.id ?? ''}`;
    },
  });

  assert.equal(readTool.annotations.readOnlyHint, true);
  assert.equal(readTool.annotations.destructiveHint, false);
  assert.equal(readTool.annotations.idempotentHint, true);
  assert.equal(readTool.annotations.openWorldHint, true);

  const additive = normalizeAnnotations('write-additive', { readOnlyHint: true, destructiveHint: true });
  assert.equal(additive.readOnlyHint, false);
  assert.equal(additive.destructiveHint, false);
  assert.equal(additive.idempotentHint, false);

  const destructive = normalizeAnnotations('write-destructive', { readOnlyHint: true, destructiveHint: false });
  assert.equal(destructive.readOnlyHint, false);
  assert.equal(destructive.destructiveHint, true);

  // Reject oneOf / anyOf / allOf at top-level or nested properties.
  for (const combinator of ['oneOf', 'anyOf', 'allOf']) {
    assert.throws(
      () => defineTool({
        name: 'bad_schema_top',
        description: 'Invalid top-level combinator.',
        mode: 'read',
        inputSchema: { type: 'object', [combinator]: [{ type: 'object' }] },
        async handler() { return 'x'; },
      }),
      new RegExp(combinator),
    );

    assert.throws(
      () => defineTool({
        name: 'bad_schema_nested',
        description: 'Invalid nested combinator.',
        mode: 'read',
        inputSchema: {
          type: 'object',
          properties: {
            payload: { [combinator]: [{ type: 'string' }, { type: 'number' }] },
          },
        },
        async handler() { return 'x'; },
      }),
      new RegExp(combinator),
    );
  }

  // Runtime argument validation returns ToolError / isError: true rather than throwing 500.
  const strictTool = defineTool({
    name: 'strict_arg_tool',
    description: 'Validates required integer.',
    mode: 'read',
    inputSchema: {
      type: 'object',
      required: ['count'],
      properties: {
        count: { type: 'integer', minimum: 1 },
      },
    },
    async handler(args) {
      return `count=${args.count}`;
    },
  });

  const missingRes = await strictTool.execute({}, {});
  assert.equal(missingRes.isError, true);
  assert.match(missingRes.content[0].text, /count/);

  const wrongTypeRes = await strictTool.execute({ count: '3' }, {});
  assert.equal(wrongTypeRes.isError, true);
  assert.match(wrongTypeRes.content[0].text, /integer/);

  const okRes = await strictTool.execute({ count: 3 }, {});
  assert.equal(okRes.isError, undefined);
  assert.equal(okRes.content[0].text, 'count=3');

  assert.throws(() => validateToolArgs({ type: 'object', required: ['x'], properties: {} }, {}), ToolError);
});

test('auth: AccountResolver caches mcpk_ tokens, handles 401/500, StaticTokenResolver uses timingSafeEqual, CompositeResolver dispatches', async () => {
  let upstreamCalls = 0;
  let fakeNow = 1_700_000_000_000;

  const mockFetch = async (url, init) => {
    upstreamCalls += 1;
    assert.equal(url, 'http://127.0.0.1:8790/api/account/internal/mcp/resolve');
    assert.equal(init.method, 'POST');
    assert.equal(init.headers['x-visuhive-internal'], TEST_INTERNAL_SECRET);
    const body = JSON.parse(init.body);

    if (body.secret === TEST_ACCOUNT_TOKEN) {
      return new Response(
        JSON.stringify({
          account: { id: 'acc_owner_test_1', name: 'Owner Test' },
          keyId: 'key_test_01',
          keyName: 'Primary Key',
          accessToken: 'at_test_value',
          accessExpiresAt: fakeNow + 120_000,
          dataKey: { keyId: 'dk_test_1', key: TEST_DATA_KEY_B64 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (body.secret === 'mcpk_revoked_token_1234567890') {
      return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
    }
    return new Response('upstream failure', { status: 503 });
  };

  const accountResolver = createAccountResolver({
    accountOrigin: 'http://127.0.0.1:8790',
    internalSecret: TEST_INTERNAL_SECRET,
    fetchImpl: mockFetch,
    now: () => fakeNow,
  });

  const staticResolver = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    accountId: 'acc_static_test_1',
    accountName: 'Static Test',
  });

  const composite = createCompositeResolver({ accountResolver, staticResolver });

  // First call hits upstream; second call within cache window uses cache.
  const auth1 = await composite.resolve(TEST_ACCOUNT_TOKEN);
  assert.equal(auth1.mode, 'account');
  assert.equal(auth1.account.id, 'acc_owner_test_1');
  assert.equal(auth1.dataKey.key.length, 32);
  assert.equal(upstreamCalls, 1);

  const auth2 = await composite.resolve(TEST_ACCOUNT_TOKEN);
  assert.equal(auth2.account.id, 'acc_owner_test_1');
  assert.equal(upstreamCalls, 1);

  // reauth() forces cache invalidation and refreshes from upstream.
  const auth3 = await auth2.reauth();
  assert.equal(auth3.keyId, 'key_test_01');
  assert.equal(upstreamCalls, 2);

  // Advance clock past accessExpiresAt - 20_000 -> cache expired -> hits upstream again.
  fakeNow += 105_000;
  await composite.resolve(TEST_ACCOUNT_TOKEN);
  assert.equal(upstreamCalls, 3);

  // Revoked token -> AuthError (401).
  await assert.rejects(() => composite.resolve('mcpk_revoked_token_1234567890'), AuthError);

  // Upstream 503 -> UpstreamError (502).
  await assert.rejects(() => composite.resolve('mcpk_upstream_down_1234567890'), UpstreamError);

  // Static token dispatch (`sec_...`).
  const staticAuth = await composite.resolve(TEST_STATIC_TOKEN);
  assert.equal(staticAuth.mode, 'static');
  assert.equal(staticAuth.account.id, 'acc_static_test_1');
  assert.equal(staticAuth.keyTier, 'external');

  // Wrong static tokens (same length & different length) -> AuthError.
  await assert.rejects(() => composite.resolve('sec_wrong_short'), AuthError);
  await assert.rejects(() => composite.resolve('sec_test_token_1234567890abcdeX'), AuthError);

  // readSecretFile validation.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'visuhive-secret-test-'));
  try {
    const goodPath = path.join(tmpDir, 'good.secret');
    fs.writeFileSync(goodPath, `  ${TEST_STATIC_TOKEN}\n`, 'utf8');
    assert.equal(readSecretFile(goodPath, { label: 'test' }), TEST_STATIC_TOKEN);

    const shortPath = path.join(tmpDir, 'short.secret');
    fs.writeFileSync(shortPath, 'too_short\n', 'utf8');
    assert.throws(() => readSecretFile(shortPath, { label: 'short' }), /at least 16 bytes/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('auth: keyTier parsing, fail-closed normalization, caching, reauth refresh, StaticTokenResolver, and ctx.auth propagation', async () => {
  const fakeNow = 1_700_000_000_000;
  let upstreamCalls = 0;
  let internalTokenTier = 'internal';

  const tierByToken = new Map([
    ['mcpk_tier_external_000001', 'external'],
    ['mcpk_tier_missing_0000001', undefined],
    ['mcpk_tier_unknown_0000001', 'admin'],
    ['mcpk_tier_upper_000000001', 'INTERNAL'],
    ['mcpk_tier_null_0000000001', null],
    ['mcpk_tier_number_00000001', 1],
    ['mcpk_tier_empty_000000001', ''],
  ]);

  const accountResolver = createAccountResolver({
    accountOrigin: 'http://127.0.0.1:8790',
    internalSecret: TEST_INTERNAL_SECRET,
    now: () => fakeNow,
    fetchImpl: async (_url, init) => {
      upstreamCalls += 1;
      const { secret } = JSON.parse(init.body);
      const body = {
        account: { id: 'acc_tier_test_1', name: 'Tier Test' },
        keyId: `key_${secret.slice(-6)}`,
        keyName: 'Tier Key',
        accessToken: 'at_tier_test',
        accessExpiresAt: fakeNow + 120_000,
        dataKey: { keyId: 'dk_tier_1', key: TEST_DATA_KEY_B64 },
      };
      if (secret === 'mcpk_tier_internal_000001') {
        body.keyTier = internalTokenTier;
      } else if (tierByToken.has(secret)) {
        const tierValue = tierByToken.get(secret);
        if (tierValue !== undefined) {
          body.keyTier = tierValue;
        }
      } else {
        return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
      }
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  // 1. Upstream keyTier: 'internal' -> auth.keyTier === 'internal' and cache hit stays consistent.
  const internalAuth1 = await accountResolver.resolve('mcpk_tier_internal_000001');
  assert.equal(internalAuth1.keyTier, 'internal');
  assert.equal(upstreamCalls, 1);

  const internalAuth2 = await accountResolver.resolve('mcpk_tier_internal_000001');
  assert.equal(internalAuth2.keyTier, 'internal');
  assert.equal(upstreamCalls, 1, 'Second resolve within TTL must be served from cache');

  // reauth() picks up tier changes from upstream.
  internalTokenTier = 'external';
  const downgradedAuth = await internalAuth2.reauth();
  assert.equal(downgradedAuth.keyTier, 'external');
  assert.equal(upstreamCalls, 2);

  // Restore internal tier and invalidate to verify re-upgrade.
  internalTokenTier = 'internal';
  accountResolver.invalidate('mcpk_tier_internal_000001');
  const upgradedAuth = await accountResolver.resolve('mcpk_tier_internal_000001');
  assert.equal(upgradedAuth.keyTier, 'internal');
  assert.equal(upstreamCalls, 3);

  // 2. Upstream 'external', omitted, or unknown/non-matching values all fail-closed to 'external'.
  for (const token of tierByToken.keys()) {
    const auth = await accountResolver.resolve(token);
    assert.equal(auth.keyTier, 'external', `Expected fail-closed 'external' for ${token}`);
  }

  // 3. createStaticTokenResolver defaults to 'external', supports 'internal', fail-closed on unknown values.
  const defaultStatic = createStaticTokenResolver({ staticToken: TEST_STATIC_TOKEN });
  assert.equal((await defaultStatic.resolve(TEST_STATIC_TOKEN)).keyTier, 'external');

  const internalStatic = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    keyTier: 'internal',
  });
  assert.equal((await internalStatic.resolve(TEST_STATIC_TOKEN)).keyTier, 'internal');

  const externalStatic = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    keyTier: 'external',
  });
  assert.equal((await externalStatic.resolve(TEST_STATIC_TOKEN)).keyTier, 'external');

  for (const badTier of ['admin', 'INTERNAL', null, 123, true, '']) {
    const fallbackStatic = createStaticTokenResolver({
      staticToken: TEST_STATIC_TOKEN,
      keyTier: badTier,
    });
    assert.equal(
      (await fallbackStatic.resolve(TEST_STATIC_TOKEN)).keyTier,
      'external',
      `Expected fail-closed 'external' for static keyTier=${String(badTier)}`,
    );
  }

  // 4. Gateway propagates ctx.auth.keyTier to plugin tools.
  const tierProbeTool = defineTool({
    name: 'assistant_probe_tier',
    description: 'Returns ctx.auth.keyTier.',
    mode: 'read',
    inputSchema: { type: 'object', properties: {} },
    async handler(_args, ctx) {
      return `tier:${ctx.auth.keyTier}`;
    },
  });

  const srv = await startGatewayServer({
    resolver: accountResolver,
    plugins: [{ namespace: 'assistant', tools: [tierProbeTool] }],
    log: () => {},
  });
  try {
    const internalRes = await postJson(
      `${srv.baseUrl}/assistant`,
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'assistant_probe_tier', arguments: {} } },
      { authorization: 'Bearer mcpk_tier_internal_000001' },
    );
    assert.equal(internalRes.status, 200);
    assert.equal(internalRes.json.result.content[0].text, 'tier:internal');

    const externalRes = await postJson(
      `${srv.baseUrl}/assistant`,
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'assistant_probe_tier', arguments: {} } },
      { authorization: 'Bearer mcpk_tier_missing_0000001' },
    );
    assert.equal(externalRes.status, 200);
    assert.equal(externalRes.json.result.content[0].text, 'tier:external');
  } finally {
    await srv.close();
  }
});

test('gateway: 6 URL routes, namespace isolation, HTTP status codes (healthz/404/405/401/413/429), and sanitized access logs', async () => {
  const logs = [];

  const assistantTool = defineTool({
    name: 'assistant_echo_note',
    description: 'Assistant-only read tool.',
    mode: 'read',
    inputSchema: {
      type: 'object',
      required: ['secret_note'],
      properties: {
        secret_note: { type: 'string' },
      },
    },
    async handler(args, ctx) {
      return `assistant(${ctx.route}): ${args.secret_note}`;
    },
  });

  const studioTool = defineTool({
    name: 'studio_read_canvas',
    description: 'Studio-only read tool.',
    mode: 'read',
    inputSchema: {
      type: 'object',
      properties: {},
    },
    async handler(_args, ctx) {
      return `studio(${ctx.route}): ${ctx.studioTag}`;
    },
  });

  const staticResolver = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    accountId: 'acc_owner_test_1',
    accountName: 'Owner Test',
  });

  const srv = await startGatewayServer({
    resolver: staticResolver,
    rateLimiter: createRateLimiter({ limitPerMin: 50 }),
    maxBodyBytes: 2048,
    log: (entry) => logs.push(entry),
    plugins: [
      {
        namespace: 'assistant',
        instructions: 'ASSISTANT_INSTRUCTIONS_BLOCK',
        tools: [assistantTool],
      },
      {
        namespace: 'studio',
        instructions: 'STUDIO_INSTRUCTIONS_BLOCK',
        tools: [studioTool],
        createContext: () => ({ studioTag: 'canvas-v1' }),
      },
    ],
  });

  try {
    // GET /healthz
    const health = await fetch(`${srv.baseUrl}/healthz`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true });

    // 404 on /.well-known/oauth-protected-resource and unknown paths
    const wellKnown = await fetch(`${srv.baseUrl}/.well-known/oauth-protected-resource`);
    assert.equal(wellKnown.status, 404);
    assert.deepEqual(await wellKnown.json(), { error: 'not-found' });

    const unknown = await fetch(`${srv.baseUrl}/unknown/nested/path`);
    assert.equal(unknown.status, 404);

    // 405 on GET /<token> and GET /assistant/<token>
    const getAll = await fetch(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`);
    assert.equal(getAll.status, 405);
    assert.equal(getAll.headers.get('allow'), 'POST');
    const getAllJson = await getAll.json();
    assert.equal(getAllJson.jsonrpc, '2.0');
    assert.ok(getAllJson.error);

    const getAssistant = await fetch(`${srv.baseUrl}/assistant/${TEST_STATIC_TOKEN}`);
    assert.equal(getAssistant.status, 405);
    assert.equal(getAssistant.headers.get('allow'), 'POST');

    // 401 on invalid token format and wrong token
    const badFormat = await postJson(`${srv.baseUrl}/short`, { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(badFormat.status, 401);

    const wrongToken = await postJson(`${srv.baseUrl}/sec_invalid_token_1234567890abc`, {
      jsonrpc: '2.0',
      id: 1,
      method: 'ping',
    });
    assert.equal(wrongToken.status, 401);

    // Verify all 6 supported URL route shapes and namespace isolation.
    const routeCases = [
      { path: `/${TEST_STATIC_TOKEN}`, expectedRoute: 'all', expectAssistant: true, expectStudio: true },
      { path: `/?token=${TEST_STATIC_TOKEN}`, expectedRoute: 'all', expectAssistant: true, expectStudio: true },
      { path: `/assistant/${TEST_STATIC_TOKEN}`, expectedRoute: 'assistant', expectAssistant: true, expectStudio: false },
      { path: `/assistant?token=${TEST_STATIC_TOKEN}`, expectedRoute: 'assistant', expectAssistant: true, expectStudio: false },
      { path: `/studio/${TEST_STATIC_TOKEN}`, expectedRoute: 'studio', expectAssistant: false, expectStudio: true },
      { path: `/studio/?token=${TEST_STATIC_TOKEN}`, expectedRoute: 'studio', expectAssistant: false, expectStudio: true },
    ];

    for (const tc of routeCases) {
      const initRes = await postJson(`${srv.baseUrl}${tc.path}`, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18' },
      });
      assert.equal(initRes.status, 200);
      assert.equal(initRes.json.result.protocolVersion, '2025-06-18');
      assert.equal(initRes.json.result.serverInfo.name, 'visuhive-mcp');

      const instructions = initRes.json.result.instructions || '';
      assert.equal(instructions.includes('ASSISTANT_INSTRUCTIONS_BLOCK'), tc.expectAssistant);
      assert.equal(instructions.includes('STUDIO_INSTRUCTIONS_BLOCK'), tc.expectStudio);

      const listRes = await postJson(`${srv.baseUrl}${tc.path}`, {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      });
      assert.equal(listRes.status, 200);
      const toolNames = listRes.json.result.tools.map((t) => t.name);
      assert.ok(toolNames.includes('visuhive_gateway_info'));
      assert.equal(toolNames.includes('assistant_echo_note'), tc.expectAssistant);
      assert.equal(toolNames.includes('studio_read_canvas'), tc.expectStudio);

      // Verify read-only annotations on tools/list output.
      const infoDef = listRes.json.result.tools.find((t) => t.name === 'visuhive_gateway_info');
      assert.equal(infoDef.annotations.readOnlyHint, true);
      assert.equal(infoDef.annotations.destructiveHint, false);

      // Call visuhive_gateway_info and check reported route.
      const infoCall = await postJson(`${srv.baseUrl}${tc.path}`, {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'visuhive_gateway_info', arguments: {} },
      });
      assert.equal(infoCall.status, 200);
      assert.equal(infoCall.json.result.structuredContent.route, tc.expectedRoute);
    }

    // Calling studio tool on /assistant route must be rejected with -32602.
    const crossRoute = await postJson(`${srv.baseUrl}/assistant/${TEST_STATIC_TOKEN}`, {
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'studio_read_canvas', arguments: {} },
    });
    assert.equal(crossRoute.status, 200);
    assert.equal(crossRoute.json.error.code, -32602);

    // Calling assistant tool with sensitive argument to verify log redaction.
    const sensitiveArg = 'TOP_SECRET_USER_ARGUMENT_DO_NOT_LOG_987654';
    const callOk = await postJson(`${srv.baseUrl}/assistant/${TEST_STATIC_TOKEN}`, {
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'assistant_echo_note', arguments: { secret_note: sensitiveArg } },
    });
    assert.equal(callOk.status, 200);
    assert.match(callOk.json.result.content[0].text, new RegExp(sensitiveArg));

    // Batch JSON-RPC and notification-only (202).
    const notif = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, {
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    assert.equal(notif.status, 202);
    assert.equal(notif.text, '');

    const batch = await postJson(`${srv.baseUrl}/studio/${TEST_STATIC_TOKEN}`, [
      { jsonrpc: '2.0', id: 'p1', method: 'ping' },
      { jsonrpc: '2.0', id: 's1', method: 'tools/call', params: { name: 'studio_read_canvas', arguments: {} } },
    ]);
    assert.equal(batch.status, 200);
    assert.equal(batch.json.length, 2);
    assert.deepEqual(batch.json[0].result, {});
    assert.equal(batch.json[1].result.content[0].text, 'studio(studio): canvas-v1');

    // Empty JSON-RPC batch -> 400.
    const emptyBatch = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, []);
    assert.equal(emptyBatch.status, 400);

    // 413 Payload Too Large.
    const huge = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, {
      jsonrpc: '2.0',
      id: 11,
      method: 'ping',
      params: { pad: 'x'.repeat(3000) },
    });
    assert.equal(huge.status, 413);

    // Verify sanitized access logs NEVER contain raw tokens or tool argument values.
    const serializedLogs = JSON.stringify(logs);
    assert.ok(logs.length > 0);
    assert.equal(serializedLogs.includes(TEST_STATIC_TOKEN), false, 'Access log must never contain raw token');
    assert.equal(serializedLogs.includes(sensitiveArg), false, 'Access log must never contain raw tool arguments');
    assert.equal(serializedLogs.includes('?token='), false, 'Access log must never contain query string');
  } finally {
    await srv.close();
  }
});

test('gateway: 429 rate limiting with Retry-After header', async () => {
  const staticResolver = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    accountId: 'acc_owner_test_1',
  });

  const srv = await startGatewayServer({
    resolver: staticResolver,
    rateLimiter: createRateLimiter({ limitPerMin: 2 }),
    log: () => {},
  });

  try {
    const r1 = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, { jsonrpc: '2.0', id: 1, method: 'ping' });
    const r2 = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, { jsonrpc: '2.0', id: 2, method: 'ping' });
    const r3 = await postJson(`${srv.baseUrl}/${TEST_STATIC_TOKEN}`, { jsonrpc: '2.0', id: 3, method: 'ping' });
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 429);
    assert.ok(Number(r3.headers.get('retry-after')) >= 1);
  } finally {
    await srv.close();
  }
});

test('server.mjs createApp: validates auth config and refuses GitHub connector without GITHUB_ALLOWED_ACCOUNTS', async () => {
  await assert.rejects(
    () => createApp({ env: {}, loadDynamicPlugins: false }),
    /No authentication backend configured/,
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'visuhive-app-test-'));
  try {
    const tokenFile = path.join(tmpDir, 'static.secret');
    const patFile = path.join(tmpDir, 'github.pat');
    fs.writeFileSync(tokenFile, `${TEST_STATIC_TOKEN}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(patFile, 'pat_test_placeholder_token_1234567890\n', { encoding: 'utf8', mode: 0o600 });

    const warnings = [];
    const app = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        GITHUB_PAT_FILE: patFile,
        // Intentionally omit GITHUB_ALLOWED_ACCOUNTS
      },
      loadDynamicPlugins: false,
      log: () => {},
      warn: (msg) => warnings.push(msg),
    });

    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /GITHUB_ALLOWED_ACCOUNTS/);
    assert.equal(app.plugins.some((p) => p.namespace === 'github'), false);

    const started = await app.start({ host: '127.0.0.1', port: 0 });
    try {
      const res = await postJson(`${started.url}/${TEST_STATIC_TOKEN}`, {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.result.tools.some((t) => t.name.startsWith('github_')), false);
    } finally {
      await app.close();
    }

    // Dynamic plugin loading via ASSISTANT_PLUGIN_MODULE.
    const sdkEntryUrl = new URL('../src/index.mjs', import.meta.url).href;
    const dynPluginPath = path.join(tmpDir, 'mock-assistant-plugin.mjs');
    fs.writeFileSync(
      dynPluginPath,
      [
        `import { defineTool } from ${JSON.stringify(sdkEntryUrl)};`,
        'export function createAssistantPlugin() {',
        '  return {',
        '    namespace: "assistant",',
        '    tools: [',
        '      defineTool({',
        '        name: "dyn_assistant_ping",',
        '        description: "Dynamically loaded assistant tool.",',
        '        mode: "read",',
        '        inputSchema: { type: "object", properties: {} },',
        '        async handler() { return "dyn-pong"; },',
        '      }),',
        '    ],',
        '  };',
        '}',
      ].join('\n'),
      'utf8',
    );

    const dynApp = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        ASSISTANT_PLUGIN_MODULE: dynPluginPath,
        STUDIO_PLUGIN_MODULE: path.join(tmpDir, 'nonexistent-studio-plugin.mjs'),
      },
      loadDynamicPlugins: true,
      log: () => {},
    });
    const dynStarted = await dynApp.start({ host: '127.0.0.1', port: 0 });
    try {
      const assistantRes = await postJson(`${dynStarted.url}/assistant/${TEST_STATIC_TOKEN}`, {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'dyn_assistant_ping', arguments: {} },
      });
      assert.equal(assistantRes.status, 200);
      assert.equal(assistantRes.json.result.content[0].text, 'dyn-pong');

      const studioRes = await postJson(`${dynStarted.url}/studio/${TEST_STATIC_TOKEN}`, {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      });
      assert.equal(studioRes.json.result.tools.some((t) => t.name === 'dyn_assistant_ping'), false);
    } finally {
      await dynApp.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('server.mjs createApp: optional GitHub App permission startup check warns on missing permissions without blocking /healthz', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'visuhive-ghapp-test-'));
  try {
    const tokenFile = path.join(tmpDir, 'static.secret');
    const pemFile = path.join(tmpDir, 'github-app.pem');
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privateKeyPem = privateKey.export({ type: 'pkcs1', format: 'pem' });
    fs.writeFileSync(tokenFile, `${TEST_STATIC_TOKEN}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(pemFile, `${privateKeyPem}\n`, { encoding: 'utf8', mode: 0o600 });

    const warnings = [];
    const logs = [];
    const seenUrls = [];

    const app = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        GITHUB_APP_CLIENT_ID: 'Iv23liGatewayTestApp',
        GITHUB_APP_PRIVATE_KEY_FILE: pemFile,
      },
      loadDynamicPlugins: false,
      fetchImpl: async (url, init) => {
        seenUrls.push({ url, auth: init?.headers?.authorization });
        return new Response(
          JSON.stringify({
            id: 424242,
            slug: 'visuhive-mcp-test',
            permissions: {
              metadata: 'read',
              statuses: 'read',
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
      log: (entry) => logs.push(entry),
      warn: (msg) => warnings.push(msg),
    });

    const started = await app.start({ host: '127.0.0.1', port: 0 });
    try {
      assert.equal(seenUrls.length, 1);
      assert.equal(seenUrls[0].url, 'https://api.github.com/app');
      assert.ok(seenUrls[0].auth?.startsWith('Bearer '));
      assert.equal(warnings.length, 1);
      const parsedWarn = JSON.parse(warnings[0]);
      assert.equal(parsedWarn.level, 'warn');
      assert.equal(parsedWarn.event, 'github_app_permission_warning');
      assert.equal(parsedWarn.appSlug, 'visuhive-mcp-test');
      assert.deepEqual(parsedWarn.missing, ['contents:read', 'issues:write']);
      assert.equal(warnings[0].includes('PRIVATE KEY'), false);

      // Gateway remains healthy and serves /healthz normally.
      const health = await fetch(`${started.url}/healthz`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { ok: true });
    } finally {
      await app.close();
    }

    // When all required permissions are present, emits github_app_permission_ok via log and zero warnings.
    const okWarnings = [];
    const okLogs = [];
    const okApp = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        GITHUB_APP_CLIENT_ID: 'Iv23liGatewayTestApp',
        GITHUB_APP_PRIVATE_KEY_FILE: pemFile,
      },
      loadDynamicPlugins: false,
      fetchImpl: async () => new Response(
        JSON.stringify({
          id: 424242,
          slug: 'visuhive-mcp-test',
          permissions: {
            metadata: 'read',
            contents: 'read',
            issues: 'write',
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
      log: (entry) => okLogs.push(entry),
      warn: (msg) => okWarnings.push(msg),
    });

    const okStarted = await okApp.start({ host: '127.0.0.1', port: 0 });
    try {
      assert.equal(okWarnings.length, 0);
      assert.equal(okLogs.length, 1);
      assert.equal(okLogs[0].event, 'github_app_permission_ok');
      assert.equal(okLogs[0].appSlug, 'visuhive-mcp-test');
      assert.equal(okLogs[0].appId, 424242);

      const health = await fetch(`${okStarted.url}/healthz`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { ok: true });
    } finally {
      await okApp.close();
    }

    // Missing/unreadable PEM file warns cleanly without crashing startup or blocking /healthz.
    const badPemWarnings = [];
    const badPemApp = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        GITHUB_APP_ID: '123456',
        GITHUB_APP_PRIVATE_KEY_FILE: path.join(tmpDir, 'does-not-exist.pem'),
      },
      loadDynamicPlugins: false,
      fetchImpl: async () => {
        throw new Error('fetch should not be called when PEM file is unreadable');
      },
      log: () => {},
      warn: (msg) => badPemWarnings.push(msg),
    });
    const badPemStarted = await badPemApp.start({ host: '127.0.0.1', port: 0 });
    try {
      assert.equal(badPemWarnings.length, 1);
      assert.equal(JSON.parse(badPemWarnings[0]).event, 'github_app_check_failed');
      const health = await fetch(`${badPemStarted.url}/healthz`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { ok: true });
    } finally {
      await badPemApp.close();
    }

    // checkGithubApp: false skips startup self-check completely.
    let skippedFetchCalls = 0;
    const skippedApp = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: tokenFile,
        GITHUB_APP_CLIENT_ID: 'Iv23liGatewayTestApp',
        GITHUB_APP_PRIVATE_KEY_FILE: pemFile,
      },
      loadDynamicPlugins: false,
      checkGithubApp: false,
      fetchImpl: async () => {
        skippedFetchCalls += 1;
        return new Response('{}', { status: 200 });
      },
      log: () => {},
      warn: () => {
        throw new Error('warn should not be called when checkGithubApp is false');
      },
    });
    const skippedStarted = await skippedApp.start({ host: '127.0.0.1', port: 0 });
    try {
      assert.equal(skippedFetchCalls, 0);
      const health = await fetch(`${skippedStarted.url}/healthz`);
      assert.equal(health.status, 200);
    } finally {
      await skippedApp.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('gateway: Authorization Bearer header auth across /, /assistant, /studio, malformed/conflicting rejection, and log redaction', async () => {
  const logs = [];
  const assistantTool = defineTool({
    name: 'assistant_bearer_tool',
    description: 'Assistant tool for Bearer tests.',
    mode: 'read',
    inputSchema: { type: 'object', properties: {} },
    async handler(_args, ctx) { return `assistant:${ctx.route}`; },
  });
  const studioTool = defineTool({
    name: 'studio_bearer_tool',
    description: 'Studio tool for Bearer tests.',
    mode: 'read',
    inputSchema: { type: 'object', properties: {} },
    async handler(_args, ctx) { return `studio:${ctx.route}`; },
  });

  const staticResolver = createStaticTokenResolver({
    staticToken: TEST_STATIC_TOKEN,
    accountId: 'acc_owner_test_1',
    accountName: 'Owner Test',
  });

  const srv = await startGatewayServer({
    resolver: staticResolver,
    log: (entry) => logs.push(entry),
    plugins: [
      { namespace: 'assistant', tools: [assistantTool] },
      { namespace: 'studio', tools: [studioTool] },
    ],
  });

  try {
    // Valid Authorization: Bearer <token> (including lowercase bearer) across /, /assistant(/), /studio(/)
    const bearerCases = [
      { path: '/', scheme: 'Bearer', route: 'all', expectAssistant: true, expectStudio: true },
      { path: '/assistant', scheme: 'Bearer', route: 'assistant', expectAssistant: true, expectStudio: false },
      { path: '/assistant/', scheme: 'bearer', route: 'assistant', expectAssistant: true, expectStudio: false },
      { path: '/studio', scheme: 'Bearer', route: 'studio', expectAssistant: false, expectStudio: true },
      { path: '/studio/', scheme: 'bearer', route: 'studio', expectAssistant: false, expectStudio: true },
    ];

    for (const tc of bearerCases) {
      const listRes = await postJson(
        `${srv.baseUrl}${tc.path}`,
        { jsonrpc: '2.0', id: 1, method: 'tools/list' },
        { authorization: `${tc.scheme} ${TEST_STATIC_TOKEN}` },
      );
      assert.equal(listRes.status, 200);
      assert.equal(listRes.headers.get('x-content-type-options'), 'nosniff');
      const names = listRes.json.result.tools.map((t) => t.name);
      assert.equal(names.includes('assistant_bearer_tool'), tc.expectAssistant);
      assert.equal(names.includes('studio_bearer_tool'), tc.expectStudio);

      const infoRes = await postJson(
        `${srv.baseUrl}${tc.path}`,
        { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'visuhive_gateway_info', arguments: {} } },
        { authorization: `${tc.scheme} ${TEST_STATIC_TOKEN}` },
      );
      assert.equal(infoRes.status, 200);
      assert.equal(infoRes.json.result.structuredContent.route, tc.route);
    }

    // GET on tokenless MCP routes returns 405; unknown paths return 404; /healthz returns 200.
    for (const p of ['/', '/assistant', '/studio']) {
      const getRes = await fetch(`${srv.baseUrl}${p}`);
      assert.equal(getRes.status, 405);
      assert.equal(getRes.headers.get('allow'), 'POST');
      assert.equal(getRes.headers.get('x-content-type-options'), 'nosniff');
    }
    const notFoundGet = await fetch(`${srv.baseUrl}/unknown`);
    assert.equal(notFoundGet.status, 404);
    assert.equal(notFoundGet.headers.get('x-content-type-options'), 'nosniff');
    const notFoundPost = await postJson(`${srv.baseUrl}/assistant/a/b`, { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(notFoundPost.status, 404);

    // Malformed Authorization headers -> 401 (never fall back to valid URL token!)
    const malformedHeaders = [
      '',
      'Basic dXNlcjpwYXNz',
      'Bearer',
      'Bearer   ',
      `Bearer ${TEST_STATIC_TOKEN} extra_token`,
      'Bearer short',
    ];
    for (const badHeader of malformedHeaders) {
      const res = await postJson(
        `${srv.baseUrl}/${TEST_STATIC_TOKEN}`,
        { jsonrpc: '2.0', id: 1, method: 'ping' },
        { authorization: badHeader },
      );
      assert.equal(res.status, 401, `Expected 401 for malformed Authorization: ${JSON.stringify(badHeader)}`);
      assert.equal(res.json.error.code, -32001);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    }

    // Conflicting Bearer header vs URL path token or ?token= -> 401
    const otherToken = 'sec_other_valid_format_token_999999';
    const conflictPath = await postJson(
      `${srv.baseUrl}/${otherToken}`,
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { authorization: `Bearer ${TEST_STATIC_TOKEN}` },
    );
    assert.equal(conflictPath.status, 401);
    assert.equal(conflictPath.json.error.code, -32001);

    const conflictQuery = await postJson(
      `${srv.baseUrl}/assistant?token=${otherToken}`,
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { authorization: `Bearer ${TEST_STATIC_TOKEN}` },
    );
    assert.equal(conflictQuery.status, 401);
    assert.equal(conflictQuery.json.error.code, -32001);

    // Matching Bearer header + URL path token or ?token= -> 200
    const matchPath = await postJson(
      `${srv.baseUrl}/assistant/${TEST_STATIC_TOKEN}`,
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { authorization: `Bearer ${TEST_STATIC_TOKEN}` },
    );
    assert.equal(matchPath.status, 200);

    const matchQuery = await postJson(
      `${srv.baseUrl}/studio?token=${TEST_STATIC_TOKEN}`,
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { authorization: `Bearer ${TEST_STATIC_TOKEN}` },
    );
    assert.equal(matchQuery.status, 200);

    // Notification-only 202 and /healthz also carry x-content-type-options: nosniff
    const notif = await postJson(
      `${srv.baseUrl}/`,
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { authorization: `Bearer ${TEST_STATIC_TOKEN}` },
    );
    assert.equal(notif.status, 202);
    assert.equal(notif.headers.get('x-content-type-options'), 'nosniff');

    const health = await fetch(`${srv.baseUrl}/healthz`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');

    // Access logs must NEVER contain raw Bearer token
    const serializedLogs = JSON.stringify(logs);
    assert.equal(serializedLogs.includes(TEST_STATIC_TOKEN), false);
    assert.equal(serializedLogs.includes(otherToken), false);
  } finally {
    await srv.close();
  }
});

test('auth: AccountResolver 401 negative cache TTL, 503 non-caching, invalidate(), and isolation from positive cache', async () => {
  let fakeNow = 1_700_000_000_000;
  let fetchCalls = 0;

  const resolver = createAccountResolver({
    accountOrigin: 'http://127.0.0.1:8790',
    internalSecret: TEST_INTERNAL_SECRET,
    negativeTtlMs: 5_000,
    maxNegativeEntries: 10,
    now: () => fakeNow,
    fetchImpl: async (_url, init) => {
      fetchCalls += 1;
      const { secret } = JSON.parse(init.body);
      if (secret === TEST_ACCOUNT_TOKEN) {
        return new Response(
          JSON.stringify({
            account: { id: 'acc_valid_1', name: 'Valid' },
            keyId: 'key_valid_1',
            keyName: 'Valid Key',
            accessToken: 'at_valid',
            accessExpiresAt: fakeNow + 120_000,
            dataKey: { keyId: 'dk_1', key: TEST_DATA_KEY_B64 },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (secret.startsWith('mcpk_503_')) {
        return new Response('Service Unavailable', { status: 503 });
      }
      return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
    },
  });

  // Prime positive cache with valid token
  const validAuth = await resolver.resolve(TEST_ACCOUNT_TOKEN);
  assert.equal(validAuth.account.id, 'acc_valid_1');
  assert.equal(fetchCalls, 1);
  assert.equal(resolver.cacheSize, 1);

  // Repeated 401 for same invalid token within negativeTtlMs only triggers 1 upstream fetch
  const invalidTok = 'mcpk_invalid_cached_000001';
  await assert.rejects(() => resolver.resolve(invalidTok), AuthError);
  await assert.rejects(() => resolver.resolve(invalidTok), AuthError);
  await assert.rejects(() => resolver.resolve(invalidTok), AuthError);
  assert.equal(fetchCalls, 2);
  assert.equal(resolver.negativeCacheSize, 1);

  // invalidate() clears negative cache so next call hits upstream
  resolver.invalidate(invalidTok);
  assert.equal(resolver.negativeCacheSize, 0);
  await assert.rejects(() => resolver.resolve(invalidTok), AuthError);
  assert.equal(fetchCalls, 3);
  assert.equal(resolver.negativeCacheSize, 1);

  // Advancing past negativeTtlMs expires negative cache entry
  fakeNow += 6_000;
  await assert.rejects(() => resolver.resolve(invalidTok), AuthError);
  assert.equal(fetchCalls, 4);

  // 503 UpstreamError is NOT negative-cached
  const err503Tok = 'mcpk_503_error_token_00001';
  await assert.rejects(() => resolver.resolve(err503Tok), UpstreamError);
  await assert.rejects(() => resolver.resolve(err503Tok), UpstreamError);
  assert.equal(fetchCalls, 6);

  // Flooding maxNegativeEntries + 10 invalid tokens does NOT evict cached valid 200 token
  for (let i = 0; i < 20; i += 1) {
    await assert.rejects(() => resolver.resolve(`mcpk_flood_invalid_${String(i).padStart(6, '0')}`), AuthError);
  }
  assert.ok(resolver.negativeCacheSize <= 10, `negativeCacheSize should stay bounded at <= 10, got ${resolver.negativeCacheSize}`);
  assert.equal(resolver.cacheSize, 1, 'Positive cache must remain untouched by 401 floods');

  const fetchCallsBeforeValidRecheck = fetchCalls;
  const cachedAgain = await resolver.resolve(TEST_ACCOUNT_TOKEN);
  assert.equal(cachedAgain.account.id, 'acc_valid_1');
  assert.equal(fetchCalls, fetchCallsBeforeValidRecheck, 'Valid token must still be served from positive cache');
});

test('gateway: pre-auth IP and global rate limiting blocks random-token floods before resolver and enforces trustProxy rules', async () => {
  // 1. Pre-auth IP limiter stops synthetic random-token floods BEFORE resolver.resolve or per-token bucket allocation
  {
    let resolveCalls = 0;
    let tokenLimiterChecks = 0;
    const baseTokenLimiter = createRateLimiter({ limitPerMin: 100 });
    const spyTokenLimiter = {
      check(k) {
        tokenLimiterChecks += 1;
        return baseTokenLimiter.check(k);
      },
      reset() { baseTokenLimiter.reset(); },
    };

    const srv = await startGatewayServer({
      resolver: {
        async resolve() {
          resolveCalls += 1;
          throw new AuthError();
        },
      },
      rateLimiter: spyTokenLimiter,
      preAuthRateLimitPerMin: 3,
      globalPreAuthRateLimitPerMin: 100,
      trustProxy: false,
      log: () => {},
    });

    try {
      for (let i = 0; i < 3; i += 1) {
        const res = await postJson(
          `${srv.baseUrl}/mcpk_random_flood_${String(i).padStart(10, '0')}`,
          { jsonrpc: '2.0', id: i, method: 'ping' },
          // Spoofed X-Forwarded-For must be ignored when trustProxy: false
          { 'x-forwarded-for': `198.51.100.${i + 1}` },
        );
        assert.equal(res.status, 401);
      }
      assert.equal(resolveCalls, 3);
      assert.equal(tokenLimiterChecks, 3);

      // 4th request with a DIFFERENT spoofed X-Forwarded-For is still blocked by loopback IP bucket!
      const blocked = await postJson(
        `${srv.baseUrl}/mcpk_random_flood_9999999999`,
        { jsonrpc: '2.0', id: 99, method: 'ping' },
        { 'x-forwarded-for': '203.0.113.250' },
      );
      assert.equal(blocked.status, 429);
      assert.ok(Number(blocked.headers.get('retry-after')) >= 1);
      assert.equal(blocked.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(resolveCalls, 3, 'resolver.resolve must NOT be called after pre-auth rate limit');
      assert.equal(tokenLimiterChecks, 3, 'per-token rate limiter must NOT allocate buckets after pre-auth rate limit');
    } finally {
      await srv.close();
    }
  }

  // 2. trustProxy: true from loopback honors X-Forwarded-For (and X-Real-IP fallback) and enforces global limit
  {
    const srv = await startGatewayServer({
      resolver: createStaticTokenResolver({ staticToken: TEST_STATIC_TOKEN, accountId: 'acc_1' }),
      preAuthRateLimitPerMin: 2,
      globalPreAuthRateLimitPerMin: 3,
      trustProxy: true,
      log: () => {},
    });

    try {
      // Client A via X-Forwarded-For uses its 2-request IP budget
      const a1 = await postJson(`${srv.baseUrl}/`, { jsonrpc: '2.0', id: 1, method: 'ping' }, {
        authorization: `Bearer ${TEST_STATIC_TOKEN}`,
        'x-forwarded-for': '198.51.100.10, 127.0.0.1',
      });
      const a2 = await postJson(`${srv.baseUrl}/`, { jsonrpc: '2.0', id: 2, method: 'ping' }, {
        authorization: `Bearer ${TEST_STATIC_TOKEN}`,
        'x-forwarded-for': '198.51.100.10, 127.0.0.1',
      });
      const a3 = await postJson(`${srv.baseUrl}/`, { jsonrpc: '2.0', id: 3, method: 'ping' }, {
        authorization: `Bearer ${TEST_STATIC_TOKEN}`,
        'x-forwarded-for': '198.51.100.10',
      });
      assert.equal(a1.status, 200);
      assert.equal(a2.status, 200);
      assert.equal(a3.status, 429);

      // Client B via X-Real-IP gets its own IP bucket -> 3rd global request succeeds
      const b1 = await postJson(`${srv.baseUrl}/`, { jsonrpc: '2.0', id: 4, method: 'ping' }, {
        authorization: `Bearer ${TEST_STATIC_TOKEN}`,
        'x-real-ip': '198.51.100.20',
      });
      assert.equal(b1.status, 200);

      // Client C hits the global pre-auth cap (3/min) -> 429
      const c1 = await postJson(`${srv.baseUrl}/`, { jsonrpc: '2.0', id: 5, method: 'ping' }, {
        authorization: `Bearer ${TEST_STATIC_TOKEN}`,
        'x-forwarded-for': '198.51.100.30',
      });
      assert.equal(c1.status, 429);
      assert.ok(Number(c1.headers.get('retry-after')) >= 1);
    } finally {
      await srv.close();
    }
  }

  // 3. trustProxy: true ignores spoofed X-Forwarded-For when socket peer is non-loopback
  {
    const gateway = createMcpGateway({
      resolver: createStaticTokenResolver({ staticToken: TEST_STATIC_TOKEN, accountId: 'acc_1' }),
      preAuthRateLimitPerMin: 1,
      globalPreAuthRateLimitPerMin: 100,
      trustProxy: true,
      log: () => {},
    });

    async function invokeMock(remoteAddress, xff) {
      let statusCode = 0;
      const bodyStr = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
      const req = {
        method: 'POST',
        url: '/',
        headers: {
          authorization: `Bearer ${TEST_STATIC_TOKEN}`,
          'content-type': 'application/json',
          'x-forwarded-for': xff,
        },
        socket: { remoteAddress },
        resume() {},
        async *[Symbol.asyncIterator]() {
          yield Buffer.from(bodyStr, 'utf8');
        },
      };
      const res = {
        headersSent: false,
        writeHead(code) {
          statusCode = code;
          this.headersSent = true;
        },
        end() {},
      };
      await gateway(req, res);
      return statusCode;
    }

    assert.equal(await invokeMock('203.0.113.9', '198.51.100.1'), 200);
    // Same non-loopback peer spoofing a different X-Forwarded-For is still rate-limited!
    assert.equal(await invokeMock('203.0.113.9', '198.51.100.2'), 429);
  }
});

test('server.mjs createApp: HTTP timeouts, ACCOUNT_ORIGIN plaintext warning, POSIX file mode warnings, and sanitized file read errors', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'visuhive-hardening-test-'));
  try {
    const cleanTokenFile = path.join(tmpDir, 'clean.secret');
    const cleanInternalFile = path.join(tmpDir, 'internal.secret');
    const cleanPemFile = path.join(tmpDir, 'clean.pem');
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privateKeyPem = privateKey.export({ type: 'pkcs1', format: 'pem' });

    fs.writeFileSync(cleanTokenFile, `${TEST_STATIC_TOKEN}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(cleanInternalFile, `${TEST_INTERNAL_SECRET}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(cleanPemFile, `${privateKeyPem}\n`, { encoding: 'utf8', mode: 0o600 });

    // 1. Default HTTP timeouts on app.server + no warnings for 0600 files & loopback http:// ACCOUNT_ORIGIN
    {
      const warnings = [];
      const app = await createApp({
        env: {
          MCP_INTERNAL_SECRET_FILE: cleanInternalFile,
          ACCOUNT_ORIGIN: 'http://127.0.0.1:8790',
          MCP_STATIC_TOKEN_FILE: cleanTokenFile,
        },
        loadDynamicPlugins: false,
        log: () => {},
        warn: (msg) => warnings.push(msg),
      });
      assert.equal(app.server.keepAliveTimeout, 5_000);
      assert.equal(app.server.headersTimeout, 15_000);
      assert.equal(app.server.requestTimeout, 60_000);
      assert.equal(warnings.length, 0);
    }

    // 2. Custom HTTP timeouts (including clamping headersTimeout > keepAliveTimeout) + no warning for https:// ACCOUNT_ORIGIN
    {
      const warnings = [];
      const app = await createApp({
        env: {
          MCP_INTERNAL_SECRET_FILE: cleanInternalFile,
          ACCOUNT_ORIGIN: 'https://accounts.example.com',
          MCP_KEEP_ALIVE_TIMEOUT_MS: '20000',
          MCP_HEADERS_TIMEOUT_MS: '10000',
          MCP_REQUEST_TIMEOUT_MS: '90000',
        },
        loadDynamicPlugins: false,
        log: () => {},
        warn: (msg) => warnings.push(msg),
      });
      assert.equal(app.server.keepAliveTimeout, 20_000);
      assert.equal(app.server.headersTimeout, 21_000);
      assert.equal(app.server.requestTimeout, 90_000);
      assert.equal(warnings.length, 0);
    }

    // 3. Non-loopback plaintext http:// ACCOUNT_ORIGIN emits a clear security warning
    {
      const warnings = [];
      await createApp({
        env: {
          MCP_INTERNAL_SECRET_FILE: cleanInternalFile,
          ACCOUNT_ORIGIN: 'http://accounts.example.com:8790',
        },
        loadDynamicPlugins: false,
        log: () => {},
        warn: (msg) => warnings.push(msg),
      });
      assert.equal(warnings.length, 1);
      assert.match(warnings[0], /ACCOUNT_ORIGIN/);
      assert.match(warnings[0], /http:\/\//);
    }

    // 4. Permissive 0644 secret & PEM files trigger mode warnings (0600 and 0400 do not)
    if (process.platform !== 'win32') {
      const looseSecretFile = path.join(tmpDir, 'loose.secret');
      const loosePemFile = path.join(tmpDir, 'loose.pem');
      const readonlySecretFile = path.join(tmpDir, 'readonly.secret');
      fs.writeFileSync(looseSecretFile, `${TEST_STATIC_TOKEN}\n`, 'utf8');
      fs.chmodSync(looseSecretFile, 0o644);
      fs.writeFileSync(loosePemFile, `${privateKeyPem}\n`, 'utf8');
      fs.chmodSync(loosePemFile, 0o644);
      fs.writeFileSync(readonlySecretFile, `${TEST_STATIC_TOKEN}\n`, 'utf8');
      fs.chmodSync(readonlySecretFile, 0o400);

      const roWarnings = [];
      readSecretFile(readonlySecretFile, { label: 'RO_SECRET', warn: (msg) => roWarnings.push(msg) });
      assert.equal(roWarnings.length, 0, '0400 file must not trigger permissive mode warning');

      const warnings = [];
      const app = await createApp({
        env: {
          MCP_STATIC_TOKEN_FILE: looseSecretFile,
          GITHUB_APP_CLIENT_ID: 'Iv23liModeTestApp',
          GITHUB_APP_PRIVATE_KEY_FILE: loosePemFile,
        },
        loadDynamicPlugins: false,
        fetchImpl: async () => new Response(
          JSON.stringify({
            id: 1,
            slug: 'mode-test',
            permissions: { contents: 'read', issues: 'write' },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
        log: () => {},
        warn: (msg) => warnings.push(msg),
      });

      await app.start({ host: '127.0.0.1', port: 0 });
      try {
        assert.equal(warnings.length, 2);
        assert.match(warnings[0], /MCP_STATIC_TOKEN_FILE.*0644/);
        assert.match(warnings[1], /GITHUB_APP_PRIVATE_KEY_FILE.*0644/);
        assert.equal(warnings.join('\n').includes(looseSecretFile), false, 'Warning must not leak full file path');
        assert.equal(warnings.join('\n').includes(loosePemFile), false, 'Warning must not leak full PEM path');
        assert.equal(warnings.join('\n').includes(TEST_STATIC_TOKEN), false, 'Warning must not leak secret value');
      } finally {
        await app.close();
      }
    }

    // 5. Unreadable secret & PEM files omit full filesystem paths from error messages
    const missingSecretPath = path.join(tmpDir, 'nonexistent-secret-xyz.secret');
    assert.throws(
      () => readSecretFile(missingSecretPath, { label: 'MCP_STATIC_TOKEN_FILE' }),
      (err) => {
        assert.match(err.message, /Failed to read MCP_STATIC_TOKEN_FILE file \(ENOENT\)/);
        assert.equal(err.message.includes(missingSecretPath), false, 'Error must not leak raw file path');
        assert.equal(err.message.includes(tmpDir), false, 'Error must not leak temp directory path');
        return true;
      },
    );

    const missingPemPath = path.join(tmpDir, 'nonexistent-key-xyz.pem');
    const pemWarnings = [];
    const missingPemApp = await createApp({
      env: {
        MCP_STATIC_TOKEN_FILE: cleanTokenFile,
        GITHUB_APP_CLIENT_ID: 'Iv23liMissingPemApp',
        GITHUB_APP_PRIVATE_KEY_FILE: missingPemPath,
      },
      loadDynamicPlugins: false,
      log: () => {},
      warn: (msg) => pemWarnings.push(msg),
    });
    await missingPemApp.start({ host: '127.0.0.1', port: 0 });
    try {
      assert.equal(pemWarnings.length, 1);
      const parsed = JSON.parse(pemWarnings[0]);
      assert.equal(parsed.event, 'github_app_check_failed');
      assert.match(parsed.message, /Failed to read GITHUB_APP_PRIVATE_KEY_FILE \(ENOENT\)/);
      assert.equal(parsed.message.includes(missingPemPath), false, 'PEM error must not leak raw file path');
      assert.equal(parsed.message.includes(tmpDir), false, 'PEM error must not leak temp directory path');
    } finally {
      await missingPemApp.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
