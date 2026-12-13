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

async function postJson(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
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
    fs.writeFileSync(tokenFile, `${TEST_STATIC_TOKEN}\n`, 'utf8');
    fs.writeFileSync(patFile, 'pat_test_placeholder_token_1234567890\n', 'utf8');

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
    fs.writeFileSync(tokenFile, `${TEST_STATIC_TOKEN}\n`, 'utf8');
    fs.writeFileSync(pemFile, `${privateKeyPem}\n`, 'utf8');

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
