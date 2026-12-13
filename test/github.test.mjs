import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import { createGithubPlugin, createMcpGateway } from '../src/index.mjs';

const OWNER_TOKEN = 'mcpk_owner_token_1234567890abcdef';
const OTHER_TOKEN = 'mcpk_other_token_1234567890abcdef';
const MOCK_PAT = 'pat_test_mock_1234567890abcdef';

function createDualUserResolver() {
  return {
    async resolve(token) {
      if (token === OWNER_TOKEN) {
        return {
          mode: 'account',
          account: { id: 'acc_owner_test_1', name: 'Owner Test' },
          keyId: 'key_owner_1',
          keyName: 'Owner Key',
          accessToken: 'at_owner',
          dataKey: null,
          reauth: async () => { throw new Error('not used'); },
        };
      }
      if (token === OTHER_TOKEN) {
        return {
          mode: 'account',
          account: { id: 'acc_other_test_2', name: 'Other Test' },
          keyId: 'key_other_2',
          keyName: 'Other Key',
          accessToken: 'at_other',
          dataKey: null,
          reauth: async () => { throw new Error('not used'); },
        };
      }
      throw Object.assign(new Error('Unauthorized'), { isAuthError: true });
    },
  };
}

function createMockGitHubFetch() {
  const calls = [];

  const largeFileLines = Array.from({ length: 1500 }, (_, i) => `const line_${i + 1} = "${'x'.repeat(60)}";`);
  const largeFileBase64 = Buffer.from(`${largeFileLines.join('\n')}\n`, 'utf8').toString('base64');
  const smallFileBase64 = Buffer.from('alpha\nbeta\ngamma\ndelta\nepsilon\n', 'utf8').toString('base64');
  const binaryBase64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0d, 0x0a, 0x1a]).toString('base64');
  const hugePatch = Array.from({ length: 600 }, (_, i) => `+added line ${i} ${'z'.repeat(120)}`).join('\n');

  async function fetchImpl(rawUrl, init = {}) {
    const url = new URL(rawUrl);
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ method, path: url.pathname, search: url.search, headers: init.headers, body });

    assert.equal(init.headers.authorization, `Bearer ${MOCK_PAT}`);

    const jsonRes = (data, status = 200) => new Response(JSON.stringify(data), {
      status,
      headers: { 'content-type': 'application/json' },
    });

    // 1. /user/repos
    if (method === 'GET' && url.pathname === '/user/repos') {
      return jsonRes([
        {
          full_name: 'test-org/visu-core',
          private: false,
          default_branch: 'main',
          updated_at: '2026-12-10T10:00:00Z',
          description: 'Core repository',
        },
        {
          full_name: 'test-org/visu-docs',
          private: true,
          default_branch: 'main',
          updated_at: '2026-12-09T10:00:00Z',
          description: 'Docs repository',
        },
        {
          full_name: 'other-org/forbidden-repo',
          private: true,
          default_branch: 'main',
          updated_at: '2026-12-11T10:00:00Z',
          description: 'Should be filtered out by allowedRepos',
        },
      ]);
    }

    // 2. /repos/test-org/visu-core (default branch lookup)
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core') {
      return jsonRes({ default_branch: 'main' });
    }

    // 2b. /repos/test-org/visu-core/git/trees/main
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/git/trees/main') {
      return jsonRes({
        truncated: false,
        tree: [
          { path: 'README.md', type: 'blob', size: 120 },
          { path: 'src', type: 'tree' },
          { path: 'src/index.mjs', type: 'blob', size: 420 },
          { path: 'node_modules/pkg/index.js', type: 'blob', size: 999 },
          { path: 'dist/bundle.js', type: 'blob', size: 5000 },
          { path: '.venv/lib/site.py', type: 'blob', size: 200 },
          { path: '.git/HEAD', type: 'blob', size: 20 },
          { path: '__pycache__/mod.pyc', type: 'blob', size: 100 },
          { path: 'coverage/lcov.info', type: 'blob', size: 100 },
        ],
      });
    }

    // 3. /repos/test-org/visu-core/contents/...
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/contents/src/small.txt') {
      return jsonRes({ type: 'file', encoding: 'base64', content: smallFileBase64 });
    }
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/contents/src/large.js') {
      return jsonRes({ type: 'file', encoding: 'base64', content: largeFileBase64 });
    }
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/contents/assets/logo.png') {
      return jsonRes({ type: 'file', encoding: 'base64', content: binaryBase64 });
    }
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/contents/src') {
      return jsonRes([{ name: 'index.mjs', type: 'file' }]);
    }

    // 4. /search/code
    if (method === 'GET' && url.pathname === '/search/code') {
      assert.equal(init.headers.accept, 'application/vnd.github.text-match+json');
      return jsonRes({
        total_count: 2,
        items: [
          {
            path: 'src/index.mjs',
            html_url: 'https://github.com/test-org/visu-core/blob/main/src/index.mjs',
            repository: { full_name: 'test-org/visu-core' },
            text_matches: [{ fragment: 'export function defineTool(spec) {' }],
          },
          {
            path: 'secret.txt',
            html_url: 'https://github.com/other-org/forbidden-repo/blob/main/secret.txt',
            repository: { full_name: 'other-org/forbidden-repo' },
            text_matches: [{ fragment: 'should never appear' }],
          },
        ],
      });
    }

    // 5. /repos/test-org/visu-core/commits
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/commits') {
      return jsonRes([
        {
          sha: '1111111222222233333334444444555555566666',
          commit: {
            author: { name: 'Test Dev', date: '2026-12-12T08:00:00Z' },
            message: 'feat: initial gateway\n\ndetails here',
          },
        },
      ]);
    }

    // 6. /repos/test-org/visu-core/commits/1111111
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/commits/1111111') {
      return jsonRes({
        sha: '1111111222222233333334444444555555566666',
        commit: {
          author: { name: 'Test Dev', email: 'dev@example.com', date: '2026-12-12T08:00:00Z' },
          message: 'feat: add big diff',
        },
        stats: { additions: 600, deletions: 2 },
        files: [
          { filename: 'src/big.mjs', status: 'modified', additions: 590, deletions: 1, patch: hugePatch },
          { filename: 'README.md', status: 'modified', additions: 10, deletions: 1, patch: '@@ -1 +1 @@\n+updated readme' },
        ],
      });
    }

    // 7. /repos/test-org/visu-core/issues
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/issues') {
      return jsonRes([
        {
          number: 12,
          state: 'open',
          title: 'Real bug issue',
          labels: [{ name: 'bug' }],
          updated_at: '2026-12-12T09:00:00Z',
        },
        {
          number: 13,
          state: 'open',
          title: 'Feature PR',
          labels: [{ name: 'enhancement' }],
          updated_at: '2026-12-12T09:30:00Z',
          pull_request: { url: 'https://api.github.com/repos/test-org/visu-core/pulls/13' },
        },
      ]);
    }

    // 8. /repos/test-org/visu-core/issues/12
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/issues/12') {
      return jsonRes({
        number: 12,
        state: 'open',
        title: 'Real bug issue',
        user: { login: 'tester' },
        labels: [{ name: 'bug' }],
        html_url: 'https://github.com/test-org/visu-core/issues/12',
        body: 'Steps to reproduce...',
        comments: 1,
      });
    }
    if (method === 'GET' && url.pathname === '/repos/test-org/visu-core/issues/12/comments') {
      return jsonRes([
        {
          user: { login: 'reviewer' },
          created_at: '2026-12-12T10:00:00Z',
          body: 'Investigating this now.',
        },
      ]);
    }

    // 9. POST /repos/test-org/visu-core/issues
    if (method === 'POST' && url.pathname === '/repos/test-org/visu-core/issues') {
      return jsonRes(
        {
          number: 42,
          title: body.title,
          html_url: 'https://github.com/test-org/visu-core/issues/42',
        },
        201,
      );
    }

    // 10. PATCH /repos/test-org/visu-core/issues/42 & POST .../comments
    if (method === 'PATCH' && url.pathname === '/repos/test-org/visu-core/issues/42') {
      return jsonRes({
        number: 42,
        state: body.state ?? 'open',
        html_url: 'https://github.com/test-org/visu-core/issues/42',
      });
    }
    if (method === 'POST' && url.pathname === '/repos/test-org/visu-core/issues/42/comments') {
      return jsonRes(
        {
          id: 9001,
          body: body.body,
          html_url: 'https://github.com/test-org/visu-core/issues/42#issuecomment-9001',
        },
        201,
      );
    }

    return jsonRes({ message: `Unmocked endpoint: ${method} ${url.pathname}` }, 404);
  }

  return { fetchImpl, calls };
}

async function rpcCall(baseUrl, token, method, params, id = 1) {
  const res = await fetch(`${baseUrl}/${token}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

test('github connector: account allowlist gate hides all 10 tools from non-whitelisted accounts and enforces annotations', async () => {
  const mock = createMockGitHubFetch();
  const githubPlugin = createGithubPlugin({
    pat: MOCK_PAT,
    allowedAccounts: ['acc_owner_test_1'],
    allowedRepos: ['test-org/*'],
    fetchImpl: mock.fetchImpl,
  });

  const gateway = createMcpGateway({
    resolver: createDualUserResolver(),
    plugins: [githubPlugin],
    log: () => {},
  });

  const server = http.createServer(gateway);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Whitelisted account sees all 10 github_* tools with proper annotations.
    const ownerList = await rpcCall(baseUrl, OWNER_TOKEN, 'tools/list');
    const ghTools = ownerList.result.tools.filter((t) => t.name.startsWith('github_'));
    assert.equal(ghTools.length, 10);

    const byName = new Map(ghTools.map((t) => [t.name, t]));
    const readTools = [
      'github_list_repos',
      'github_repo_tree',
      'github_read_file',
      'github_search_code',
      'github_list_commits',
      'github_get_commit',
      'github_list_issues',
      'github_get_issue',
    ];
    for (const name of readTools) {
      const def = byName.get(name);
      assert.ok(def, `Missing tool ${name}`);
      assert.equal(def.annotations.readOnlyHint, true);
      assert.equal(def.annotations.destructiveHint, false);
      assert.equal(def.annotations.openWorldHint, true);
    }

    assert.equal(byName.get('github_create_issue').annotations.readOnlyHint, false);
    assert.equal(byName.get('github_create_issue').annotations.destructiveHint, false);
    assert.equal(byName.get('github_create_issue').annotations.openWorldHint, true);

    assert.equal(byName.get('github_update_issue').annotations.readOnlyHint, false);
    assert.equal(byName.get('github_update_issue').annotations.destructiveHint, true);
    assert.equal(byName.get('github_update_issue').annotations.openWorldHint, true);

    // Non-whitelisted account sees ZERO github_* tools and gets -32602 on direct tools/call.
    const otherList = await rpcCall(baseUrl, OTHER_TOKEN, 'tools/list');
    assert.equal(otherList.result.tools.some((t) => t.name.startsWith('github_')), false);

    const otherCall = await rpcCall(baseUrl, OTHER_TOKEN, 'tools/call', {
      name: 'github_list_repos',
      arguments: {},
    });
    assert.equal(otherCall.error.code, -32602);
    assert.equal(mock.calls.length, 0);
  } finally {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});

test('github connector: all 10 tools, allowedRepos enforcement, tree filtering, 64KB file truncation, binary rejection, and combined update+comment', async () => {
  const mock = createMockGitHubFetch();
  const githubPlugin = createGithubPlugin({
    pat: MOCK_PAT,
    allowedAccounts: ['acc_owner_test_1'],
    allowedRepos: ['test-org/*'],
    fetchImpl: mock.fetchImpl,
  });

  const gateway = createMcpGateway({
    resolver: createDualUserResolver(),
    plugins: [githubPlugin],
    log: () => {},
  });

  const server = http.createServer(gateway);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const callTool = async (name, args) => {
    const res = await rpcCall(baseUrl, OWNER_TOKEN, 'tools/call', { name, arguments: args });
    assert.equal(res.error, undefined, `Unexpected JSON-RPC error for ${name}: ${JSON.stringify(res.error)}`);
    return res.result;
  };

  try {
    // 1. github_list_repos filters out repos outside allowedRepos
    const reposRes = await callTool('github_list_repos', { query: 'visu' });
    assert.equal(reposRes.isError, undefined);
    assert.match(reposRes.content[0].text, /test-org\/visu-core/);
    assert.match(reposRes.content[0].text, /test-org\/visu-docs/);
    assert.equal(reposRes.content[0].text.includes('other-org/forbidden-repo'), false);

    // allowedRepos rejects out-of-whitelist repo BEFORE calling fetchImpl
    const callsBeforeForbidden = mock.calls.length;
    const forbiddenRes = await callTool('github_read_file', {
      owner: 'other-org',
      repo: 'forbidden-repo',
      path: 'README.md',
    });
    assert.equal(forbiddenRes.isError, true);
    assert.match(forbiddenRes.content[0].text, /白名单/);
    assert.equal(mock.calls.length, callsBeforeForbidden);

    // 2. github_repo_tree filters node_modules, dist, .venv, .git, __pycache__, coverage
    const treeRes = await callTool('github_repo_tree', { owner: 'test-org', repo: 'visu-core' });
    assert.equal(treeRes.isError, undefined);
    const treeText = treeRes.content[0].text;
    assert.match(treeText, /README\.md/);
    assert.match(treeText, /src\/index\.mjs/);
    for (const ignored of ['node_modules', 'dist/', '.venv/', '.git/', '__pycache__', 'coverage/']) {
      assert.equal(treeText.includes(ignored), false, `Tree should have filtered out ${ignored}`);
    }

    // 3a. github_read_file slicing + 1-based line numbers
    const sliceRes = await callTool('github_read_file', {
      owner: 'test-org',
      repo: 'visu-core',
      path: 'src/small.txt',
      start_line: 2,
      end_line: 4,
    });
    assert.equal(sliceRes.isError, undefined);
    assert.match(sliceRes.content[0].text, /\s+2 \| beta/);
    assert.match(sliceRes.content[0].text, /\s+4 \| delta/);
    assert.equal(sliceRes.content[0].text.includes('alpha'), false);
    assert.equal(sliceRes.content[0].text.includes('epsilon'), false);

    // 3b. github_read_file >64KB safe truncation with next start_line hint
    const largeRes = await callTool('github_read_file', {
      owner: 'test-org',
      repo: 'visu-core',
      path: 'src/large.js',
    });
    assert.equal(largeRes.isError, undefined);
    const largeText = largeRes.content[0].text;
    assert.ok(Buffer.byteLength(largeText, 'utf8') <= 65536, 'Output must not exceed 64 KB');
    assert.match(largeText, /已截断/);
    assert.match(largeText, /start_line:\s*\d+/);
    assert.match(largeText, /1500/);

    // 3c. github_read_file rejects binary (\0) file
    const binRes = await callTool('github_read_file', {
      owner: 'test-org',
      repo: 'visu-core',
      path: 'assets/logo.png',
    });
    assert.equal(binRes.isError, true);
    assert.match(binRes.content[0].text, /二进制/);

    // 3d. github_read_file on directory suggests github_repo_tree
    const dirRes = await callTool('github_read_file', {
      owner: 'test-org',
      repo: 'visu-core',
      path: 'src',
    });
    assert.equal(dirRes.isError, true);
    assert.match(dirRes.content[0].text, /github_repo_tree/);

    // 4. github_search_code uses text-match accept header and filters disallowed repos
    const searchRes = await callTool('github_search_code', { query: 'defineTool' });
    assert.equal(searchRes.isError, undefined);
    assert.match(searchRes.content[0].text, /test-org\/visu-core\/src\/index\.mjs/);
    assert.match(searchRes.content[0].text, /export function defineTool/);
    assert.equal(searchRes.content[0].text.includes('forbidden-repo'), false);

    // 5. github_list_commits
    const commitsRes = await callTool('github_list_commits', { owner: 'test-org', repo: 'visu-core', limit: 5 });
    assert.equal(commitsRes.isError, undefined);
    assert.match(commitsRes.content[0].text, /1111111/);
    assert.match(commitsRes.content[0].text, /feat: initial gateway/);

    // 6. github_get_commit truncates huge patches and supports file_filter
    const commitRes = await callTool('github_get_commit', {
      owner: 'test-org',
      repo: 'visu-core',
      ref: '1111111',
      max_patch_bytes: 2048,
    });
    assert.equal(commitRes.isError, undefined);
    assert.match(commitRes.content[0].text, /Patch 已截断/);
    assert.match(commitRes.content[0].text, /file_filter/);

    const filteredCommitRes = await callTool('github_get_commit', {
      owner: 'test-org',
      repo: 'visu-core',
      ref: '1111111',
      file_filter: 'README.md',
    });
    assert.equal(filteredCommitRes.isError, undefined);
    assert.match(filteredCommitRes.content[0].text, /\+updated readme/);
    assert.equal(filteredCommitRes.content[0].text.includes('src/big.mjs'), false);

    // 7. github_list_issues excludes PRs by default and includes when include_prs: true
    const issuesOnlyRes = await callTool('github_list_issues', { owner: 'test-org', repo: 'visu-core' });
    assert.match(issuesOnlyRes.content[0].text, /#12/);
    assert.equal(issuesOnlyRes.content[0].text.includes('#13'), false);

    const issuesAndPrsRes = await callTool('github_list_issues', {
      owner: 'test-org',
      repo: 'visu-core',
      include_prs: true,
    });
    assert.match(issuesAndPrsRes.content[0].text, /#12/);
    assert.match(issuesAndPrsRes.content[0].text, /#13/);

    // 8. github_get_issue includes comments
    const issueDetailRes = await callTool('github_get_issue', {
      owner: 'test-org',
      repo: 'visu-core',
      issue_number: 12,
    });
    assert.match(issueDetailRes.content[0].text, /Real bug issue/);
    assert.match(issueDetailRes.content[0].text, /Investigating this now\./);

    // 9. github_create_issue
    const createRes = await callTool('github_create_issue', {
      owner: 'test-org',
      repo: 'visu-core',
      title: 'Add batch engine tests',
      body: 'Automated test issue',
      labels: ['testing'],
    });
    assert.equal(createRes.isError, undefined);
    assert.match(createRes.content[0].text, /#42/);
    assert.match(createRes.content[0].text, /issues\/42/);

    // 10. github_update_issue performs BOTH state PATCH and comment POST in a single tool call
    const beforeUpdateCalls = mock.calls.length;
    const updateRes = await callTool('github_update_issue', {
      owner: 'test-org',
      repo: 'visu-core',
      issue_number: 42,
      state: 'closed',
      state_reason: 'completed',
      comment: 'Closing after verification.',
    });
    assert.equal(updateRes.isError, undefined);
    assert.match(updateRes.content[0].text, /closed/);
    assert.match(updateRes.content[0].text, /issuecomment-9001/);

    const updateCalls = mock.calls.slice(beforeUpdateCalls);
    assert.equal(updateCalls.length, 2);
    assert.equal(updateCalls[0].method, 'PATCH');
    assert.equal(updateCalls[0].path, '/repos/test-org/visu-core/issues/42');
    assert.equal(updateCalls[0].body.state, 'closed');
    assert.equal(updateCalls[1].method, 'POST');
    assert.equal(updateCalls[1].path, '/repos/test-org/visu-core/issues/42/comments');
    assert.equal(updateCalls[1].body.body, 'Closing after verification.');
  } finally {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});

test('github connector: empty allowedAccounts or missing pat hides all tools even for matching account', async () => {
  const noAccounts = createGithubPlugin({ pat: MOCK_PAT, allowedAccounts: [] });
  const noPat = createGithubPlugin({ pat: '', allowedAccounts: ['acc_owner_test_1'] });
  const ctx = { auth: { account: { id: 'acc_owner_test_1' } } };

  for (const t of noAccounts.tools) {
    assert.equal(t.isVisible(ctx), false);
  }
  for (const t of noPat.tools) {
    assert.equal(t.isVisible(ctx), false);
  }
});

test('github connector: per-account ctx.auth.github dynamically enables tools with user token and allowedRepos (PAT + OAuth installation listing)', async () => {
  const seenAuthHeaders = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    seenAuthHeaders.push({ path: u.pathname, auth: init.headers?.authorization });
    if (u.pathname === '/user/installations') {
      return new Response(JSON.stringify({ installations: [{ id: 501 }] }), { status: 200 });
    }
    if (u.pathname === '/user/installations/501/repositories') {
      return new Response(
        JSON.stringify({
          repositories: [
            { full_name: 'alice-dev/app-one', private: true, default_branch: 'main', updated_at: '2026-12-13T00:00:00Z' },
            { full_name: 'other-org/blocked', private: false, default_branch: 'main', updated_at: '2026-12-12T00:00:00Z' },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
  };

  // Plugin created with NO static PAT — strictly driven by per-account ctx.auth.github
  const plugin = createGithubPlugin({ fetchImpl });

  const resolver = {
    async resolve(token) {
      if (token === 'mcpk_alice_connected_00001') {
        return {
          mode: 'account',
          account: { id: 'acc_alice', name: 'alice', groups: [] },
          github: {
            kind: 'oauth',
            login: 'alice-dev',
            token: 'ghu_alice_oauth_token_123456',
            allowedRepos: ['alice-dev/*'],
          },
          keyId: 'k1',
          keyName: 'alice-key',
          accessToken: 'at_1',
          accessExpiresAt: Date.now() + 60_000,
          dataKey: { keyId: 'dk1', key: Buffer.alloc(32, 1) },
          reauth: async () => this.resolve(token),
        };
      }
      if (token === 'mcpk_bob_disconnected_0002') {
        return {
          mode: 'account',
          account: { id: 'acc_bob', name: 'bob', groups: [] },
          github: null,
          keyId: 'k2',
          keyName: 'bob-key',
          accessToken: 'at_2',
          accessExpiresAt: Date.now() + 60_000,
          dataKey: { keyId: 'dk2', key: Buffer.alloc(32, 2) },
          reauth: async () => this.resolve(token),
        };
      }
      throw new Error('unknown');
    },
  };

  const gateway = createMcpGateway({ resolver, plugins: [plugin], log: () => {} });
  const server = http.createServer(gateway);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // Bob (no GitHub connected) sees 0 github_* tools
    const bobList = await rpcCall(baseUrl, 'mcpk_bob_disconnected_0002', 'tools/list');
    assert.equal(bobList.result.tools.filter((t) => t.name.startsWith('github_')).length, 0);

    // Alice (OAuth connected) sees all 10 github_* tools and uses her own ghu_ token + installation repos
    const aliceList = await rpcCall(baseUrl, 'mcpk_alice_connected_00001', 'tools/list');
    assert.equal(aliceList.result.tools.filter((t) => t.name.startsWith('github_')).length, 10);

    const aliceRepos = await rpcCall(baseUrl, 'mcpk_alice_connected_00001', 'tools/call', {
      name: 'github_list_repos',
      arguments: {},
    });
    assert.equal(aliceRepos.result.isError, undefined);
    assert.match(aliceRepos.result.content[0].text, /alice-dev\/app-one/);
    assert.equal(aliceRepos.result.content[0].text.includes('other-org/blocked'), false);
    assert.ok(seenAuthHeaders.every((h) => h.auth === 'Bearer ghu_alice_oauth_token_123456'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
