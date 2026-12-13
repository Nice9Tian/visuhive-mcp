import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import {
  ToolError,
  createBatchWriteEngine,
  createMcpGateway,
  createStaticTokenResolver,
} from '../src/index.mjs';

const TEST_TOKEN = 'sec_test_token_1234567890abcdef';

function assertNoForbiddenCombinators(node, path = '$') {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    node.forEach((item, i) => assertNoForbiddenCombinators(item, `${path}[${i}]`));
    return;
  }
  for (const forbidden of ['oneOf', 'anyOf', 'allOf']) {
    assert.equal(
      Object.prototype.hasOwnProperty.call(node, forbidden),
      false,
      `Found forbidden "${forbidden}" at ${path}`,
    );
  }
  for (const [key, val] of Object.entries(node)) {
    assertNoForbiddenCombinators(val, `${path}.${key}`);
  }
}

test('batch: two-phase prepare -> commit executes atomically in original index order', async () => {
  const events = [];
  const docStore = new Map([['doc_1', 'Hello']]);
  const tableRows = [];

  const docHandler = {
    target: 'notebook',
    ops: ['doc_create', 'doc_append'],
    opProperties: {
      tags: { type: 'array', items: { type: 'string' }, description: '标签列表' },
    },
    description: '文档创建与追加',
    async prepare(entries) {
      events.push(`prepare:notebook:${entries.map((e) => e.index).join(',')}`);
      const staged = new Map(docStore);
      const plan = [];
      for (const { index, op } of entries) {
        if (op.op === 'doc_create') {
          if (!op.id || staged.has(op.id)) {
            throw new ToolError(`第 ${index + 1} 项: 文档 ID 无效或已存在。`);
          }
          staged.set(op.id, op.content ?? '');
          plan.push({ index, action: 'create', id: op.id, content: op.content ?? '' });
        } else if (op.op === 'doc_append') {
          if (!staged.has(op.id)) {
            throw new ToolError(`第 ${index + 1} 项: 找不到文档 ${op.id}。`);
          }
          staged.set(op.id, staged.get(op.id) + (op.text ?? ''));
          plan.push({ index, action: 'append', id: op.id, text: op.text ?? '' });
        }
      }
      return { staged, plan };
    },
    async commit(prepared) {
      events.push('commit:notebook');
      for (const [k, v] of prepared.staged.entries()) {
        docStore.set(k, v);
      }
      return prepared.plan.map((p) => ({
        index: p.index,
        summary: `${p.action} ${p.id}`,
      }));
    },
  };

  const tableHandler = {
    target: 'table',
    ops: ['table_append_rows'],
    description: '表格行追加',
    async prepare(entries) {
      events.push(`prepare:table:${entries.map((e) => e.index).join(',')}`);
      const rowsToAdd = [];
      for (const { index, op } of entries) {
        if (!Array.isArray(op.rows) || op.rows.length === 0) {
          throw new ToolError(`第 ${index + 1} 项: rows 必须是非空数组。`);
        }
        rowsToAdd.push({ index, rows: op.rows });
      }
      return { rowsToAdd };
    },
    async commit(prepared) {
      events.push('commit:table');
      const results = [];
      for (const item of prepared.rowsToAdd) {
        tableRows.push(...item.rows);
        results.push({ index: item.index, summary: `appended ${item.rows.length} row(s)` });
      }
      return { results, summary: `total rows now ${tableRows.length}` };
    },
  };

  const engine = createBatchWriteEngine({ handlers: [docHandler, tableHandler] });

  // Verify Gemini-safe schema and destructive annotations.
  assertNoForbiddenCombinators(engine.tool.inputSchema);
  assert.equal(engine.tool.annotations.readOnlyHint, false);
  assert.equal(engine.tool.annotations.destructiveHint, true);
  assert.equal(engine.tool.annotations.idempotentHint, false);
  assert.equal(engine.tool.annotations.openWorldHint, false);

  const res = await engine.tool.execute(
    {
      operations: [
        { op: 'doc_create', id: 'doc_2', content: 'World' },
        { op: 'table_append_rows', rows: [{ col: 'A' }] },
        { op: 'doc_append', id: 'doc_2', text: '!' },
      ],
    },
    { account: { id: 'acc_owner_test_1' } },
  );

  assert.equal(res.isError, undefined);
  // All prepares ran BEFORE any commit!
  assert.deepEqual(events, [
    'prepare:notebook:0,2',
    'prepare:table:1',
    'commit:notebook',
    'commit:table',
  ]);
  assert.equal(docStore.get('doc_2'), 'World!');
  assert.equal(tableRows.length, 1);

  const text = res.content[0].text;
  assert.match(text, /1\. \[doc_create\] create doc_2/);
  assert.match(text, /2\. \[table_append_rows\] appended 1 row\(s\)/);
  assert.match(text, /3\. \[doc_append\] append doc_2/);
});

test('batch: failure on step 3 during Phase 1 prepare guarantees ZERO commit calls across all handlers', async () => {
  let commitCountA = 0;
  let commitCountB = 0;
  const persisted = [];

  const handlerA = {
    target: 'target_a',
    ops: ['op_a'],
    async prepare(entries) {
      return { entries };
    },
    async commit(prepared) {
      commitCountA += 1;
      persisted.push(...prepared.entries);
      return prepared.entries.map((e) => ({ index: e.index, summary: 'committed A' }));
    },
  };

  const handlerB = {
    target: 'target_b',
    ops: ['op_b'],
    async prepare(entries) {
      for (const { index, op } of entries) {
        if (op.title === 'FAIL_ME') {
          throw new ToolError(`第 ${index + 1} 项: 校验失败，拒绝整批提交。`);
        }
      }
      return { entries };
    },
    async commit(prepared) {
      commitCountB += 1;
      persisted.push(...prepared.entries);
      return prepared.entries.map((e) => ({ index: e.index, summary: 'committed B' }));
    },
  };

  const engine = createBatchWriteEngine({ handlers: [handlerA, handlerB] });

  const res = await engine.tool.execute(
    {
      operations: [
        { op: 'op_a', title: 'step1' },
        { op: 'op_a', title: 'step2' },
        { op: 'op_b', title: 'FAIL_ME' },
      ],
    },
    {},
  );

  assert.equal(res.isError, true);
  assert.match(res.content[0].text, /第 3 项/);
  assert.equal(commitCountA, 0, 'handlerA.commit must not be called when step 3 prepare fails');
  assert.equal(commitCountB, 0, 'handlerB.commit must not be called when step 3 prepare fails');
  assert.equal(persisted.length, 0);
});

test('batch: rejects unknown ops, empty operations, >50 operations, and combinators in opProperties', async () => {
  let prepareCalls = 0;
  let commitCalls = 0;

  const engine = createBatchWriteEngine({
    handlers: [
      {
        target: 'notes',
        ops: ['doc_write'],
        async prepare(entries) {
          prepareCalls += 1;
          return entries;
        },
        async commit(entries) {
          commitCalls += 1;
          return entries.map((e) => ({ index: e.index, summary: 'ok' }));
        },
      },
    ],
  });

  // Unknown op fails before any prepare/commit.
  const unknownRes = await engine.tool.execute(
    { operations: [{ op: 'doc_write' }, { op: 'nonexistent_op' }] },
    {},
  );
  assert.equal(unknownRes.isError, true);
  assert.match(unknownRes.content[0].text, /第 2 项/);
  assert.equal(prepareCalls, 0);
  assert.equal(commitCalls, 0);

  // Empty operations rejected.
  const emptyRes = await engine.tool.execute({ operations: [] }, {});
  assert.equal(emptyRes.isError, true);

  // >50 operations rejected.
  const tooMany = Array.from({ length: 51 }, () => ({ op: 'doc_write' }));
  const tooManyRes = await engine.tool.execute({ operations: tooMany }, {});
  assert.equal(tooManyRes.isError, true);
  assert.equal(prepareCalls, 0);

  // Rejects Gemini-incompatible combinators in handler opProperties.
  assert.throws(
    () => createBatchWriteEngine({
      handlers: [
        {
          target: 'bad',
          ops: ['bad_op'],
          opProperties: {
            broken: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
          },
          async prepare() { return {}; },
          async commit() { return []; },
        },
      ],
    }),
    /anyOf/,
  );
});

test('batch: visuhive_batch_write automatically hides on routes with no visible batchHandlers', async () => {
  const resolver = createStaticTokenResolver({
    staticToken: TEST_TOKEN,
    accountId: 'acc_owner_test_1',
  });

  const gateway = createMcpGateway({
    resolver,
    log: () => {},
    plugins: [
      {
        namespace: 'assistant',
        batchHandlers: [
          {
            target: 'assistant_notes',
            ops: ['doc_create'],
            async prepare(entries) { return entries; },
            async commit(entries) {
              return entries.map((e) => ({ index: e.index, summary: `created ${e.op.title}` }));
            },
          },
        ],
      },
      {
        namespace: 'studio',
        // No batchHandlers on studio!
        tools: [],
      },
    ],
  });

  const server = http.createServer(gateway);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // On /assistant: visuhive_batch_write is visible.
    const assistantList = await fetch(`${baseUrl}/assistant/${TEST_TOKEN}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }).then((r) => r.json());
    assert.ok(assistantList.result.tools.some((t) => t.name === 'visuhive_batch_write'));

    // On /studio: no batchHandlers -> visuhive_batch_write must be hidden!
    const studioList = await fetch(`${baseUrl}/studio/${TEST_TOKEN}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    }).then((r) => r.json());
    assert.equal(studioList.result.tools.some((t) => t.name === 'visuhive_batch_write'), false);

    // Calling visuhive_batch_write on /studio must be rejected with -32602.
    const studioCall = await fetch(`${baseUrl}/studio/${TEST_TOKEN}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'visuhive_batch_write', arguments: { operations: [{ op: 'doc_create' }] } },
      }),
    }).then((r) => r.json());
    assert.equal(studioCall.error.code, -32602);
  } finally {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});
