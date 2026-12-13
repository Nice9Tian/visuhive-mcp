import { ToolError, assertGeminiSafeSchema, defineTool } from './schema.mjs';

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const BASE_OP_PROPERTIES = {
  id: { type: 'string', description: '目标文档、表格或资源 ID' },
  ref_id: { type: 'string', description: '关联引用 ID（如文档、目录或工作区 ID）' },
  group: { type: 'string', description: '所属分组或目录名称' },
  title: { type: 'string', description: '标题' },
  content: { type: 'string', description: '完整文本内容' },
  text: { type: 'string', description: '追加或插入的文本片段' },
  old_text: { type: 'string', description: '局部替换的原始文本' },
  new_text: { type: 'string', description: '局部替换后的目标文本' },
  heading: { type: 'string', description: '目标章节标题' },
  row: { type: 'integer', description: '目标行号（1-based）' },
  where: { type: 'object', description: '行匹配条件键值对象' },
  cells: { type: 'object', description: '单元格列值映射对象' },
  rows: {
    type: 'array',
    description: '批量追加的行对象数组',
    items: { type: 'object' },
  },
};

function normalizeHandler(raw, idx) {
  if (!isPlainObject(raw)) {
    throw new Error(`Batch handler at index ${idx} must be an object.`);
  }
  if (typeof raw.target !== 'string' || !raw.target.trim()) {
    throw new Error(`Batch handler at index ${idx} requires a non-empty string "target".`);
  }
  if (!Array.isArray(raw.ops) || raw.ops.length === 0 || !raw.ops.every((o) => typeof o === 'string' && o.trim())) {
    throw new Error(`Batch handler "${raw.target}" requires a non-empty string array "ops".`);
  }
  if (typeof raw.prepare !== 'function') {
    throw new Error(`Batch handler "${raw.target}" requires an async prepare(entries, ctx) function.`);
  }
  if (typeof raw.commit !== 'function') {
    throw new Error(`Batch handler "${raw.target}" requires an async commit(prepared, ctx) function.`);
  }
  if (raw.isVisible !== undefined && typeof raw.isVisible !== 'function') {
    throw new Error(`Batch handler "${raw.target}" isVisible must be a function when provided.`);
  }
  if (raw.opProperties !== undefined) {
    if (!isPlainObject(raw.opProperties)) {
      throw new Error(`Batch handler "${raw.target}" opProperties must be a plain object.`);
    }
    for (const [propName, propSchema] of Object.entries(raw.opProperties)) {
      assertGeminiSafeSchema(propSchema, `batchHandler(${raw.target}).opProperties.${propName}`);
    }
  }

  return {
    target: raw.target.trim(),
    ops: raw.ops.map((o) => o.trim()),
    opProperties: raw.opProperties ?? {},
    description: typeof raw.description === 'string' ? raw.description.trim() : '',
    isVisible: raw.isVisible ?? (() => true),
    prepare: raw.prepare,
    commit: raw.commit,
  };
}

/**
 * Creates the shared two-phase atomic batch write engine (`visuhive_batch_write`).
 * Phase 1 (`prepare`) validates and stages every operation across all involved handlers
 * without writing to persistent storage. Only if every `prepare` succeeds does Phase 2
 * (`commit`) execute.
 */
export function createBatchWriteEngine({
  handlers = [],
  maxOperations = 50,
  name = 'visuhive_batch_write',
} = {}) {
  if (!Number.isInteger(maxOperations) || maxOperations < 1) {
    throw new Error('createBatchWriteEngine maxOperations must be a positive integer.');
  }

  const normalizedHandlers = handlers.map((h, i) => normalizeHandler(h, i));
  const seenOps = new Map();
  const mergedProperties = { ...BASE_OP_PROPERTIES };
  const allOps = [];
  const handlerDescriptions = [];

  for (const handler of normalizedHandlers) {
    for (const op of handler.ops) {
      if (seenOps.has(op)) {
        throw new Error(
          `Duplicate batch operation "${op}" registered by handlers "${seenOps.get(op)}" and "${handler.target}".`,
        );
      }
      seenOps.set(op, handler.target);
      allOps.push(op);
    }

    for (const [propKey, propSchema] of Object.entries(handler.opProperties)) {
      if (propKey === 'op') continue;
      mergedProperties[propKey] = propSchema;
    }

    if (handler.description) {
      handlerDescriptions.push(`[${handler.target}] ${handler.description}`);
    } else {
      handlerDescriptions.push(`[${handler.target}] 支持操作: ${handler.ops.join(', ')}`);
    }
  }

  const opDescription = allOps.length > 0
    ? `操作类型，可选值包括：${allOps.join(', ')}`
    : '操作类型名称';

  const itemProperties = {
    op: { type: 'string', description: opDescription },
    ...mergedProperties,
  };

  const inputSchema = {
    type: 'object',
    required: ['operations'],
    additionalProperties: false,
    properties: {
      operations: {
        type: 'array',
        minItems: 1,
        maxItems: maxOperations,
        description: `按顺序原子执行的批量写操作列表（1..${maxOperations} 项；先全量校验，任一项失败则整批零写入拒绝）`,
        items: {
          type: 'object',
          required: ['op'],
          properties: itemProperties,
        },
      },
    },
  };

  assertGeminiSafeSchema(inputSchema, `${name}.inputSchema`);

  const toolDescriptionParts = [
    '两阶段原子批量写入工具：Phase 1 全量快照预演校验（零落盘），任一项失败整批拒绝；全部通过后 Phase 2 统一提交。',
  ];
  if (handlerDescriptions.length > 0) {
    toolDescriptionParts.push(`已注册目标：${handlerDescriptions.join('；')}`);
  }

  function getVisibleHandlers(ctx) {
    return normalizedHandlers.filter((h) => h.isVisible(ctx) !== false);
  }

  function hasVisibleHandlers(ctx) {
    return getVisibleHandlers(ctx).length > 0;
  }

  function getSupportedOps(ctx) {
    const ops = [];
    for (const h of getVisibleHandlers(ctx)) {
      ops.push(...h.ops);
    }
    return ops;
  }

  const tool = defineTool({
    name,
    title: 'VisuHive Batch Write',
    description: toolDescriptionParts.join('\n'),
    mode: 'write-destructive',
    inputSchema,
    annotations: {
      idempotentHint: false,
      openWorldHint: false,
    },
    isVisible: (ctx) => hasVisibleHandlers(ctx),
    async handler(args, ctx) {
      const operations = args?.operations;
      if (!Array.isArray(operations) || operations.length === 0) {
        throw new ToolError('operations 必须是非空数组。', { code: 'BATCH_EMPTY' });
      }
      if (operations.length > maxOperations) {
        throw new ToolError(`单次批量操作最多允许 ${maxOperations} 项，当前提供了 ${operations.length} 项。`, {
          code: 'BATCH_LIMIT_EXCEEDED',
        });
      }

      const visibleHandlers = getVisibleHandlers(ctx);
      if (visibleHandlers.length === 0) {
        throw new ToolError('当前路由或账号下没有可用的批量写入目标。', {
          code: 'BATCH_NO_HANDLERS',
        });
      }

      const opToHandler = new Map();
      for (const h of visibleHandlers) {
        for (const op of h.ops) {
          opToHandler.set(op, h);
        }
      }

      // Pre-validate every operation's op name and group by handler before running any prepare().
      const groupsByHandler = new Map();
      for (let i = 0; i < operations.length; i += 1) {
        const item = operations[i];
        if (!isPlainObject(item)) {
          throw new ToolError(`第 ${i + 1} 项: 操作必须是 JSON 对象。`, {
            code: 'BATCH_INVALID_OP',
            details: { index: i },
          });
        }
        const opName = typeof item.op === 'string' ? item.op.trim() : '';
        const matchedHandler = opToHandler.get(opName);
        if (!matchedHandler) {
          throw new ToolError(`第 ${i + 1} 项: 不支持的操作类型 "${opName || String(item.op ?? '')}"。`, {
            code: 'BATCH_UNSUPPORTED_OP',
            details: { index: i, op: opName },
          });
        }
        if (!groupsByHandler.has(matchedHandler)) {
          groupsByHandler.set(matchedHandler, []);
        }
        groupsByHandler.get(matchedHandler).push({ index: i, op: item });
      }

      // Phase 1: Prepare all handler groups without committing any writes.
      const preparedGroups = [];
      for (const [handler, entries] of groupsByHandler.entries()) {
        const prepared = await handler.prepare(entries, ctx);
        preparedGroups.push({ handler, entries, prepared });
      }

      // Phase 2: Commit all prepared handler groups.
      const stepResults = [];
      const extraSummaries = [];

      for (const { handler, entries, prepared } of preparedGroups) {
        const commitRes = await handler.commit(prepared, ctx);
        let items = null;
        if (Array.isArray(commitRes)) {
          items = commitRes;
        } else if (isPlainObject(commitRes)) {
          if (Array.isArray(commitRes.results)) {
            items = commitRes.results;
          }
          if (typeof commitRes.summary === 'string' && commitRes.summary.trim()) {
            extraSummaries.push(`[${handler.target}] ${commitRes.summary.trim()}`);
          }
        }

        if (items && items.length > 0) {
          for (const item of items) {
            const idx = Number.isInteger(item?.index) ? item.index : 0;
            stepResults.push({
              index: idx,
              op: operations[idx]?.op ?? '',
              target: handler.target,
              summary: typeof item?.summary === 'string' ? item.summary : '已完成',
              ...(item?.data !== undefined ? { data: item.data } : {}),
            });
          }
        } else {
          for (const entry of entries) {
            stepResults.push({
              index: entry.index,
              op: entry.op.op,
              target: handler.target,
              summary: '已完成',
            });
          }
        }
      }

      stepResults.sort((a, b) => a.index - b.index);

      const lines = [`批量写入完成：共提交 ${operations.length} 项操作。`];
      for (const step of stepResults) {
        lines.push(`${step.index + 1}. [${step.op}] ${step.summary}`);
      }
      if (extraSummaries.length > 0) {
        lines.push('', ...extraSummaries);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          total: operations.length,
          results: stepResults,
        },
      };
    },
  });

  return {
    tool,
    handlers: normalizedHandlers,
    hasVisibleHandlers,
    getSupportedOps,
  };
}
