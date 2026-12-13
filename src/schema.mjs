const TOOL_NAME_RE = /^[a-z][a-z0-9_]{2,63}$/;
const VALID_MODES = new Set(['read', 'write-additive', 'write-destructive']);
const FORBIDDEN_COMBINATORS = ['oneOf', 'anyOf', 'allOf'];

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Expected operational or validation error returned to MCP clients as tool error text
 * (`isError: true`) instead of crashing with an HTTP/JSON-RPC 500 error.
 */
export class ToolError extends Error {
  constructor(message, { code = 'TOOL_ERROR', details } = {}) {
    super(message);
    this.name = 'ToolError';
    this.code = code;
    this.details = details;
    this.isToolError = true;
  }
}

/**
 * Normalizes MCP tool annotations according to `mode`.
 * Enforces safety invariants:
 * - `read`: readOnlyHint=true, destructiveHint=false (cannot be overridden)
 * - `write-additive`: readOnlyHint=false, destructiveHint=false (cannot be overridden)
 * - `write-destructive`: readOnlyHint=false, destructiveHint=true (cannot be overridden)
 */
export function normalizeAnnotations(mode, overrides = {}, fallbackTitle) {
  if (!VALID_MODES.has(mode)) {
    throw new Error(`Invalid tool mode "${String(mode)}". Expected one of: read, write-additive, write-destructive.`);
  }
  if (overrides !== undefined && overrides !== null && !isPlainObject(overrides)) {
    throw new Error('Tool annotations must be a plain object when provided.');
  }

  const extra = overrides ?? {};
  const title = typeof extra.title === 'string' && extra.title.trim()
    ? extra.title.trim()
    : (typeof fallbackTitle === 'string' && fallbackTitle.trim() ? fallbackTitle.trim() : undefined);

  const openWorldHint = typeof extra.openWorldHint === 'boolean' ? extra.openWorldHint : false;
  let idempotentHint;
  let readOnlyHint;
  let destructiveHint;

  if (mode === 'read') {
    readOnlyHint = true;
    destructiveHint = false;
    idempotentHint = typeof extra.idempotentHint === 'boolean' ? extra.idempotentHint : true;
  } else if (mode === 'write-additive') {
    readOnlyHint = false;
    destructiveHint = false;
    idempotentHint = typeof extra.idempotentHint === 'boolean' ? extra.idempotentHint : false;
  } else {
    readOnlyHint = false;
    destructiveHint = true;
    idempotentHint = typeof extra.idempotentHint === 'boolean' ? extra.idempotentHint : false;
  }

  const normalized = {
    readOnlyHint,
    destructiveHint,
    idempotentHint,
    openWorldHint,
  };
  if (title !== undefined) {
    normalized.title = title;
  }
  return Object.freeze(normalized);
}

/**
 * Recursively asserts that a JSON Schema node contains no Gemini/ChatGPT-incompatible
 * combinators (`oneOf`, `anyOf`, `allOf`).
 */
export function assertGeminiSafeSchema(schema, path = '$') {
  if (!isPlainObject(schema)) {
    throw new Error(`Invalid JSON Schema at ${path}: expected an object.`);
  }

  for (const key of FORBIDDEN_COMBINATORS) {
    if (Object.prototype.hasOwnProperty.call(schema, key)) {
      throw new Error(`Schema at ${path} uses "${key}", which is forbidden for Gemini/ChatGPT compatibility.`);
    }
  }

  if (schema.properties !== undefined) {
    if (!isPlainObject(schema.properties)) {
      throw new Error(`Schema at ${path}.properties must be a plain object.`);
    }
    for (const [propName, propSchema] of Object.entries(schema.properties)) {
      assertGeminiSafeSchema(propSchema, `${path}.properties.${propName}`);
    }
  }

  if (schema.items !== undefined) {
    if (Array.isArray(schema.items)) {
      schema.items.forEach((itemSchema, idx) => {
        assertGeminiSafeSchema(itemSchema, `${path}.items[${idx}]`);
      });
    } else if (isPlainObject(schema.items)) {
      assertGeminiSafeSchema(schema.items, `${path}.items`);
    }
  }

  if (Array.isArray(schema.prefixItems)) {
    schema.prefixItems.forEach((itemSchema, idx) => {
      assertGeminiSafeSchema(itemSchema, `${path}.prefixItems[${idx}]`);
    });
  }

  if (isPlainObject(schema.additionalProperties)) {
    assertGeminiSafeSchema(schema.additionalProperties, `${path}.additionalProperties`);
  }

  if (isPlainObject(schema.$defs)) {
    for (const [defName, defSchema] of Object.entries(schema.$defs)) {
      assertGeminiSafeSchema(defSchema, `${path}.$defs.${defName}`);
    }
  }

  if (isPlainObject(schema.definitions)) {
    for (const [defName, defSchema] of Object.entries(schema.definitions)) {
      assertGeminiSafeSchema(defSchema, `${path}.definitions.${defName}`);
    }
  }
}

function validateValueAgainstSchema(schema, value, fieldPath) {
  if (!isPlainObject(schema)) return;

  if (schema.type !== undefined) {
    switch (schema.type) {
      case 'string': {
        if (typeof value !== 'string') {
          throw new ToolError(`参数 ${fieldPath} 必须是字符串 (string)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'string' },
          });
        }
        if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
          throw new ToolError(`参数 ${fieldPath} 长度不能小于 ${schema.minLength}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, minLength: schema.minLength },
          });
        }
        if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
          throw new ToolError(`参数 ${fieldPath} 长度不能超过 ${schema.maxLength}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, maxLength: schema.maxLength },
          });
        }
        break;
      }
      case 'integer': {
        if (typeof value !== 'number' || !Number.isInteger(value)) {
          throw new ToolError(`参数 ${fieldPath} 必须是整数 (integer)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'integer' },
          });
        }
        if (typeof schema.minimum === 'number' && value < schema.minimum) {
          throw new ToolError(`参数 ${fieldPath} 不能小于 ${schema.minimum}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, minimum: schema.minimum },
          });
        }
        if (typeof schema.maximum === 'number' && value > schema.maximum) {
          throw new ToolError(`参数 ${fieldPath} 不能大于 ${schema.maximum}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, maximum: schema.maximum },
          });
        }
        break;
      }
      case 'number': {
        if (typeof value !== 'number' || !Number.isFinite(value)) {
          throw new ToolError(`参数 ${fieldPath} 必须是有限数字 (number)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'number' },
          });
        }
        if (typeof schema.minimum === 'number' && value < schema.minimum) {
          throw new ToolError(`参数 ${fieldPath} 不能小于 ${schema.minimum}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, minimum: schema.minimum },
          });
        }
        if (typeof schema.maximum === 'number' && value > schema.maximum) {
          throw new ToolError(`参数 ${fieldPath} 不能大于 ${schema.maximum}。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, maximum: schema.maximum },
          });
        }
        break;
      }
      case 'boolean': {
        if (typeof value !== 'boolean') {
          throw new ToolError(`参数 ${fieldPath} 必须是布尔值 (boolean)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'boolean' },
          });
        }
        break;
      }
      case 'array': {
        if (!Array.isArray(value)) {
          throw new ToolError(`参数 ${fieldPath} 必须是数组 (array)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'array' },
          });
        }
        if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
          throw new ToolError(`参数 ${fieldPath} 至少需要 ${schema.minItems} 项。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, minItems: schema.minItems },
          });
        }
        if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
          throw new ToolError(`参数 ${fieldPath} 最多允许 ${schema.maxItems} 项。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, maxItems: schema.maxItems },
          });
        }
        if (isPlainObject(schema.items)) {
          for (let i = 0; i < value.length; i += 1) {
            validateValueAgainstSchema(schema.items, value[i], `${fieldPath}[${i}]`);
          }
        }
        break;
      }
      case 'object': {
        if (!isPlainObject(value)) {
          throw new ToolError(`参数 ${fieldPath} 必须是对象 (object)。`, {
            code: 'INVALID_ARGS',
            details: { field: fieldPath, expected: 'object' },
          });
        }
        validateObjectAgainstSchema(schema, value, fieldPath);
        break;
      }
      default:
        break;
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    throw new ToolError(`参数 ${fieldPath} 的值必须在 [${schema.enum.join(', ')}] 范围内。`, {
      code: 'INVALID_ARGS',
      details: { field: fieldPath, enum: schema.enum },
    });
  }
}

function validateObjectAgainstSchema(schema, obj, prefix) {
  const properties = isPlainObject(schema.properties) ? schema.properties : {};
  const required = Array.isArray(schema.required) ? schema.required : [];

  for (const reqKey of required) {
    const val = obj[reqKey];
    if (val === undefined || val === null) {
      const path = prefix ? `${prefix}.${reqKey}` : reqKey;
      throw new ToolError(`缺少必填参数：${path}。`, {
        code: 'INVALID_ARGS',
        details: { field: path },
      });
    }
  }

  if (schema.additionalProperties === false) {
    for (const key of Object.keys(obj)) {
      if (obj[key] !== undefined && !Object.prototype.hasOwnProperty.call(properties, key)) {
        const path = prefix ? `${prefix}.${key}` : key;
        throw new ToolError(`不支持的多余参数：${path}。`, {
          code: 'INVALID_ARGS',
          details: { field: path },
        });
      }
    }
  }

  for (const [key, value] of Object.entries(obj)) {
    if (value === undefined) continue;
    const propSchema = properties[key];
    if (!propSchema) continue;
    const path = prefix ? `${prefix}.${key}` : key;
    validateValueAgainstSchema(propSchema, value, path);
  }
}

/**
 * Validates runtime arguments against an object-typed JSON Schema.
 * Throws `ToolError` with a user-friendly message on validation failure.
 */
export function validateToolArgs(inputSchema, rawArgs) {
  if (!isPlainObject(inputSchema) || inputSchema.type !== 'object') {
    throw new Error('validateToolArgs requires an object-typed JSON Schema.');
  }

  if (rawArgs === undefined || rawArgs === null) {
    const empty = {};
    validateObjectAgainstSchema(inputSchema, empty, '');
    return empty;
  }

  if (!isPlainObject(rawArgs)) {
    throw new ToolError('工具参数必须是一个 JSON 对象。', {
      code: 'INVALID_ARGS',
    });
  }

  validateObjectAgainstSchema(inputSchema, rawArgs, '');
  return { ...rawArgs };
}

function normalizeToolResult(result) {
  if (typeof result === 'string') {
    return { content: [{ type: 'text', text: result }] };
  }
  if (isPlainObject(result) && Array.isArray(result.content)) {
    return result;
  }
  if (result === undefined || result === null) {
    return { content: [{ type: 'text', text: '' }] };
  }
  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
}

/**
 * Defines a validated, annotation-normalized MCP tool.
 */
export function defineTool(spec) {
  if (!isPlainObject(spec)) {
    throw new Error('defineTool(spec) requires a specification object.');
  }
  if (typeof spec.name !== 'string' || !TOOL_NAME_RE.test(spec.name)) {
    throw new Error(`Invalid tool name "${String(spec.name)}". Must match ${TOOL_NAME_RE}.`);
  }
  if (typeof spec.description !== 'string' || !spec.description.trim()) {
    throw new Error(`Tool "${spec.name}" requires a non-empty description.`);
  }
  if (spec.title !== undefined && typeof spec.title !== 'string') {
    throw new Error(`Tool "${spec.name}" title must be a string when provided.`);
  }
  if (!isPlainObject(spec.inputSchema) || spec.inputSchema.type !== 'object') {
    throw new Error(`Tool "${spec.name}" inputSchema must be an object schema with type: "object".`);
  }
  if (spec.inputSchema.required !== undefined) {
    if (!Array.isArray(spec.inputSchema.required) || !spec.inputSchema.required.every((k) => typeof k === 'string')) {
      throw new Error(`Tool "${spec.name}" inputSchema.required must be an array of strings.`);
    }
  }
  assertGeminiSafeSchema(spec.inputSchema, `${spec.name}.inputSchema`);

  if (typeof spec.handler !== 'function') {
    throw new Error(`Tool "${spec.name}" requires an async handler function.`);
  }
  if (spec.isVisible !== undefined && typeof spec.isVisible !== 'function') {
    throw new Error(`Tool "${spec.name}" isVisible must be a function when provided.`);
  }

  const annotations = normalizeAnnotations(spec.mode, spec.annotations, spec.title);
  const isVisible = spec.isVisible ?? (() => true);
  const title = typeof spec.title === 'string' && spec.title.trim() ? spec.title.trim() : undefined;

  const tool = {
    name: spec.name,
    ...(title !== undefined ? { title } : {}),
    description: spec.description.trim(),
    mode: spec.mode,
    inputSchema: spec.inputSchema,
    annotations,
    isVisible,
    handler: spec.handler,
    toMcpTool() {
      const def = {
        name: tool.name,
        description: tool.description,
        inputSchema: tool.inputSchema,
        annotations: { ...tool.annotations },
      };
      if (title !== undefined) {
        def.title = title;
      }
      return def;
    },
    async execute(rawArgs, ctx) {
      try {
        const validated = validateToolArgs(tool.inputSchema, rawArgs);
        const res = await spec.handler(validated, ctx);
        return normalizeToolResult(res);
      } catch (err) {
        if (err instanceof ToolError || err?.isToolError === true) {
          return {
            content: [{ type: 'text', text: err.message || '工具执行失败。' }],
            isError: true,
          };
        }
        throw err;
      }
    },
  };

  return Object.freeze(tool);
}
