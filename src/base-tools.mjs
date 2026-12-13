import { defineTool } from './schema.mjs';

/**
 * Creates the core shared read-only base tools mounted across all gateway routes.
 */
export function createBaseTools({
  serverInfo = { name: 'visuhive-mcp', version: '0.1.0' },
} = {}) {
  const gatewayInfoTool = defineTool({
    name: 'visuhive_gateway_info',
    title: 'VisuHive Gateway Info',
    description: '返回当前 VisuHive MCP 网关路由端点、已激活命名空间以及当前账号可见的工具列表摘要。',
    mode: 'read',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      idempotentHint: true,
      openWorldHint: false,
    },
    async handler(_args, ctx) {
      const info = ctx?.serverInfo ?? serverInfo;
      const route = ctx?.route ?? 'all';
      const activeNamespaces = Array.isArray(ctx?.activeNamespaces) ? ctx.activeNamespaces : ['core'];
      const visibleTools = typeof ctx?.getVisibleTools === 'function' ? ctx.getVisibleTools() : [];
      const accountId = ctx?.auth?.account?.id ?? ctx?.account?.id ?? null;
      const authMode = ctx?.auth?.mode ?? null;

      const toolSummaries = visibleTools.map((t) => ({
        name: t.name,
        mode: t.mode,
        readOnlyHint: Boolean(t.annotations?.readOnlyHint),
        destructiveHint: Boolean(t.annotations?.destructiveHint),
      }));

      const lines = [
        `Server: ${info.name} v${info.version}`,
        `Route: ${route}`,
        `Auth Mode: ${authMode ?? 'unknown'}${accountId ? ` (account: ${accountId})` : ''}`,
        `Active Namespaces: ${activeNamespaces.join(', ') || '(none)'}`,
        `Visible Tools (${toolSummaries.length}):`,
        ...toolSummaries.map((t) => `  - ${t.name} [${t.mode}]`),
      ];

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          server: info,
          route,
          authMode,
          accountId,
          activeNamespaces,
          tools: toolSummaries,
        },
      };
    },
  });

  return [gatewayInfoTool];
}
