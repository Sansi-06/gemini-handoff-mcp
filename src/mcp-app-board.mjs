import { APP_VERSION } from "./config.mjs";

export const BOARD_UI_URI = "ui://handoff/board";
export const MCP_APP_MIME = "text/html;profile=mcp-app";
export const MCP_UI_EXT = "io.modelcontextprotocol/ui";

export const BOARD_RESOURCE = {
  uri: BOARD_UI_URI,
  name: "Local Agent Status Sidebar",
  description: "Read-only MCP App sidebar showing local agent runs and threads.",
  mimeType: MCP_APP_MIME,
};

export function clientSupportsMcpApps(params) {
  if (process.env.MCP_APPS_FORCE_ENABLE === "true") return true;
  const ext = params?.capabilities?.extensions?.[MCP_UI_EXT];
  if (!ext || typeof ext !== "object") return false;
  return Array.isArray(ext.mimeTypes) ? ext.mimeTypes.includes(MCP_APP_MIME) : true;
}

export function createMcpAppBoard({ localAgent, threads, config }) {
  return {
    resource: BOARD_RESOURCE,
    listTools: ({ supportsUi = true } = {}) => [{
      name: "handoff_board",
      description: "Read-only local coding agent status sidebar.",
      annotations: { title: "Local Agent Status", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      ...(supportsUi ? { _meta: { ui: { resourceUri: BOARD_UI_URI, visibility: ["model", "app"] } } } : {}),
    }],
    readResource: () => ({ contents: [{ uri: BOARD_UI_URI, mimeType: MCP_APP_MIME, text: `<!doctype html><html><body><h1>Local Agent v${APP_VERSION}</h1><p>Read-only status view.</p></body></html>` }] }),
    async executeTool(name) {
      if (name !== "handoff_board") return null;
      const status = localAgent ? localAgent.getStatus() : { enabled: false, active_runs: [], pending_approvals: [] };
      const th = threads ? await threads.list({ limit: 10 }) : [];
      return { text: JSON.stringify({ version: APP_VERSION, local_agent: status, threads: th }) };
    },
  };
}
