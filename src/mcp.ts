#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { MAX_REQUIRED_JSON_PATHS } from "./canonical.js";
import { callDaemon } from "./ipc.js";
import { spendTreePaths } from "./paths.js";
import type { CreatedMandate, PaidFetchResult, SpendSummary } from "./types.js";

const socketPath = spendTreePaths().socket;
const capability = process.env.SPENDTREE_CAPABILITY;
if (!capability) {
  process.stderr.write("SPENDTREE_CAPABILITY is required by the mandate-bound MCP adapter\n");
  process.exit(1);
}

const server = new McpServer({ name: "spendtree", version: "0.1.0" });

server.registerTool(
  "paid_fetch",
  {
    title: "Fetch a policy-approved paid resource",
    description:
      "Fetch an HTTPS resource and, if it returns a valid x402 quote inside this adapter's mandate, pay real Base USDC. A unique idempotency key is required.",
    inputSchema: {
      url: z.url(),
      method: z.enum(["GET", "POST"]).default("GET"),
      body: z.string().optional(),
      contentType: z.enum(["application/json", "text/plain"]).optional(),
      requiredJsonPaths: z
        .array(z.string().describe("Required own-property JSON path, such as data.items"))
        .max(MAX_REQUIRED_JSON_PATHS)
        .optional(),
      idempotencyKey: z.string().min(1).max(128),
      purpose: z.string().min(1).max(500),
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  },
  async (input) => {
    const result = await callDaemon<PaidFetchResult>(socketPath, capability, "/v1/paid-fetch", input);
    return toolJson(withDecodedText(result));
  },
);

server.registerTool(
  "get_spend_tree",
  {
    title: "Inspect this agent's budget",
    description: "Return this adapter's mandate, ancestor usage, remaining budget, and recent payment attempts.",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => toolJson(await callDaemon<SpendSummary>(socketPath, capability, "/v1/summary")),
);

server.registerTool(
  "delegate_budget",
  {
    title: "Delegate a narrower child budget",
    description:
      "Create a child capability whose amount, expiry, origins, methods, paths, and receiving addresses can only narrow this adapter's mandate.",
    inputSchema: {
      name: z.string().min(1).max(100),
      subject: z.string().min(1).max(200),
      budgetAtomic: z.string().regex(/^[1-9]\d*$/),
      maxPerPaymentAtomic: z.string().regex(/^[1-9]\d*$/),
      expiresAt: z.iso.datetime(),
      allowedOrigins: z
        .array(
          z.object({
            origin: z.url(),
            payTo: z.array(z.string()).min(1),
            methods: z.array(z.enum(["GET", "POST"])).min(1),
            pathPrefixes: z.array(z.string().startsWith("/")).min(1),
            maxPerPaymentAtomic: z.string().regex(/^[1-9]\d*$/),
          }),
        )
        .optional(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async (input) => toolJson(await callDaemon<CreatedMandate>(socketPath, capability, "/v1/delegate", input)),
);

server.registerTool(
  "revoke_child",
  {
    title: "Revoke a delegated child budget",
    description: "Revoke a descendant mandate. Already signed payment authorizations cannot be clawed back.",
    inputSchema: { descendantId: z.uuid() },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  },
  async (input) => toolJson(await callDaemon(socketPath, capability, "/v1/revoke", input)),
);

await server.connect(new StdioServerTransport());

function toolJson(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function withDecodedText(result: PaidFetchResult): Record<string, unknown> {
  const value: Record<string, unknown> = { ...result, response: { ...result.response } };
  if (result.response.contentType?.startsWith("application/json") || result.response.contentType?.startsWith("text/")) {
    (value.response as Record<string, unknown>).bodyText = Buffer.from(
      result.response.bodyBase64,
      "base64",
    ).toString("utf8");
  }
  return value;
}
