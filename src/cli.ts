#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { startDaemon } from "./daemon.js";
import { callDaemon } from "./ipc.js";
import { parseRootPolicy } from "./policy.js";
import { spendTreePaths } from "./paths.js";
import { SpendStore } from "./store.js";
import type { HttpMethod, PaidFetchInput, PaidFetchResult, SpendSummary } from "./types.js";

const command = process.argv[2];
const { database: databasePath, socket: socketPath } = spendTreePaths();

switch (command) {
  case "help":
  case "--help":
  case "-h": {
    process.stdout.write(
      [
        "SpendTree — guarded x402 payments for agents",
        "",
        "Commands:",
        "  spendtree init <policy.json> [--ttl-minutes <minutes>]",
        "  spendtree daemon",
        "  spendtree address",
        '  spendtree pay <https-url> <idempotency-key> "<purpose>" [--method GET|POST] [--json \'{...}\'|--text "..."] [--require-path <path>]...',
        "  spendtree summary",
        "",
      ].join("\n"),
    );
    break;
  }
  case "init": {
    const policyPath = process.argv[3];
    if (!policyPath) usage("spendtree init <policy.json> [--ttl-minutes <minutes>]");
    const bytes = readFileSync(resolve(policyPath));
    if (bytes.length > 64 * 1024) throw new Error("Policy file exceeds 64 KiB");
    const decodedPolicy: unknown = JSON.parse(bytes.toString("utf8"));
    if (!decodedPolicy || typeof decodedPolicy !== "object" || Array.isArray(decodedPolicy)) {
      usage("Policy must be a JSON object");
    }
    const rawPolicy = decodedPolicy as Record<string, unknown>;
    const ttlMinutes = optionValue(process.argv.slice(4), "--ttl-minutes");
    if (ttlMinutes !== undefined) {
      const minutes = parsePositiveInteger(ttlMinutes, "--ttl-minutes", 7 * 24 * 60);
      rawPolicy.expiresAt = new Date(Date.now() + minutes * 60_000).toISOString();
    }
    const policy = parseRootPolicy(rawPolicy);
    const store = new SpendStore(databasePath);
    try {
      const created = store.createRoot(policy);
      process.stdout.write(
        `${JSON.stringify(
          {
            databasePath,
            mandate: created.mandate,
            capability: created.capability,
            warning: "Store this capability securely; SpendTree stores only its hash and cannot recover it.",
          },
          null,
          2,
        )}\n`,
      );
    } finally {
      store.close();
    }
    break;
  }
  case "daemon": {
    const privateKey = process.env.SPENDTREE_PRIVATE_KEY;
    if (!privateKey) usage("Set SPENDTREE_PRIVATE_KEY only in the daemon environment");
    const server = await startDaemon({
      socketPath,
      databasePath,
      privateKey,
      ...(process.env.SPENDTREE_BASE_RPC_URL
        ? { rpcUrl: process.env.SPENDTREE_BASE_RPC_URL }
        : {}),
    });
    const shutdown = () => server.close(() => process.exit(0));
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    break;
  }
  case "address": {
    const privateKey = process.env.SPENDTREE_PRIVATE_KEY;
    if (!privateKey) usage("Set SPENDTREE_PRIVATE_KEY only for this command");
    const { privateKeyToAccount } = await import("viem/accounts");
    process.stdout.write(`${privateKeyToAccount(privateKey as `0x${string}`).address}\n`);
    break;
  }
  case "pay": {
    const capability = process.env.SPENDTREE_CAPABILITY;
    if (!capability) usage("Set SPENDTREE_CAPABILITY for this command");
    const input = parsePayArgs(process.argv.slice(3));
    if (!input) {
      usage(
        'SPENDTREE_CAPABILITY=... spendtree pay <https-url> <idempotency-key> "<purpose>" [--method GET|POST] [--json \'{...}\'|--text "..."] [--require-path <path>]...',
      );
    }
    const result = await callDaemon<PaidFetchResult>(socketPath, capability, "/v1/paid-fetch", input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    break;
  }
  case "summary": {
    const capability = process.env.SPENDTREE_CAPABILITY;
    if (!capability) usage("Set SPENDTREE_CAPABILITY for this command");
    const result = await callDaemon<SpendSummary>(socketPath, capability, "/v1/summary");
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    break;
  }
  default:
    usage("spendtree <init|daemon|address|pay|summary>");
}

function parsePayArgs(args: string[]): PaidFetchInput | null {
  const [url, idempotencyKey, purpose, ...options] = args;
  if (!url || !idempotencyKey || !purpose) return null;
  let method: HttpMethod | undefined;
  let body: string | undefined;
  let contentType: PaidFetchInput["contentType"];
  const requiredJsonPaths: string[] = [];
  for (let index = 0; index < options.length; index += 2) {
    const flag = options[index];
    const value = options[index + 1];
    if (!flag || value === undefined) usage(`Missing value for ${flag ?? "payment option"}`);
    if (flag === "--method") {
      const normalized = value.toUpperCase();
      if (normalized !== "GET" && normalized !== "POST") usage("--method must be GET or POST");
      method = normalized;
    } else if (flag === "--json") {
      if (body !== undefined) usage("Use only one of --json or --text");
      try {
        JSON.parse(value);
      } catch {
        usage("--json must contain valid JSON");
      }
      body = value;
      contentType = "application/json";
      method ??= "POST";
    } else if (flag === "--text") {
      if (body !== undefined) usage("Use only one of --json or --text");
      body = value;
      contentType = "text/plain";
      method ??= "POST";
    } else if (flag === "--require-path") {
      requiredJsonPaths.push(value);
    } else {
      usage(`Unknown payment option: ${flag}`);
    }
  }
  if (method === "GET" && body !== undefined) usage("GET payments cannot include a request body");
  return {
    url,
    idempotencyKey,
    purpose,
    ...(method ? { method } : {}),
    ...(body === undefined ? {} : { body }),
    ...(contentType === undefined ? {} : { contentType }),
    ...(requiredJsonPaths.length === 0 ? {} : { requiredJsonPaths }),
  };
}

function optionValue(args: string[], name: string): string | undefined {
  if (args.length === 0) return undefined;
  if (args.length !== 2 || args[0] !== name || args[1] === undefined) {
    usage(`Expected ${name} <value>`);
  }
  return args[1];
}

function parsePositiveInteger(value: string, name: string, maximum: number): number {
  if (!/^[1-9]\d*$/.test(value)) usage(`${name} must be a positive integer`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed > maximum) {
    usage(`${name} must not exceed ${maximum}`);
  }
  return parsed;
}

function usage(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}
