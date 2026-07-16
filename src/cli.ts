#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { startDaemon } from "./daemon.js";
import { callDaemon } from "./ipc.js";
import { parseRootPolicy } from "./policy.js";
import { spendTreePaths } from "./paths.js";
import { SpendStore } from "./store.js";
import type { PaidFetchResult, SpendSummary } from "./types.js";

const command = process.argv[2];
const { database: databasePath, socket: socketPath } = spendTreePaths();

switch (command) {
  case "init": {
    const policyPath = process.argv[3];
    if (!policyPath) usage("spendtree init <policy.json>");
    const bytes = readFileSync(resolve(policyPath));
    if (bytes.length > 64 * 1024) throw new Error("Policy file exceeds 64 KiB");
    const policy = parseRootPolicy(JSON.parse(bytes.toString("utf8")));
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
    const url = process.argv[3];
    const idempotencyKey = process.argv[4];
    const purpose = process.argv[5];
    if (!capability || !url || !idempotencyKey || !purpose) {
      usage(
        'SPENDTREE_CAPABILITY=... spendtree pay <https-url> <idempotency-key> "<purpose>"',
      );
    }
    const result = await callDaemon<PaidFetchResult>(socketPath, capability, "/v1/paid-fetch", {
      url,
      idempotencyKey,
      purpose,
    });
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

function usage(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}
