import { chmodSync, mkdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname } from "node:path";
import { z } from "zod";
import { MAX_REQUIRED_JSON_PATHS } from "./canonical.js";
import { SpendTreeError, toSpendTreeError } from "./errors.js";
import { PaymentEngine } from "./payment.js";
import { parseDelegateMandate } from "./policy.js";
import { SpendStore } from "./store.js";

const paidFetchSchema = z.object({
  url: z.url(),
  method: z.enum(["GET", "POST"]).optional(),
  body: z.string().optional(),
  contentType: z.enum(["application/json", "text/plain"]).optional(),
  requiredJsonPaths: z.array(z.string()).max(MAX_REQUIRED_JSON_PATHS).optional(),
  idempotencyKey: z.string(),
  purpose: z.string(),
});

const revokeSchema = z.object({ descendantId: z.uuid() });

export interface DaemonOptions {
  socketPath: string;
  databasePath: string;
  privateKey: string;
  rpcUrl?: string;
}

export async function startDaemon(options: DaemonOptions): Promise<Server> {
  mkdirSync(dirname(options.socketPath), { recursive: true, mode: 0o700 });
  const store = new SpendStore(options.databasePath);
  store.recoverStaleReservations();
  const engine = new PaymentEngine({
    store,
    privateKey: options.privateKey,
    ...(options.rpcUrl ? { rpcUrl: options.rpcUrl } : {}),
  });
  const server = createServer((request, response) => {
    void handleRequest(request, response, store, engine);
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.socketPath, () => {
      server.off("error", reject);
      chmodSync(options.socketPath, 0o600);
      resolve();
    });
  });

  const recoveryTimer = setInterval(() => store.recoverStaleReservations(), 60_000);
  recoveryTimer.unref();
  server.on("close", () => {
    clearInterval(recoveryTimer);
    store.close();
  });
  process.stderr.write(
    `SpendTree daemon listening on ${options.socketPath}\nWallet: ${engine.walletAddress}\n`,
  );
  return server;
}

async function handleRequest(
  request: IncomingMessage,
  response: ServerResponse,
  store: SpendStore,
  engine: PaymentEngine,
): Promise<void> {
  try {
    if (request.method === "GET" && request.url === "/health") {
      sendJson(response, 200, { ok: true, result: { status: "ok", wallet: engine.walletAddress } });
      return;
    }

    const capability = parseBearer(request.headers.authorization);
    if (request.method === "POST" && request.url === "/v1/paid-fetch") {
      const parsed = paidFetchSchema.parse(await readJson(request));
      const input = {
        url: parsed.url,
        idempotencyKey: parsed.idempotencyKey,
        purpose: parsed.purpose,
        ...(parsed.method === undefined ? {} : { method: parsed.method }),
        ...(parsed.body === undefined ? {} : { body: parsed.body }),
        ...(parsed.contentType === undefined ? {} : { contentType: parsed.contentType }),
        ...(parsed.requiredJsonPaths === undefined
          ? {}
          : { requiredJsonPaths: parsed.requiredJsonPaths }),
      };
      sendJson(response, 200, { ok: true, result: await engine.paidFetch(capability, input) });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/delegate") {
      const input = parseDelegateMandate(await readJson(request));
      sendJson(response, 200, { ok: true, result: store.delegate(capability, input) });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/revoke") {
      const input = revokeSchema.parse(await readJson(request));
      sendJson(response, 200, {
        ok: true,
        result: store.revokeDescendant(capability, input.descendantId),
      });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/summary") {
      sendJson(response, 200, { ok: true, result: store.summary(capability) });
      return;
    }
    sendJson(response, 404, {
      ok: false,
      error: { code: "NOT_FOUND", message: "Route not found" },
    });
  } catch (error) {
    const failure = toSpendTreeError(error);
    sendJson(response, statusFor(failure.code), {
      ok: false,
      error: {
        code: failure.code,
        message: failure.message,
        ...(failure.details ? { details: failure.details } : {}),
      },
    });
  }
}

function parseBearer(value: string | undefined): string {
  if (!value?.startsWith("Bearer ")) {
    throw new SpendTreeError("CAPABILITY_INVALID", "Missing bearer capability");
  }
  return value.slice("Bearer ".length);
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > 256 * 1024) throw new Error("Request exceeds 256 KiB");
    chunks.push(bytes);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body, "utf8"),
    "Cache-Control": "no-store",
  });
  response.end(body);
}

function statusFor(code: string): number {
  switch (code) {
    case "BAD_INPUT":
    case "PAYMENT_REQUIRED_INVALID":
      return 400;
    case "CAPABILITY_INVALID":
      return 401;
    case "POLICY_DENIED":
    case "MANDATE_EXPIRED":
    case "MANDATE_REVOKED":
    case "BUDGET_EXCEEDED":
      return 403;
    case "DUPLICATE_PAYMENT":
      return 409;
    case "UPSTREAM_ERROR":
    case "PAYMENT_INDETERMINATE":
      return 502;
    case "OUTPUT_INVALID":
      return 422;
    case "NOT_FOUND":
      return 404;
    default:
      return 500;
  }
}
