import { createHash } from "node:crypto";
import { getAddress, isAddress, type Address } from "viem";
import { DEFAULT_MAX_BODY_BYTES } from "./constants.js";
import { SpendTreeError } from "./errors.js";
import type { HttpMethod, PaidFetchInput, ValidatedRequest } from "./types.js";

const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableJson(object[key])}`)
    .join(",")}}`;
}

export function normalizeAddress(value: string): Address {
  if (!isAddress(value, { strict: false })) {
    throw new SpendTreeError("BAD_INPUT", `Invalid EVM address: ${value}`);
  }
  return getAddress(value);
}

export function normalizeOrigin(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new SpendTreeError("BAD_INPUT", `Invalid origin: ${value}`);
  }
  if (url.protocol !== "https:") {
    throw new SpendTreeError("POLICY_DENIED", "Only HTTPS origins are allowed");
  }
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new SpendTreeError("BAD_INPUT", `Origin must not include credentials, path, query, or fragment: ${value}`);
  }
  if (isForbiddenHostname(url.hostname)) {
    throw new SpendTreeError("POLICY_DENIED", `Local and literal-IP origins are not allowed: ${value}`);
  }
  return url.origin;
}

export function validatePaidFetchInput(input: PaidFetchInput): ValidatedRequest {
  let url: URL;
  try {
    url = new URL(input.url);
  } catch {
    throw new SpendTreeError("BAD_INPUT", "The paid-fetch URL is invalid");
  }
  if (url.protocol !== "https:") {
    throw new SpendTreeError("POLICY_DENIED", "Only HTTPS paid resources are allowed");
  }
  if (url.username || url.password || url.hash) {
    throw new SpendTreeError("POLICY_DENIED", "URL credentials and fragments are not allowed");
  }
  if (isForbiddenHostname(url.hostname)) {
    throw new SpendTreeError("POLICY_DENIED", "Localhost and literal-IP targets are not allowed");
  }

  const method = (input.method ?? "GET").toUpperCase() as HttpMethod;
  if (method !== "GET" && method !== "POST") {
    throw new SpendTreeError("POLICY_DENIED", "Only GET and POST are supported in v0");
  }
  if (method === "GET" && input.body !== undefined) {
    throw new SpendTreeError("BAD_INPUT", "GET requests cannot include a body");
  }
  if (input.body !== undefined && Buffer.byteLength(input.body, "utf8") > DEFAULT_MAX_BODY_BYTES) {
    throw new SpendTreeError("POLICY_DENIED", `Request body exceeds ${DEFAULT_MAX_BODY_BYTES} bytes`);
  }
  if (!IDEMPOTENCY_PATTERN.test(input.idempotencyKey)) {
    throw new SpendTreeError(
      "BAD_INPUT",
      "idempotencyKey must be 1-128 characters using letters, numbers, dot, underscore, colon, or dash",
    );
  }
  const purpose = input.purpose.trim();
  if (purpose.length < 1 || purpose.length > 500) {
    throw new SpendTreeError("BAD_INPUT", "purpose must be between 1 and 500 characters");
  }

  const result: ValidatedRequest = {
    url,
    method,
    idempotencyKey: input.idempotencyKey,
    purpose,
  };
  if (input.body !== undefined) result.body = input.body;
  if (input.contentType !== undefined) result.contentType = input.contentType;
  return result;
}

export function requestHash(request: ValidatedRequest): string {
  return sha256(
    stableJson({
      url: request.url.href,
      method: request.method,
      bodyHash: sha256(request.body ?? ""),
      contentType: request.contentType ?? null,
    }),
  );
}

function isForbiddenHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true;
  if (host === "0.0.0.0" || host === "::" || host === "::1") return true;
  // v0 deliberately rejects every literal IP. DNS rebinding still requires a stronger
  // process/network sandbox, documented in SECURITY.md.
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":");
}
