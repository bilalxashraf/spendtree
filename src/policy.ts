import { z } from "zod";
import { normalizeAddress, normalizeOrigin } from "./canonical.js";
import { SpendTreeError } from "./errors.js";
import type {
  DelegateMandateInput,
  HttpMethod,
  MandateRecord,
  OriginRule,
  RootPolicyInput,
  ValidatedRequest,
} from "./types.js";

const atomicSchema = z.string().regex(/^(0|[1-9]\d*)$/, "must be an unsigned atomic-unit integer");
const methodSchema = z.enum(["GET", "POST"]);

export const rootPolicySchema = z.object({
  name: z.string().min(1).max(100),
  subject: z.string().min(1).max(200),
  budgetAtomic: atomicSchema,
  maxPerPaymentAtomic: atomicSchema,
  expiresAt: z.iso.datetime(),
  allowedOrigins: z
    .array(
      z.object({
        origin: z.string().min(1),
        payTo: z.array(z.string().min(1)).min(1),
        methods: z.array(methodSchema).min(1).optional(),
        pathPrefixes: z.array(z.string().startsWith("/")).min(1).optional(),
        maxPerPaymentAtomic: atomicSchema.optional(),
      }),
    )
    .min(1),
});

export const delegateMandateSchema = z.object({
  name: z.string().min(1).max(100),
  subject: z.string().min(1).max(200),
  budgetAtomic: atomicSchema,
  maxPerPaymentAtomic: atomicSchema,
  expiresAt: z.iso.datetime(),
  allowedOrigins: z
    .array(
      z.object({
        origin: z.string(),
        payTo: z.array(z.string()).min(1),
        methods: z.array(methodSchema).min(1),
        pathPrefixes: z.array(z.string().startsWith("/")).min(1),
        maxPerPaymentAtomic: atomicSchema,
      }),
    )
    .min(1)
    .optional(),
});

export function parseRootPolicy(value: unknown): RootPolicyInput {
  return rootPolicySchema.parse(value) as RootPolicyInput;
}

export function parseDelegateMandate(value: unknown): DelegateMandateInput {
  return delegateMandateSchema.parse(value) as DelegateMandateInput;
}

export function normalizeRootRules(input: RootPolicyInput): OriginRule[] {
  assertPositiveAtomic(input.budgetAtomic, "budgetAtomic");
  assertPositiveAtomic(input.maxPerPaymentAtomic, "maxPerPaymentAtomic");
  if (BigInt(input.maxPerPaymentAtomic) > BigInt(input.budgetAtomic)) {
    throw new SpendTreeError("BAD_INPUT", "maxPerPaymentAtomic cannot exceed budgetAtomic");
  }
  assertFutureExpiry(input.expiresAt);

  return input.allowedOrigins.map((rule) => {
    const max = rule.maxPerPaymentAtomic ?? input.maxPerPaymentAtomic;
    assertPositiveAtomic(max, "allowedOrigins.maxPerPaymentAtomic");
    if (BigInt(max) > BigInt(input.maxPerPaymentAtomic)) {
      throw new SpendTreeError("BAD_INPUT", "An origin maximum cannot exceed the mandate maximum");
    }
    return {
      origin: normalizeOrigin(rule.origin),
      payTo: unique(rule.payTo.map(normalizeAddress)),
      methods: unique(rule.methods ?? (["GET"] satisfies HttpMethod[])),
      pathPrefixes: unique(rule.pathPrefixes ?? ["/"]),
      maxPerPaymentAtomic: max,
    };
  });
}

export function normalizeDelegatedRules(parent: MandateRecord, input: DelegateMandateInput): OriginRule[] {
  assertPositiveAtomic(input.budgetAtomic, "budgetAtomic");
  assertPositiveAtomic(input.maxPerPaymentAtomic, "maxPerPaymentAtomic");
  if (BigInt(input.budgetAtomic) > BigInt(parent.budgetAtomic)) {
    throw new SpendTreeError("POLICY_DENIED", "Child budget cannot exceed parent budget");
  }
  if (BigInt(input.maxPerPaymentAtomic) > BigInt(parent.maxPerPaymentAtomic)) {
    throw new SpendTreeError("POLICY_DENIED", "Child per-payment maximum cannot exceed its parent");
  }
  if (Date.parse(input.expiresAt) > Date.parse(parent.expiresAt)) {
    throw new SpendTreeError("POLICY_DENIED", "Child expiry cannot outlive its parent");
  }
  assertFutureExpiry(input.expiresAt);

  if (!input.allowedOrigins) return structuredClone(parent.allowedOrigins);
  const normalized = input.allowedOrigins.map((rule) => ({
    origin: normalizeOrigin(rule.origin),
    payTo: unique(rule.payTo.map(normalizeAddress)),
    methods: unique(rule.methods),
    pathPrefixes: unique(rule.pathPrefixes),
    maxPerPaymentAtomic: rule.maxPerPaymentAtomic,
  }));

  for (const child of normalized) {
    const parentRule = parent.allowedOrigins.find((candidate) => candidate.origin === child.origin);
    if (!parentRule) throw new SpendTreeError("POLICY_DENIED", `Origin not allowed by parent: ${child.origin}`);
    if (BigInt(child.maxPerPaymentAtomic) > BigInt(parentRule.maxPerPaymentAtomic)) {
      throw new SpendTreeError("POLICY_DENIED", `Origin maximum expands parent policy: ${child.origin}`);
    }
    if (child.payTo.some((address) => !parentRule.payTo.includes(address))) {
      throw new SpendTreeError("POLICY_DENIED", `Receiving address expands parent policy: ${child.origin}`);
    }
    if (child.methods.some((method) => !parentRule.methods.includes(method))) {
      throw new SpendTreeError("POLICY_DENIED", `HTTP method expands parent policy: ${child.origin}`);
    }
    if (
      child.pathPrefixes.some(
        (prefix) => !parentRule.pathPrefixes.some((parentPrefix) => prefix.startsWith(parentPrefix)),
      )
    ) {
      throw new SpendTreeError("POLICY_DENIED", `Path prefix expands parent policy: ${child.origin}`);
    }
  }
  return normalized;
}

export function assertRequestAllowed(mandate: MandateRecord, request: ValidatedRequest): OriginRule {
  assertMandateActive(mandate);
  const rule = mandate.allowedOrigins.find((candidate) => candidate.origin === request.url.origin);
  if (!rule) throw new SpendTreeError("POLICY_DENIED", `Origin is not allowed: ${request.url.origin}`);
  if (!rule.methods.includes(request.method)) {
    throw new SpendTreeError("POLICY_DENIED", `${request.method} is not allowed for ${request.url.origin}`);
  }
  if (!rule.pathPrefixes.some((prefix) => request.url.pathname.startsWith(prefix))) {
    throw new SpendTreeError("POLICY_DENIED", `Path is not allowed: ${request.url.pathname}`);
  }
  return rule;
}

export function assertQuoteAllowed(
  mandate: MandateRecord,
  rule: OriginRule,
  amountAtomic: string,
  normalizedPayTo: string,
): void {
  assertMandateActive(mandate);
  assertPositiveAtomic(amountAtomic, "payment amount");
  if (!rule.payTo.includes(normalizedPayTo)) {
    throw new SpendTreeError("POLICY_DENIED", `Receiving address is not pinned for ${rule.origin}`);
  }
  if (BigInt(amountAtomic) > BigInt(rule.maxPerPaymentAtomic)) {
    throw new SpendTreeError("POLICY_DENIED", "Payment exceeds the origin limit");
  }
  if (BigInt(amountAtomic) > BigInt(mandate.maxPerPaymentAtomic)) {
    throw new SpendTreeError("POLICY_DENIED", "Payment exceeds the mandate limit");
  }
}

export function assertMandateActive(mandate: MandateRecord): void {
  if (mandate.revokedAt) throw new SpendTreeError("MANDATE_REVOKED", `Mandate ${mandate.id} is revoked`);
  if (Date.parse(mandate.expiresAt) <= Date.now()) {
    throw new SpendTreeError("MANDATE_EXPIRED", `Mandate ${mandate.id} has expired`);
  }
}

function assertPositiveAtomic(value: string, field: string): void {
  if (!/^[1-9]\d*$/.test(value)) {
    throw new SpendTreeError("BAD_INPUT", `${field} must be a positive atomic-unit integer`);
  }
}

function assertFutureExpiry(value: string): void {
  const time = Date.parse(value);
  if (!Number.isFinite(time) || time <= Date.now()) {
    throw new SpendTreeError("BAD_INPUT", "expiresAt must be a valid future timestamp");
  }
}

function unique<T>(items: T[]): T[] {
  return [...new Set(items)];
}
