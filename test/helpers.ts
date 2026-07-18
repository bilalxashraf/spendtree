import type { PaymentRequired, PaymentRequirements } from "@x402/core/types";
import { BASE_MAINNET, BASE_USDC } from "../src/constants.js";
import type { RootPolicyInput, ValidatedQuote } from "../src/types.js";
import { sha256, stableJson } from "../src/canonical.js";

export const PAY_TO = "0x1111111111111111111111111111111111111111";
export const OTHER_PAY_TO = "0x2222222222222222222222222222222222222222";
export const TEST_PRIVATE_KEY = `0x${"01".padStart(64, "0")}`;

export function future(seconds = 3600): string {
  return new Date(Date.now() + seconds * 1000).toISOString();
}

export function rootPolicy(overrides: Partial<RootPolicyInput> = {}): RootPolicyInput {
  return {
    name: "root",
    subject: "test-agent",
    budgetAtomic: "100",
    maxPerPaymentAtomic: "60",
    expiresAt: future(),
    allowedOrigins: [
      {
        origin: "https://api.example.com",
        payTo: [PAY_TO],
        methods: ["GET", "POST"],
        pathPrefixes: ["/paid"],
        maxPerPaymentAtomic: "60",
      },
    ],
    ...overrides,
  };
}

export function requirements(amount = "40", payTo = PAY_TO): PaymentRequirements {
  return {
    scheme: "exact",
    network: BASE_MAINNET,
    asset: BASE_USDC,
    amount,
    payTo,
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
  };
}

export function paymentRequired(url: string, amount = "40", payTo = PAY_TO): PaymentRequired {
  return {
    x402Version: 2,
    resource: { url, description: "Test paid resource", mimeType: "application/json" },
    accepts: [requirements(amount, payTo)],
    error: "Payment required",
  };
}

export function quote(amount = "40", payTo = PAY_TO): ValidatedQuote {
  const req = requirements(amount, payTo);
  return {
    requirements: req,
    amountAtomic: amount,
    normalizedPayTo: payTo,
    quoteHash: sha256(stableJson(req)),
  };
}
