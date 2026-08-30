import type { PaymentRequirements, SettleResponse } from "@x402/core/types";

export type HttpMethod = "GET" | "POST";

export interface OriginRule {
  origin: string;
  payTo: string[];
  methods: HttpMethod[];
  pathPrefixes: string[];
  maxPerPaymentAtomic: string;
}

export interface RootPolicyInput {
  name: string;
  subject: string;
  budgetAtomic: string;
  maxPerPaymentAtomic: string;
  expiresAt: string;
  allowedOrigins: Array<{
    origin: string;
    payTo: string[];
    methods?: HttpMethod[];
    pathPrefixes?: string[];
    maxPerPaymentAtomic?: string;
  }>;
}

export interface DelegateMandateInput {
  name: string;
  subject: string;
  budgetAtomic: string;
  maxPerPaymentAtomic: string;
  expiresAt: string;
  allowedOrigins?: OriginRule[];
}

export interface MandateRecord {
  id: string;
  parentId: string | null;
  name: string;
  subject: string;
  budgetAtomic: string;
  maxPerPaymentAtomic: string;
  allowedOrigins: OriginRule[];
  expiresAt: string;
  createdAt: string;
  revokedAt: string | null;
  spentAtomic: string;
  reservedAtomic: string;
}

export interface CreatedMandate {
  mandate: MandateRecord;
  capability: string;
}

export interface PaidFetchInput {
  url: string;
  method?: HttpMethod;
  body?: string;
  contentType?: "application/json" | "text/plain";
  requiredJsonPaths?: string[];
  idempotencyKey: string;
  purpose: string;
}

export interface ValidatedRequest {
  url: URL;
  method: HttpMethod;
  body?: string;
  contentType?: "application/json" | "text/plain";
  requiredJsonPaths: string[];
  idempotencyKey: string;
  purpose: string;
}

export interface OutputContractEvidence {
  schema: "spendtree.required-json-paths.v1";
  digest: string;
  requiredJsonPaths: string[];
  valid: true;
}

export interface ValidatedQuote {
  requirements: PaymentRequirements;
  amountAtomic: string;
  normalizedPayTo: string;
  quoteHash: string;
}

export type PaymentStatus =
  | "reserved"
  | "committed"
  | "settled"
  | "reported_settled"
  | "indeterminate"
  | "failed_before_signature";

export interface PaymentRecord {
  id: string;
  rootId: string;
  mandateId: string;
  idempotencyKey: string;
  status: PaymentStatus;
  amountAtomic: string;
  payTo: string;
  network: string;
  asset: string;
  method: HttpMethod;
  url: string;
  requestHash: string;
  quoteHash: string;
  purpose: string;
  nonce: string | null;
  paymentPayloadJson: string | null;
  signatureHash: string | null;
  transaction: string | null;
  payer: string | null;
  responseStatus: number | null;
  responseContentType: string | null;
  responseBodyBase64: string | null;
  responseHash: string | null;
  responseTruncated: boolean;
  onchainVerified: boolean;
  error: string | null;
  createdAt: string;
  committedAt: string | null;
  settledAt: string | null;
}

export interface StoredResponse {
  status: number;
  contentType: string | null;
  bodyBase64: string;
  responseHash: string;
  truncated: boolean;
}

export interface PaidFetchResult {
  paid: boolean;
  replayed: boolean;
  paymentId?: string;
  amountAtomic?: string;
  transaction?: string;
  settlement?: SettleResponse;
  onchainVerified?: boolean;
  outputContract?: OutputContractEvidence;
  response: {
    status: number;
    contentType: string | null;
    bodyBase64: string;
    encoding: "base64";
    truncated: boolean;
  };
}

export interface SpendSummary {
  mandate: MandateRecord;
  remainingAtomic: string;
  ancestry: MandateRecord[];
  descendants: MandateRecord[];
  recentPayments: PublicPaymentRecord[];
}

export type PublicPaymentRecord = Omit<PaymentRecord, "paymentPayloadJson">;
