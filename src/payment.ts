import { x402Client } from "@x402/core/client";
import { decodePaymentRequiredHeader, x402HTTPClient } from "@x402/core/http";
import { validatePaymentRequired } from "@x402/core/schemas";
import type { PaymentPayload, PaymentRequired, PaymentRequirements, SettleResponse } from "@x402/core/types";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import type { ClientEvmSigner } from "@x402/evm";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { createPublicClient, getAddress, http, keccak256, toBytes, type Hex } from "viem";
import { base } from "viem/chains";
import {
  BASE_MAINNET,
  BASE_USDC,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  X402_SCHEME,
  X402_VERSION,
} from "./constants.js";
import { normalizeAddress, requestHash, sha256, stableJson, validatePaidFetchInput } from "./canonical.js";
import { SpendTreeError } from "./errors.js";
import { validateOutputContract } from "./output-contract.js";
import { assertQuoteAllowed, assertRequestAllowed } from "./policy.js";
import { SpendStore } from "./store.js";
import type {
  PaidFetchInput,
  PaidFetchResult,
  StoredResponse,
  ValidatedQuote,
  ValidatedRequest,
} from "./types.js";

// 300 seconds is the current default emitted by the official x402 resource
// server. The one-use signer still enforces the exact quoted upper bound.
const MAX_AUTHORIZATION_TIMEOUT_SECONDS = 300;
const TRANSFER_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
};

export interface PaymentEngineOptions {
  store: SpendStore;
  privateKey: string;
  fetchImpl?: typeof globalThis.fetch;
  timeoutMs?: number;
  maxResponseBytes?: number;
  rpcUrl?: string;
  receiptVerifier?: ReceiptVerifier;
}

export type ReceiptVerifier = (
  settlement: SettleResponse,
  quote: ValidatedQuote,
  expectedPayer: string,
  expectedNonce: string,
) => Promise<void>;

export class PaymentEngine {
  private readonly store: SpendStore;
  private readonly account: PrivateKeyAccount;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly receiptVerifier: ReceiptVerifier;

  constructor(options: PaymentEngineOptions) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(options.privateKey)) {
      throw new SpendTreeError("BAD_INPUT", "SPENDTREE_PRIVATE_KEY must be a 32-byte hex private key");
    }
    this.store = options.store;
    this.account = privateKeyToAccount(options.privateKey as `0x${string}`);
    this.store.bindWallet(this.account.address);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.receiptVerifier = options.receiptVerifier ?? createBaseReceiptVerifier(options.rpcUrl);
  }

  get walletAddress(): string {
    return this.account.address;
  }

  async paidFetch(capability: string, input: PaidFetchInput): Promise<PaidFetchResult> {
    const request = validatePaidFetchInput(input);
    const mandate = this.store.requireMandateByCapability(capability);
    assertRequestAllowed(mandate, request);
    const frozenRequestHash = requestHash(request);
    const existingReplay = this.store.findReplay(
      capability,
      request.idempotencyKey,
      frozenRequestHash,
    );
    if (existingReplay) return replayResult(existingReplay.payment, existingReplay.response, request);
    const requestInit = this.buildRequestInit(request);

    const initial = await this.safeFetch(request.url, requestInit, false);
    if (isRedirect(initial.status)) {
      throw new SpendTreeError("POLICY_DENIED", "Redirects are disabled for paid requests");
    }
    if (initial.status !== 402) {
      const response = await readBoundedResponse(initial, this.maxResponseBytes);
      const outputContract = validateOutputContract(response, request.requiredJsonPaths, {
        paid: false,
        settled: false,
      });
      return {
        paid: false,
        replayed: false,
        ...(outputContract ? { outputContract } : {}),
        response: publicResponse(response),
      };
    }

    const paymentRequired = this.parsePaymentRequired(initial, request);
    const quote = this.selectQuote(paymentRequired, request, mandate);
    const reservation = this.store.reservePayment({
      capability,
      request,
      requestHash: frozenRequestHash,
      quote,
    });

    if (reservation.kind === "replay") {
      return replayResult(reservation.payment, reservation.response, request);
    }

    const restrictedRequired: PaymentRequired = {
      ...paymentRequired,
      accepts: [quote.requirements],
    };

    let payload: PaymentPayload;
    try {
      payload = await this.createConstrainedPayload(
        restrictedRequired,
        quote,
        reservation.payment.id,
      );
    } catch (error) {
      this.store.failBeforeSignature(reservation.payment.id, errorMessage(error));
      throw new SpendTreeError("UPSTREAM_ERROR", "The constrained x402 signer rejected the payment", {
        paymentId: reservation.payment.id,
      }, { cause: error });
    }

    const signed = extractSignedPayload(payload);
    this.store.markCommitted(reservation.payment.id, {
      nonce: signed.nonce,
      paymentPayloadJson: JSON.stringify(payload),
      signatureHash: sha256(signed.signature),
    });

    const httpClient = new x402HTTPClient(new x402Client());
    const paidHeaders = new Headers(requestInit.headers);
    for (const [name, value] of Object.entries(httpClient.encodePaymentSignatureHeader(payload))) {
      paidHeaders.set(name, value);
    }

    let paidResponse: Response;
    try {
      paidResponse = await this.safeFetch(
        request.url,
        { ...requestInit, headers: paidHeaders },
        true,
      );
    } catch (error) {
      this.store.markIndeterminate(reservation.payment.id, errorMessage(error));
      throw new SpendTreeError(
        "PAYMENT_INDETERMINATE",
        "The signed authorization may still be settled; SpendTree will not sign a replacement",
        { paymentId: reservation.payment.id },
        { cause: error },
      );
    }

    let settlement: SettleResponse;
    try {
      settlement = httpClient.getPaymentSettleResponse((name) => paidResponse.headers.get(name));
      this.assertSettlement(settlement, quote);
    } catch (error) {
      this.store.markIndeterminate(reservation.payment.id, errorMessage(error));
      throw new SpendTreeError(
        "PAYMENT_INDETERMINATE",
        "The merchant did not return a trustworthy settlement result; no replacement will be signed",
        { paymentId: reservation.payment.id },
        { cause: error },
      );
    }

    const response = await readBoundedResponseSafe(paidResponse, this.maxResponseBytes);
    let onchainVerified = true;
    let verificationError: string | null = null;
    try {
      await this.receiptVerifier(settlement, quote, this.account.address, signed.nonce);
    } catch (error) {
      onchainVerified = false;
      verificationError = `Onchain verification pending or failed: ${errorMessage(error)}`;
    }
    const settledPayment = this.store.recordSettlement(
      reservation.payment.id,
      { transaction: settlement.transaction, payer: settlement.payer ?? null },
      response,
      onchainVerified,
      verificationError,
    );
    const outputContract = validateOutputContract(response, request.requiredJsonPaths, {
      paymentId: reservation.payment.id,
      paid: true,
      settled: true,
      paymentStatus: settledPayment.status,
      onchainVerified: settledPayment.onchainVerified,
      replayed: false,
    });

    return {
      paid: true,
      replayed: false,
      paymentId: reservation.payment.id,
      amountAtomic: quote.amountAtomic,
      transaction: settlement.transaction,
      settlement,
      onchainVerified,
      ...(outputContract ? { outputContract } : {}),
      response: publicResponse(response),
    };
  }

  private parsePaymentRequired(response: Response, request: ValidatedRequest): PaymentRequired {
    const raw = response.headers.get("PAYMENT-REQUIRED");
    if (!raw || raw.length > 64 * 1024) {
      throw new SpendTreeError("PAYMENT_REQUIRED_INVALID", "Missing or oversized PAYMENT-REQUIRED header");
    }
    let decoded: ReturnType<typeof validatePaymentRequired>;
    try {
      decoded = validatePaymentRequired(decodePaymentRequiredHeader(raw));
    } catch (error) {
      throw new SpendTreeError("PAYMENT_REQUIRED_INVALID", "Malformed PAYMENT-REQUIRED header", undefined, {
        cause: error,
      });
    }
    if (decoded.x402Version !== X402_VERSION) {
      throw new SpendTreeError("PAYMENT_REQUIRED_INVALID", "Only x402 v2 is supported");
    }
    const paymentRequired: PaymentRequired = {
      x402Version: X402_VERSION,
      resource: {
        url: decoded.resource.url,
        ...(decoded.resource.description === undefined ? {} : { description: decoded.resource.description }),
        ...(decoded.resource.mimeType === undefined ? {} : { mimeType: decoded.resource.mimeType }),
        ...(decoded.resource.serviceName === undefined ? {} : { serviceName: decoded.resource.serviceName }),
        ...(decoded.resource.tags === undefined ? {} : { tags: decoded.resource.tags }),
        ...(decoded.resource.iconUrl === undefined ? {} : { iconUrl: decoded.resource.iconUrl }),
      },
      accepts: decoded.accepts.map((requirements) => ({
        ...requirements,
        network: requirements.network as PaymentRequirements["network"],
        extra: requirements.extra ?? {},
      })),
      ...(decoded.error ? { error: decoded.error } : {}),
      ...(decoded.extensions ? { extensions: decoded.extensions } : {}),
    };
    // `error` is informational in a PaymentRequired response. Official x402
    // resource servers commonly set it to "Payment required" for the initial
    // unsigned request, so its presence must not make an otherwise valid quote
    // unusable. Settlement failures are handled from the paid response instead.
    let resourceUrl: URL;
    try {
      resourceUrl = new URL(paymentRequired.resource.url);
    } catch {
      throw new SpendTreeError("PAYMENT_REQUIRED_INVALID", "The payment resource URL is invalid");
    }
    if (resourceUrl.href !== request.url.href) {
      throw new SpendTreeError("PAYMENT_REQUIRED_INVALID", "Payment resource URL does not match the request URL");
    }
    return paymentRequired;
  }

  private selectQuote(
    paymentRequired: PaymentRequired,
    request: ValidatedRequest,
    mandate: ReturnType<SpendStore["requireMandateByCapability"]>,
  ): ValidatedQuote {
    const rule = assertRequestAllowed(mandate, request);
    const candidates: ValidatedQuote[] = [];
    for (const requirements of paymentRequired.accepts) {
      try {
        if (requirements.scheme !== X402_SCHEME || requirements.network !== BASE_MAINNET) continue;
        if (normalizeAddress(requirements.asset) !== BASE_USDC) continue;
        if (!/^[1-9]\d*$/.test(requirements.amount)) continue;
        if (
          !Number.isInteger(requirements.maxTimeoutSeconds) ||
          requirements.maxTimeoutSeconds < 6 ||
          requirements.maxTimeoutSeconds > MAX_AUTHORIZATION_TIMEOUT_SECONDS
        ) {
          continue;
        }
        const extra = requirements.extra ?? {};
        if (extra.assetTransferMethod !== undefined && extra.assetTransferMethod !== "eip3009") continue;
        if (extra.name !== "USD Coin" || extra.version !== "2") continue;
        const normalizedPayTo = normalizeAddress(requirements.payTo);
        assertQuoteAllowed(mandate, rule, requirements.amount, normalizedPayTo);
        candidates.push({
          requirements: {
            ...requirements,
            asset: BASE_USDC,
            payTo: normalizedPayTo,
          },
          amountAtomic: requirements.amount,
          normalizedPayTo,
          quoteHash: sha256(
            stableJson({
              x402Version: paymentRequired.x402Version,
              resource: paymentRequired.resource,
              requirements,
              extensions: paymentRequired.extensions ?? null,
            }),
          ),
        });
      } catch {
        // A malformed or policy-denied option is not eligible. Another advertised
        // option may still satisfy the mandate.
      }
    }
    candidates.sort((a, b) => (BigInt(a.amountAtomic) < BigInt(b.amountAtomic) ? -1 : 1));
    const selected = candidates[0];
    if (!selected) {
      throw new SpendTreeError(
        "POLICY_DENIED",
        "No advertised payment option satisfies the Base-USDC mandate",
      );
    }
    return selected;
  }

  private async createConstrainedPayload(
    paymentRequired: PaymentRequired,
    quote: ValidatedQuote,
    reservationId: string,
  ): Promise<PaymentPayload> {
    const signer = createConstrainedSigner(this.account, quote, reservationId);
    return this.createClient(signer).createPaymentPayload(paymentRequired);
  }

  private createClient(signer: ClientEvmSigner): x402Client {
    return new x402Client().register(BASE_MAINNET, new ExactEvmScheme(signer));
  }

  private buildRequestInit(request: ValidatedRequest): RequestInit {
    const headers = new Headers({
      Accept: "application/json, text/plain;q=0.9, */*;q=0.1",
    });
    if (request.body !== undefined) {
      headers.set("Content-Type", request.contentType ?? "application/json");
    }
    const init: RequestInit = {
      method: request.method,
      headers,
      redirect: "manual",
    };
    if (request.body !== undefined) init.body = request.body;
    return init;
  }

  private async safeFetch(url: URL, init: RequestInit, signatureSubmitted: boolean): Promise<Response> {
    try {
      return await this.fetchImpl(url, {
        ...init,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      if (signatureSubmitted) throw error;
      throw new SpendTreeError("UPSTREAM_ERROR", "Unsigned request failed before any payment was signed", undefined, {
        cause: error,
      });
    }
  }

  private assertSettlement(settlement: SettleResponse, quote: ValidatedQuote): void {
    if (settlement.success !== true) throw new Error(settlement.errorMessage ?? "Settlement failed");
    if (settlement.network !== BASE_MAINNET) throw new Error("Settlement network mismatch");
    if (!/^0x[0-9a-fA-F]{64}$/.test(settlement.transaction)) {
      throw new Error("Settlement transaction hash is invalid");
    }
    if (settlement.payer && normalizeAddress(settlement.payer) !== normalizeAddress(this.account.address)) {
      throw new Error("Settlement payer mismatch");
    }
    if (settlement.amount !== undefined && settlement.amount !== quote.amountAtomic) {
      throw new Error("Settlement amount mismatch");
    }
  }
}

export function createConstrainedSigner(
  account: PrivateKeyAccount,
  quote: ValidatedQuote,
  reservationId: string,
): ClientEvmSigner {
  let used = false;
  return {
    address: account.address,
    async signTypedData(input) {
      if (used) throw new SpendTreeError("POLICY_DENIED", "The payment signer is one-use only");
      assertExactTypedData(input, account, quote, reservationId);
      used = true;
      return account.signTypedData(input as Parameters<PrivateKeyAccount["signTypedData"]>[0]);
    },
  };
}

function assertExactTypedData(
  input: Parameters<ClientEvmSigner["signTypedData"]>[0],
  account: PrivateKeyAccount,
  quote: ValidatedQuote,
  reservationId: string,
): void {
  const expectedDomain = {
    name: "USD Coin",
    version: "2",
    chainId: 8453,
    verifyingContract: BASE_USDC,
  };
  if (stableJson(input.domain) !== stableJson(expectedDomain)) {
    throw new SpendTreeError("POLICY_DENIED", "Unexpected EIP-712 domain", { reservationId });
  }
  if (input.primaryType !== "TransferWithAuthorization" || stableJson(input.types) !== stableJson(TRANSFER_TYPES)) {
    throw new SpendTreeError("POLICY_DENIED", "Unexpected EIP-712 payment type", { reservationId });
  }
  const keys = Object.keys(input.message).sort();
  if (stableJson(keys) !== stableJson(["from", "nonce", "to", "validAfter", "validBefore", "value"])) {
    throw new SpendTreeError("POLICY_DENIED", "Unexpected EIP-712 message fields", { reservationId });
  }
  if (normalizeAddress(String(input.message.from)) !== normalizeAddress(account.address)) {
    throw new SpendTreeError("POLICY_DENIED", "Payment source does not match the wallet", { reservationId });
  }
  if (normalizeAddress(String(input.message.to)) !== quote.normalizedPayTo) {
    throw new SpendTreeError("POLICY_DENIED", "Payment destination does not match the reservation", { reservationId });
  }
  if (toBigInt(input.message.value) !== BigInt(quote.amountAtomic) || toBigInt(input.message.validAfter) !== 0n) {
    throw new SpendTreeError("POLICY_DENIED", "Payment amount or validity start is invalid", { reservationId });
  }
  const now = BigInt(Math.floor(Date.now() / 1000));
  const validBefore = toBigInt(input.message.validBefore);
  if (
    validBefore <= now + 5n ||
    validBefore > now + BigInt(quote.requirements.maxTimeoutSeconds) + 2n
  ) {
    throw new SpendTreeError("POLICY_DENIED", "Payment authorization expiry is outside the reservation", {
      reservationId,
    });
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(input.message.nonce))) {
    throw new SpendTreeError("POLICY_DENIED", "Payment nonce is not bytes32", { reservationId });
  }
}

function extractSignedPayload(payload: PaymentPayload): { nonce: string; signature: string } {
  const authorization = payload.payload.authorization;
  const signature = payload.payload.signature;
  if (!authorization || typeof authorization !== "object" || typeof signature !== "string") {
    throw new SpendTreeError("INTERNAL_ERROR", "x402 produced an unexpected EIP-3009 payload");
  }
  const nonce = (authorization as Record<string, unknown>).nonce;
  if (typeof nonce !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(nonce)) {
    throw new SpendTreeError("INTERNAL_ERROR", "x402 produced an invalid EIP-3009 nonce");
  }
  return { nonce, signature };
}

async function readBoundedResponse(response: Response, maxBytes: number): Promise<StoredResponse> {
  const body = response.body;
  if (!body) {
    return {
      status: response.status,
      contentType: response.headers.get("content-type"),
      bodyBase64: "",
      responseHash: sha256(""),
      truncated: false,
    };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    const remaining = maxBytes - size;
    if (value.byteLength > remaining) {
      if (remaining > 0) chunks.push(value.subarray(0, remaining));
      size = maxBytes;
      truncated = true;
      await reader.cancel("SpendTree response limit reached");
      break;
    }
    chunks.push(value);
    size += value.byteLength;
  }
  const bytes = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size);
  return {
    status: response.status,
    contentType: response.headers.get("content-type"),
    bodyBase64: bytes.toString("base64"),
    responseHash: sha256(bytes),
    truncated,
  };
}

async function readBoundedResponseSafe(response: Response, maxBytes: number): Promise<StoredResponse> {
  try {
    return await readBoundedResponse(response, maxBytes);
  } catch {
    return {
      status: response.status,
      contentType: response.headers.get("content-type"),
      bodyBase64: "",
      responseHash: sha256(""),
      truncated: true,
    };
  }
}

function publicResponse(response: StoredResponse): PaidFetchResult["response"] {
  return {
    status: response.status,
    contentType: response.contentType,
    bodyBase64: response.bodyBase64,
    encoding: "base64",
    truncated: response.truncated,
  };
}

function replayResult(
  payment: ReturnType<SpendStore["requirePayment"]>,
  response: StoredResponse,
  request: ValidatedRequest,
): PaidFetchResult {
  const outputContract = validateOutputContract(response, request.requiredJsonPaths, {
    paymentId: payment.id,
    paid: true,
    settled: true,
    paymentStatus: payment.status,
    onchainVerified: payment.onchainVerified,
    replayed: true,
  });
  return {
    paid: true,
    replayed: true,
    paymentId: payment.id,
    amountAtomic: payment.amountAtomic,
    ...(payment.transaction ? { transaction: payment.transaction } : {}),
    onchainVerified: payment.onchainVerified,
    ...(outputContract ? { outputContract } : {}),
    response: publicResponse(response),
  };
}

function toBigInt(value: unknown): bigint {
  if (typeof value !== "bigint" && typeof value !== "string" && typeof value !== "number") {
    throw new SpendTreeError("POLICY_DENIED", "Typed-data integer has an invalid type");
  }
  return BigInt(value);
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const TRANSFER_TOPIC = keccak256(toBytes("Transfer(address,address,uint256)"));
const AUTHORIZATION_USED_TOPIC = keccak256(toBytes("AuthorizationUsed(address,bytes32)"));

interface ReceiptLog {
  address: string;
  topics: readonly (string | null)[];
  data: string;
}

export function assertBaseUsdcPaymentReceipt(
  logs: readonly ReceiptLog[],
  quote: ValidatedQuote,
  expectedPayer: string,
  expectedNonce: string,
): void {
  const normalizedPayer = normalizeAddress(expectedPayer);
  const normalizedNonce = expectedNonce.toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(normalizedNonce)) {
    throw new Error("Expected EIP-3009 nonce is invalid");
  }

  let transferFound = false;
  let authorizationUsedFound = false;
  for (const log of logs) {
    try {
      if (normalizeAddress(log.address) !== BASE_USDC) continue;
      const topic0 = log.topics[0]?.toLowerCase();
      if (topic0 === TRANSFER_TOPIC.toLowerCase()) {
        const fromTopic = log.topics[1];
        const toTopic = log.topics[2];
        if (!fromTopic || !toTopic || !log.data) continue;
        const from = getAddress(`0x${fromTopic.slice(-40)}`);
        const to = getAddress(`0x${toTopic.slice(-40)}`);
        if (
          from === normalizedPayer &&
          to === quote.normalizedPayTo &&
          BigInt(log.data) === BigInt(quote.amountAtomic)
        ) {
          transferFound = true;
        }
      } else if (topic0 === AUTHORIZATION_USED_TOPIC.toLowerCase()) {
        const authorizerTopic = log.topics[1];
        const nonceTopic = log.topics[2];
        if (!authorizerTopic || !nonceTopic) continue;
        const authorizer = getAddress(`0x${authorizerTopic.slice(-40)}`);
        if (authorizer === normalizedPayer && nonceTopic.toLowerCase() === normalizedNonce) {
          authorizationUsedFound = true;
        }
      }
    } catch {
      // Malformed or unrelated logs cannot prove this payment.
    }
  }
  if (!transferFound) {
    throw new Error("Transaction does not contain the reserved USDC Transfer event");
  }
  if (!authorizationUsedFound) {
    throw new Error("Transaction does not contain the reserved USDC AuthorizationUsed event");
  }
}

function createBaseReceiptVerifier(rpcUrl?: string): ReceiptVerifier {
  const publicClient = createPublicClient({
    chain: base,
    transport: http(rpcUrl),
  });
  return async (settlement, quote, expectedPayer, expectedNonce) => {
    const receipt = await publicClient.waitForTransactionReceipt({
      hash: settlement.transaction as Hex,
      confirmations: 1,
      timeout: 15_000,
    });
    if (receipt.status !== "success") throw new Error("Base transaction reverted");
    assertBaseUsdcPaymentReceipt(receipt.logs, quote, expectedPayer, expectedNonce);
  };
}
