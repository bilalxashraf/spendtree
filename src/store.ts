import { randomBytes, randomUUID } from "node:crypto";
import { dirname } from "node:path";
import { mkdirSync } from "node:fs";
import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import { CAPABILITY_PREFIX } from "./constants.js";
import { sha256 } from "./canonical.js";
import { SpendTreeError } from "./errors.js";
import {
  assertMandateActive,
  assertQuoteAllowed,
  assertRequestAllowed,
  normalizeDelegatedRules,
  normalizeRootRules,
} from "./policy.js";
import type {
  CreatedMandate,
  DelegateMandateInput,
  MandateRecord,
  PaymentRecord,
  PublicPaymentRecord,
  RootPolicyInput,
  SpendSummary,
  StoredResponse,
  ValidatedQuote,
  ValidatedRequest,
} from "./types.js";

type SqlRow = Record<string, SQLOutputValue>;

export interface ReservePaymentInput {
  capability: string;
  request: ValidatedRequest;
  requestHash: string;
  quote: ValidatedQuote;
}

export type ReservePaymentResult =
  | { kind: "reserved"; payment: PaymentRecord; mandate: MandateRecord }
  | { kind: "replay"; payment: PaymentRecord; response: StoredResponse };

export interface ReplayPaymentResult {
  payment: PaymentRecord;
  response: StoredResponse;
}

export class SpendStore {
  readonly db: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA foreign_keys = ON");
    this.db.exec("PRAGMA journal_mode = WAL");
    this.db.exec("PRAGMA synchronous = FULL");
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.migrate();
    this.db.enableDefensive(true);
  }

  close(): void {
    this.db.close();
  }

  bindWallet(walletAddress: string): string {
    const normalized = normalizeWalletAddress(walletAddress);
    return this.withImmediate(() => {
      const row = this.db
        .prepare("SELECT value FROM metadata WHERE key = 'wallet_address'")
        .get() as SqlRow | undefined;
      if (!row) {
        const historicalWallets = new Set<string>();
        const historicalRows = this.db
          .prepare(`
            SELECT payer, payment_payload_json FROM payments
             WHERE payer IS NOT NULL OR payment_payload_json IS NOT NULL
          `)
          .all() as SqlRow[];
        for (const historical of historicalRows) {
          const payer = asNullableString(historical.payer);
          if (payer) historicalWallets.add(normalizeWalletAddress(payer));
          const payloadJson = asNullableString(historical.payment_payload_json);
          if (payloadJson) {
            let from: unknown;
            try {
              const payload = JSON.parse(payloadJson) as {
                payload?: { authorization?: { from?: unknown } };
              };
              from = payload.payload?.authorization?.from;
            } catch {
              throw new SpendTreeError(
                "BAD_INPUT",
                "Cannot infer the historical wallet from a malformed signed payment payload",
              );
            }
            if (typeof from !== "string") {
              throw new SpendTreeError(
                "BAD_INPUT",
                "Cannot infer the historical wallet from a signed payment payload",
              );
            }
            historicalWallets.add(normalizeWalletAddress(from));
          }
        }
        if (historicalWallets.size > 1) {
          throw new SpendTreeError(
            "BAD_INPUT",
            "Historical payments contain more than one signing wallet; use a new SpendTree home",
          );
        }
        const historicalWallet = historicalWallets.values().next().value as string | undefined;
        if (historicalWallet && historicalWallet !== normalized) {
          throw new SpendTreeError(
            "BAD_INPUT",
            `This SpendTree database contains payments from wallet ${historicalWallet}, not ${normalized}`,
          );
        }
        this.db
          .prepare("INSERT INTO metadata (key, value) VALUES ('wallet_address', ?)")
          .run(normalized);
        return normalized;
      }
      const bound = asString(row.value).toLowerCase();
      if (bound !== normalized) {
        throw new SpendTreeError(
          "BAD_INPUT",
          `This SpendTree database is bound to wallet ${bound}, not ${normalized}`,
        );
      }
      return bound;
    });
  }

  createRoot(input: RootPolicyInput): CreatedMandate {
    const capability = createCapability();
    const now = new Date().toISOString();
    const mandate: MandateRecord = {
      id: randomUUID(),
      parentId: null,
      name: input.name,
      subject: input.subject,
      budgetAtomic: input.budgetAtomic,
      maxPerPaymentAtomic: input.maxPerPaymentAtomic,
      allowedOrigins: normalizeRootRules(input),
      expiresAt: input.expiresAt,
      createdAt: now,
      revokedAt: null,
      spentAtomic: "0",
      reservedAtomic: "0",
    };
    this.insertMandate(mandate, capability);
    return { mandate, capability };
  }

  delegate(parentCapability: string, input: DelegateMandateInput): CreatedMandate {
    return this.withImmediate(() => {
      const parent = this.requireMandateByCapability(parentCapability);
      assertMandateActive(parent);
      const capability = createCapability();
      const mandate: MandateRecord = {
        id: randomUUID(),
        parentId: parent.id,
        name: input.name,
        subject: input.subject,
        budgetAtomic: input.budgetAtomic,
        maxPerPaymentAtomic: input.maxPerPaymentAtomic,
        allowedOrigins: normalizeDelegatedRules(parent, input),
        expiresAt: input.expiresAt,
        createdAt: new Date().toISOString(),
        revokedAt: null,
        spentAtomic: "0",
        reservedAtomic: "0",
      };
      this.insertMandate(mandate, capability);
      return { mandate, capability };
    });
  }

  revokeDescendant(parentCapability: string, descendantId: string): MandateRecord {
    return this.withImmediate(() => {
      const parent = this.requireMandateByCapability(parentCapability);
      const descendant = this.requireMandate(descendantId);
      const ancestry = this.getAncestry(descendant);
      if (!ancestry.some((mandate) => mandate.id === parent.id) || descendant.id === parent.id) {
        throw new SpendTreeError("POLICY_DENIED", "Capability cannot revoke this mandate");
      }
      if (!descendant.revokedAt) {
        const revokedAt = new Date().toISOString();
        this.db.prepare("UPDATE mandates SET revoked_at = ? WHERE id = ?").run(revokedAt, descendant.id);
      }
      return this.requireMandate(descendant.id);
    });
  }

  requireMandateByCapability(capability: string): MandateRecord {
    if (!capability.startsWith(CAPABILITY_PREFIX) || capability.length < 40) {
      throw new SpendTreeError("CAPABILITY_INVALID", "Capability is invalid");
    }
    const row = this.db
      .prepare("SELECT * FROM mandates WHERE capability_hash = ?")
      .get(sha256(capability)) as SqlRow | undefined;
    if (!row) throw new SpendTreeError("CAPABILITY_INVALID", "Capability is invalid");
    return rowToMandate(row);
  }

  requireMandate(id: string): MandateRecord {
    const row = this.db.prepare("SELECT * FROM mandates WHERE id = ?").get(id) as SqlRow | undefined;
    if (!row) throw new SpendTreeError("NOT_FOUND", `Mandate not found: ${id}`);
    return rowToMandate(row);
  }

  findReplay(
    capability: string,
    idempotencyKey: string,
    expectedRequestHash: string,
  ): ReplayPaymentResult | null {
    const mandate = this.requireMandateByCapability(capability);
    const root = this.getAncestry(mandate).at(-1);
    if (!root) throw new SpendTreeError("INTERNAL_ERROR", "Mandate has no root");
    const row = this.db
      .prepare("SELECT * FROM payments WHERE root_id = ? AND idempotency_key = ?")
      .get(root.id, idempotencyKey) as SqlRow | undefined;
    if (!row) return null;
    const payment = rowToPayment(row);
    if (payment.requestHash !== expectedRequestHash) {
      throw new SpendTreeError(
        "DUPLICATE_PAYMENT",
        "The idempotency key was already used for a different request",
        { paymentId: payment.id, status: payment.status },
      );
    }
    if (
      (payment.status === "settled" || payment.status === "reported_settled") &&
      payment.responseStatus !== null &&
      payment.responseBodyBase64 !== null &&
      payment.responseHash !== null
    ) {
      return {
        payment,
        response: {
          status: payment.responseStatus,
          contentType: payment.responseContentType,
          bodyBase64: payment.responseBodyBase64,
          responseHash: payment.responseHash,
          truncated: payment.responseTruncated,
        },
      };
    }
    throw new SpendTreeError(
      "DUPLICATE_PAYMENT",
      `Payment attempt already exists with status ${payment.status}`,
      { paymentId: payment.id, status: payment.status },
    );
  }

  reservePayment(input: ReservePaymentInput): ReservePaymentResult {
    return this.withImmediate(() => {
      const mandate = this.requireMandateByCapability(input.capability);
      const ancestry = this.getAncestry(mandate);
      const root = ancestry.at(-1);
      if (!root) throw new SpendTreeError("INTERNAL_ERROR", "Mandate has no root");
      const existing = this.db
        .prepare("SELECT * FROM payments WHERE root_id = ? AND idempotency_key = ?")
        .get(root.id, input.request.idempotencyKey) as SqlRow | undefined;

      if (existing) {
        const payment = rowToPayment(existing);
        if (payment.requestHash !== input.requestHash || payment.quoteHash !== input.quote.quoteHash) {
          throw new SpendTreeError(
            "DUPLICATE_PAYMENT",
            "The idempotency key was already used for a different request or quote",
            { paymentId: payment.id, status: payment.status },
          );
        }
        if (
          (payment.status === "settled" || payment.status === "reported_settled") &&
          payment.responseStatus !== null &&
          payment.responseBodyBase64 !== null &&
          payment.responseHash !== null
        ) {
          return {
            kind: "replay",
            payment,
            response: {
              status: payment.responseStatus,
              contentType: payment.responseContentType,
              bodyBase64: payment.responseBodyBase64,
              responseHash: payment.responseHash,
              truncated: payment.responseTruncated,
            },
          };
        }
        throw new SpendTreeError(
          "DUPLICATE_PAYMENT",
          `Payment attempt already exists with status ${payment.status}`,
          { paymentId: payment.id, status: payment.status },
        );
      }

      for (const ancestor of ancestry) {
        assertMandateActive(ancestor);
        const rule = assertRequestAllowed(ancestor, input.request);
        assertQuoteAllowed(
          ancestor,
          rule,
          input.quote.amountAtomic,
          input.quote.normalizedPayTo,
        );
        const projected =
          BigInt(ancestor.spentAtomic) +
          BigInt(ancestor.reservedAtomic) +
          BigInt(input.quote.amountAtomic);
        if (projected > BigInt(ancestor.budgetAtomic)) {
          throw new SpendTreeError("BUDGET_EXCEEDED", `Budget exceeded for mandate ${ancestor.id}`, {
            mandateId: ancestor.id,
            budgetAtomic: ancestor.budgetAtomic,
            spentAtomic: ancestor.spentAtomic,
            reservedAtomic: ancestor.reservedAtomic,
            requestedAtomic: input.quote.amountAtomic,
          });
        }
      }

      const now = new Date().toISOString();
      const payment: PaymentRecord = {
        id: randomUUID(),
        rootId: root.id,
        mandateId: mandate.id,
        idempotencyKey: input.request.idempotencyKey,
        status: "reserved",
        amountAtomic: input.quote.amountAtomic,
        payTo: input.quote.normalizedPayTo,
        network: input.quote.requirements.network,
        asset: input.quote.requirements.asset,
        method: input.request.method,
        url: input.request.url.href,
        requestHash: input.requestHash,
        quoteHash: input.quote.quoteHash,
        purpose: input.request.purpose,
        nonce: null,
        paymentPayloadJson: null,
        signatureHash: null,
        transaction: null,
        payer: null,
        responseStatus: null,
        responseContentType: null,
        responseBodyBase64: null,
        responseHash: null,
        responseTruncated: false,
        onchainVerified: false,
        error: null,
        createdAt: now,
        committedAt: null,
        settledAt: null,
      };
      this.insertPayment(payment);
      for (const ancestor of ancestry) {
        this.setCounters(
          ancestor.id,
          ancestor.spentAtomic,
          (BigInt(ancestor.reservedAtomic) + BigInt(payment.amountAtomic)).toString(),
        );
      }
      return { kind: "reserved", payment, mandate };
    });
  }

  failBeforeSignature(paymentId: string, error: string): PaymentRecord {
    return this.withImmediate(() => {
      const payment = this.requirePayment(paymentId);
      if (payment.status !== "reserved") {
        throw new SpendTreeError("INTERNAL_ERROR", "Only a reserved payment can be released");
      }
      for (const ancestor of this.getAncestry(this.requireMandate(payment.mandateId))) {
        const nextReserved = BigInt(ancestor.reservedAtomic) - BigInt(payment.amountAtomic);
        if (nextReserved < 0n) throw new SpendTreeError("INTERNAL_ERROR", "Negative reserved budget");
        this.setCounters(ancestor.id, ancestor.spentAtomic, nextReserved.toString());
      }
      this.db
        .prepare("UPDATE payments SET status = 'failed_before_signature', error = ? WHERE id = ?")
        .run(error, payment.id);
      return this.requirePayment(payment.id);
    });
  }

  markCommitted(
    paymentId: string,
    signed: { nonce: string; paymentPayloadJson: string; signatureHash: string },
  ): PaymentRecord {
    return this.withImmediate(() => {
      const payment = this.requirePayment(paymentId);
      if (payment.status !== "reserved") {
        throw new SpendTreeError("INTERNAL_ERROR", "Only a reserved payment can be committed");
      }
      for (const ancestor of this.getAncestry(this.requireMandate(payment.mandateId))) {
        const nextReserved = BigInt(ancestor.reservedAtomic) - BigInt(payment.amountAtomic);
        if (nextReserved < 0n) throw new SpendTreeError("INTERNAL_ERROR", "Negative reserved budget");
        this.setCounters(
          ancestor.id,
          (BigInt(ancestor.spentAtomic) + BigInt(payment.amountAtomic)).toString(),
          nextReserved.toString(),
        );
      }
      this.db
        .prepare(`
          UPDATE payments
             SET status = 'committed', committed_at = ?, nonce = ?,
                 payment_payload_json = ?, signature_hash = ?
           WHERE id = ?
        `)
        .run(
          new Date().toISOString(),
          signed.nonce,
          signed.paymentPayloadJson,
          signed.signatureHash,
          payment.id,
        );
      return this.requirePayment(payment.id);
    });
  }

  markIndeterminate(paymentId: string, error: string): PaymentRecord {
    return this.withImmediate(() => {
      const payment = this.requirePayment(paymentId);
      if (payment.status !== "committed") {
        throw new SpendTreeError("INTERNAL_ERROR", "Only a committed payment can become indeterminate");
      }
      this.db
        .prepare("UPDATE payments SET status = 'indeterminate', error = ? WHERE id = ?")
        .run(error, payment.id);
      return this.requirePayment(payment.id);
    });
  }

  recordSettlement(
    paymentId: string,
    settlement: { transaction: string; payer: string | null },
    response: StoredResponse,
    onchainVerified: boolean,
    verificationError: string | null,
  ): PaymentRecord {
    return this.withImmediate(() => {
      const payment = this.requirePayment(paymentId);
      if (payment.status !== "committed" && payment.status !== "indeterminate") {
        throw new SpendTreeError("INTERNAL_ERROR", "Payment was not committed before settlement");
      }
      this.db
        .prepare(`
          UPDATE payments
             SET status = ?, transaction_hash = ?, payer = ?, response_status = ?,
                 response_content_type = ?, response_body_base64 = ?, response_hash = ?,
                 response_truncated = ?, onchain_verified = ?, settled_at = ?, error = ?
           WHERE id = ?
        `)
        .run(
          onchainVerified ? "settled" : "reported_settled",
          settlement.transaction,
          settlement.payer,
          response.status,
          response.contentType,
          response.bodyBase64,
          response.responseHash,
          response.truncated ? 1 : 0,
          onchainVerified ? 1 : 0,
          new Date().toISOString(),
          verificationError,
          payment.id,
        );
      return this.requirePayment(payment.id);
    });
  }

  summary(capability: string): SpendSummary {
    const mandate = this.requireMandateByCapability(capability);
    const ancestry = this.getAncestry(mandate);
    const descendantRows = this.db
      .prepare(`
        WITH RECURSIVE subtree(id) AS (
          SELECT ?
          UNION ALL
          SELECT mandates.id FROM mandates JOIN subtree ON mandates.parent_id = subtree.id
        )
        SELECT mandates.* FROM mandates JOIN subtree ON mandates.id = subtree.id
         WHERE mandates.id != ? ORDER BY mandates.created_at ASC
      `)
      .all(mandate.id, mandate.id) as SqlRow[];
    const rows = this.db
      .prepare(`
        WITH RECURSIVE subtree(id) AS (
          SELECT ?
          UNION ALL
          SELECT mandates.id FROM mandates JOIN subtree ON mandates.parent_id = subtree.id
        )
        SELECT payments.* FROM payments JOIN subtree ON payments.mandate_id = subtree.id
         ORDER BY payments.created_at DESC LIMIT 100
      `)
      .all(mandate.id) as SqlRow[];
    return {
      mandate,
      remainingAtomic: (
        BigInt(mandate.budgetAtomic) - BigInt(mandate.spentAtomic) - BigInt(mandate.reservedAtomic)
      ).toString(),
      ancestry,
      descendants: descendantRows.map(rowToMandate),
      recentPayments: rows.map(rowToPayment).map(redactPayment),
    };
  }

  recoverStaleReservations(olderThanMs = 120_000): number {
    return this.withImmediate(() => {
      const cutoff = new Date(Date.now() - olderThanMs).toISOString();
      const rows = this.db
        .prepare("SELECT * FROM payments WHERE status = 'reserved' AND created_at < ?")
        .all(cutoff) as SqlRow[];
      for (const row of rows) {
        const payment = rowToPayment(row);
        for (const ancestor of this.getAncestry(this.requireMandate(payment.mandateId))) {
          const nextReserved = BigInt(ancestor.reservedAtomic) - BigInt(payment.amountAtomic);
          if (nextReserved < 0n) throw new SpendTreeError("INTERNAL_ERROR", "Negative reserved budget");
          this.setCounters(ancestor.id, ancestor.spentAtomic, nextReserved.toString());
        }
        this.db
          .prepare("UPDATE payments SET status = 'failed_before_signature', error = ? WHERE id = ?")
          .run("Recovered abandoned pre-signature reservation", payment.id);
      }
      return rows.length;
    });
  }

  requirePayment(id: string): PaymentRecord {
    const row = this.db.prepare("SELECT * FROM payments WHERE id = ?").get(id) as SqlRow | undefined;
    if (!row) throw new SpendTreeError("NOT_FOUND", `Payment not found: ${id}`);
    return rowToPayment(row);
  }

  private getAncestry(mandate: MandateRecord): MandateRecord[] {
    const ancestry: MandateRecord[] = [];
    const seen = new Set<string>();
    let current: MandateRecord | null = mandate;
    while (current) {
      if (seen.has(current.id)) throw new SpendTreeError("INTERNAL_ERROR", "Mandate ancestry contains a cycle");
      seen.add(current.id);
      ancestry.push(current);
      current = current.parentId ? this.requireMandate(current.parentId) : null;
    }
    return ancestry;
  }

  private insertMandate(mandate: MandateRecord, capability: string): void {
    this.db
      .prepare(`
        INSERT INTO mandates (
          id, parent_id, name, subject, capability_hash, budget_atomic,
          max_per_payment_atomic, allowed_origins_json, expires_at, created_at,
          revoked_at, spent_atomic, reserved_atomic
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        mandate.id,
        mandate.parentId,
        mandate.name,
        mandate.subject,
        sha256(capability),
        mandate.budgetAtomic,
        mandate.maxPerPaymentAtomic,
        JSON.stringify(mandate.allowedOrigins),
        mandate.expiresAt,
        mandate.createdAt,
        mandate.revokedAt,
        mandate.spentAtomic,
        mandate.reservedAtomic,
      );
  }

  private insertPayment(payment: PaymentRecord): void {
    this.db
      .prepare(`
        INSERT INTO payments (
          id, root_id, mandate_id, idempotency_key, status, amount_atomic, pay_to, network,
          asset, method, url, request_hash, quote_hash, purpose, transaction_hash, payer,
          nonce, payment_payload_json, signature_hash, response_status,
          response_content_type, response_body_base64, response_hash, response_truncated,
          onchain_verified, error, created_at, committed_at, settled_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        payment.id,
        payment.rootId,
        payment.mandateId,
        payment.idempotencyKey,
        payment.status,
        payment.amountAtomic,
        payment.payTo,
        payment.network,
        payment.asset,
        payment.method,
        payment.url,
        payment.requestHash,
        payment.quoteHash,
        payment.purpose,
        payment.transaction,
        payment.payer,
        payment.nonce,
        payment.paymentPayloadJson,
        payment.signatureHash,
        payment.responseStatus,
        payment.responseContentType,
        payment.responseBodyBase64,
        payment.responseHash,
        payment.responseTruncated ? 1 : 0,
        payment.onchainVerified ? 1 : 0,
        payment.error,
        payment.createdAt,
        payment.committedAt,
        payment.settledAt,
      );
  }

  private setCounters(id: string, spentAtomic: string, reservedAtomic: string): void {
    this.db
      .prepare("UPDATE mandates SET spent_atomic = ?, reserved_atomic = ? WHERE id = ?")
      .run(spentAtomic, reservedAtomic, id);
  }

  private withImmediate<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
      throw error;
    }
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS mandates (
        id TEXT PRIMARY KEY,
        parent_id TEXT REFERENCES mandates(id),
        name TEXT NOT NULL,
        subject TEXT NOT NULL,
        capability_hash TEXT NOT NULL UNIQUE,
        budget_atomic TEXT NOT NULL,
        max_per_payment_atomic TEXT NOT NULL,
        allowed_origins_json TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        spent_atomic TEXT NOT NULL,
        reserved_atomic TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS payments (
        id TEXT PRIMARY KEY,
        root_id TEXT NOT NULL REFERENCES mandates(id),
        mandate_id TEXT NOT NULL REFERENCES mandates(id),
        idempotency_key TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN (
          'reserved', 'committed', 'settled', 'reported_settled', 'indeterminate', 'failed_before_signature'
        )),
        amount_atomic TEXT NOT NULL,
        pay_to TEXT NOT NULL,
        network TEXT NOT NULL,
        asset TEXT NOT NULL,
        method TEXT NOT NULL,
        url TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        quote_hash TEXT NOT NULL,
        purpose TEXT NOT NULL,
        nonce TEXT,
        payment_payload_json TEXT,
        signature_hash TEXT,
        transaction_hash TEXT,
        payer TEXT,
        response_status INTEGER,
        response_content_type TEXT,
        response_body_base64 TEXT,
        response_hash TEXT,
        response_truncated INTEGER NOT NULL DEFAULT 0,
        onchain_verified INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        created_at TEXT NOT NULL,
        committed_at TEXT,
        settled_at TEXT,
        UNIQUE(root_id, idempotency_key)
      );

      CREATE INDEX IF NOT EXISTS payments_mandate_created_idx
        ON payments(mandate_id, created_at DESC);
    `);
  }
}

function createCapability(): string {
  return `${CAPABILITY_PREFIX}${randomBytes(32).toString("base64url")}`;
}

function normalizeWalletAddress(walletAddress: string): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(walletAddress)) {
    throw new SpendTreeError("BAD_INPUT", "Wallet address is invalid");
  }
  return walletAddress.toLowerCase();
}

function rowToMandate(row: SqlRow): MandateRecord {
  return {
    id: asString(row.id),
    parentId: asNullableString(row.parent_id),
    name: asString(row.name),
    subject: asString(row.subject),
    budgetAtomic: asString(row.budget_atomic),
    maxPerPaymentAtomic: asString(row.max_per_payment_atomic),
    allowedOrigins: JSON.parse(asString(row.allowed_origins_json)) as MandateRecord["allowedOrigins"],
    expiresAt: asString(row.expires_at),
    createdAt: asString(row.created_at),
    revokedAt: asNullableString(row.revoked_at),
    spentAtomic: asString(row.spent_atomic),
    reservedAtomic: asString(row.reserved_atomic),
  };
}

function rowToPayment(row: SqlRow): PaymentRecord {
  return {
    id: asString(row.id),
    rootId: asString(row.root_id),
    mandateId: asString(row.mandate_id),
    idempotencyKey: asString(row.idempotency_key),
    status: asString(row.status) as PaymentRecord["status"],
    amountAtomic: asString(row.amount_atomic),
    payTo: asString(row.pay_to),
    network: asString(row.network),
    asset: asString(row.asset),
    method: asString(row.method) as PaymentRecord["method"],
    url: asString(row.url),
    requestHash: asString(row.request_hash),
    quoteHash: asString(row.quote_hash),
    purpose: asString(row.purpose),
    nonce: asNullableString(row.nonce),
    paymentPayloadJson: asNullableString(row.payment_payload_json),
    signatureHash: asNullableString(row.signature_hash),
    transaction: asNullableString(row.transaction_hash),
    payer: asNullableString(row.payer),
    responseStatus: asNullableNumber(row.response_status),
    responseContentType: asNullableString(row.response_content_type),
    responseBodyBase64: asNullableString(row.response_body_base64),
    responseHash: asNullableString(row.response_hash),
    responseTruncated: asBoolean(row.response_truncated),
    onchainVerified: asBoolean(row.onchain_verified),
    error: asNullableString(row.error),
    createdAt: asString(row.created_at),
    committedAt: asNullableString(row.committed_at),
    settledAt: asNullableString(row.settled_at),
  };
}

function redactPayment(payment: PaymentRecord): PublicPaymentRecord {
  const { paymentPayloadJson: _paymentPayloadJson, ...publicPayment } = payment;
  return publicPayment;
}

function asString(value: SQLOutputValue | undefined): string {
  if (typeof value !== "string") throw new SpendTreeError("INTERNAL_ERROR", "Invalid database string");
  return value;
}

function asNullableString(value: SQLOutputValue | undefined): string | null {
  if (value === null) return null;
  return asString(value);
}

function asNullableNumber(value: SQLOutputValue | undefined): number | null {
  if (value === null) return null;
  if (typeof value !== "number") throw new SpendTreeError("INTERNAL_ERROR", "Invalid database number");
  return value;
}

function asBoolean(value: SQLOutputValue | undefined): boolean {
  if (typeof value !== "number") throw new SpendTreeError("INTERNAL_ERROR", "Invalid database boolean");
  return value === 1;
}
