import assert from "node:assert/strict";
import test from "node:test";
import { requestHash, validatePaidFetchInput } from "../src/canonical.js";
import { SpendStore } from "../src/store.js";
import { OTHER_PAY_TO, PAY_TO, future, quote, rootPolicy } from "./helpers.js";

test("a database can only be used with its bound payment wallet", () => {
  const store = new SpendStore(":memory:");
  try {
    assert.equal(store.bindWallet(PAY_TO), PAY_TO.toLowerCase());
    assert.equal(store.bindWallet(PAY_TO.toLowerCase()), PAY_TO.toLowerCase());
    assert.throws(() => store.bindWallet(OTHER_PAY_TO), /database is bound to wallet/i);
  } finally {
    store.close();
  }
});

test("an upgraded database binds to the signer found in historical authorizations", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const request = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "historical-wallet",
      purpose: "Simulate a payment created before wallet metadata existed",
    });
    const reserved = store.reservePayment({
      capability: root.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("10", PAY_TO),
    });
    assert.equal(reserved.kind, "reserved");
    if (reserved.kind !== "reserved") return;
    store.markCommitted(reserved.payment.id, {
      nonce: `0x${"ab".repeat(32)}`,
      paymentPayloadJson: JSON.stringify({
        payload: { authorization: { from: PAY_TO } },
      }),
      signatureHash: "historical-signature",
    });

    assert.throws(() => store.bindWallet(OTHER_PAY_TO), /contains payments from wallet/i);
    assert.equal(store.bindWallet(PAY_TO), PAY_TO.toLowerCase());
  } finally {
    store.close();
  }
});

test("reservations and committed spend update every ancestor atomically", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const child = store.delegate(root.capability, {
      name: "child",
      subject: "child-agent",
      budgetAtomic: "50",
      maxPerPaymentAtomic: "50",
      expiresAt: future(600),
    });
    const request = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "once",
      purpose: "Buy data",
    });
    const reserved = store.reservePayment({
      capability: child.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("40", PAY_TO),
    });
    assert.equal(reserved.kind, "reserved");
    if (reserved.kind !== "reserved") return;
    assert.equal(store.summary(child.capability).mandate.reservedAtomic, "40");
    assert.equal(store.summary(root.capability).mandate.reservedAtomic, "40");

    store.markCommitted(reserved.payment.id, {
      nonce: `0x${"ab".repeat(32)}`,
      paymentPayloadJson: "{}",
      signatureHash: "abc",
    });
    assert.equal(store.summary(child.capability).mandate.spentAtomic, "40");
    assert.equal(store.summary(root.capability).mandate.spentAtomic, "40");
    assert.equal(store.summary(child.capability).mandate.reservedAtomic, "0");

    store.recordSettlement(
      reserved.payment.id,
      { transaction: `0x${"cd".repeat(32)}`, payer: null },
      {
        status: 200,
        contentType: "application/json",
        bodyBase64: Buffer.from('{"ok":true}').toString("base64"),
        responseHash: "hash",
        truncated: false,
      },
      true,
      null,
    );

    const replay = store.reservePayment({
      capability: child.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("40", PAY_TO),
    });
    assert.equal(replay.kind, "replay");
    const rootSummary = store.summary(root.capability);
    assert.equal(rootSummary.descendants[0]?.id, child.mandate.id);
    assert.equal(rootSummary.recentPayments[0]?.mandateId, child.mandate.id);
    assert.equal("paymentPayloadJson" in (rootSummary.recentPayments[0] ?? {}), false);

    const second = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "second",
      purpose: "Buy more data",
    });
    assert.throws(
      () =>
        store.reservePayment({
          capability: child.capability,
          request: second,
          requestHash: requestHash(second),
          quote: quote("20", PAY_TO),
        }),
      /Budget exceeded/,
    );
  } finally {
    store.close();
  }
});

test("startup recovery releases only abandoned pre-signature reservations", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const request = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "abandoned",
      purpose: "Buy data",
    });
    store.reservePayment({
      capability: root.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("40", PAY_TO),
    });
    assert.equal(store.recoverStaleReservations(-1), 1);
    const summary = store.summary(root.capability);
    assert.equal(summary.mandate.reservedAtomic, "0");
    assert.equal(summary.mandate.spentAtomic, "0");
    assert.equal(summary.recentPayments[0]?.status, "failed_before_signature");
  } finally {
    store.close();
  }
});

test("a pre-signature failure releases all reservations", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const request = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "failure",
      purpose: "Buy data",
    });
    const reserved = store.reservePayment({
      capability: root.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("40", PAY_TO),
    });
    assert.equal(reserved.kind, "reserved");
    if (reserved.kind !== "reserved") return;
    store.failBeforeSignature(reserved.payment.id, "signer rejected");
    const summary = store.summary(root.capability);
    assert.equal(summary.mandate.reservedAtomic, "0");
    assert.equal(summary.mandate.spentAtomic, "0");
    assert.equal(summary.recentPayments[0]?.status, "failed_before_signature");
  } finally {
    store.close();
  }
});

test("idempotency keys are unique across sibling mandates in the same root", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const childA = store.delegate(root.capability, {
      name: "child-a",
      subject: "agent-a",
      budgetAtomic: "50",
      maxPerPaymentAtomic: "50",
      expiresAt: future(600),
    });
    const childB = store.delegate(root.capability, {
      name: "child-b",
      subject: "agent-b",
      budgetAtomic: "50",
      maxPerPaymentAtomic: "50",
      expiresAt: future(600),
    });
    const request = validatePaidFetchInput({
      url: "https://api.example.com/paid/data",
      idempotencyKey: "shared-job-key",
      purpose: "Shared logical purchase",
    });
    const first = store.reservePayment({
      capability: childA.capability,
      request,
      requestHash: requestHash(request),
      quote: quote("10", PAY_TO),
    });
    assert.equal(first.kind, "reserved");
    assert.throws(
      () =>
        store.reservePayment({
          capability: childB.capability,
          request,
          requestHash: requestHash(request),
          quote: quote("10", PAY_TO),
        }),
      /already exists with status reserved/,
    );
  } finally {
    store.close();
  }
});
