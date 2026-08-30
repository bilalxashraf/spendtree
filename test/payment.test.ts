import assert from "node:assert/strict";
import test from "node:test";
import {
  decodePaymentSignatureHeader,
  encodePaymentRequiredHeader,
  encodePaymentResponseHeader,
} from "@x402/core/http";
import { keccak256, toBytes, toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { BASE_MAINNET, BASE_USDC } from "../src/constants.js";
import { SpendTreeError } from "../src/errors.js";
import {
  assertBaseUsdcPaymentReceipt,
  createConstrainedSigner,
  PaymentEngine,
} from "../src/payment.js";
import { SpendStore } from "../src/store.js";
import { PAY_TO, TEST_PRIVATE_KEY, paymentRequired, rootPolicy } from "./helpers.js";
import { quote } from "./helpers.js";

test("real EIP-3009 signing path settles once and replays the stored response", async () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const url = "https://api.example.com/paid/data";
    const account = privateKeyToAccount(TEST_PRIVATE_KEY as `0x${string}`);
    let calls = 0;
    let paidCalls = 0;
    let signedNonce: string | undefined;
    let verifiedNonce: string | undefined;
    const fetchImpl: typeof fetch = async (_input, init) => {
      calls += 1;
      const headers = new Headers(init?.headers);
      const signature = headers.get("PAYMENT-SIGNATURE");
      if (!signature) {
        return new Response("", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": encodePaymentRequiredHeader(paymentRequired(url)) },
        });
      }
      paidCalls += 1;
      const payload = decodePaymentSignatureHeader(signature);
      assert.equal(payload.x402Version, 2);
      assert.equal(payload.accepted.amount, "40");
      assert.equal(payload.accepted.payTo, PAY_TO);
      signedNonce = String(payload.payload.authorization?.nonce);
      return new Response('{"premium":true}', {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-RESPONSE": encodePaymentResponseHeader({
            success: true,
            payer: account.address,
            transaction: `0x${"12".repeat(32)}`,
            network: BASE_MAINNET,
            amount: "40",
          }),
        },
      });
    };

    const engine = new PaymentEngine({
      store,
      privateKey: TEST_PRIVATE_KEY,
      fetchImpl,
      receiptVerifier: async (_settlement, _quote, _payer, nonce) => {
        verifiedNonce = nonce;
      },
    });
    const input = {
      url,
      idempotencyKey: "real-signature-once",
      purpose: "Acquire premium test data",
      requiredJsonPaths: ["premium"],
    };
    const result = await engine.paidFetch(root.capability, input);
    assert.equal(result.paid, true);
    assert.equal(result.replayed, false);
    assert.equal(paidCalls, 1);
    assert.match(signedNonce ?? "", /^0x[0-9a-f]{64}$/i);
    assert.equal(verifiedNonce, signedNonce, "receipt verification must use the signed authorization nonce");
    assert.deepEqual(JSON.parse(Buffer.from(result.response.bodyBase64, "base64").toString()), {
      premium: true,
    });
    assert.deepEqual(result.outputContract, {
      schema: "spendtree.required-json-paths.v1",
      digest: result.outputContract?.digest,
      requiredJsonPaths: ["premium"],
      valid: true,
    });
    assert.match(result.outputContract?.digest ?? "", /^[0-9a-f]{64}$/);
    assert.equal(store.summary(root.capability).mandate.spentAtomic, "40");

    const replay = await engine.paidFetch(root.capability, input);
    assert.equal(replay.replayed, true);
    assert.equal(paidCalls, 1, "replay must not submit another payment signature");
    assert.equal(calls, 2, "replay is served without contacting the merchant again");
  } finally {
    store.close();
  }
});

test("invalid settled output is preserved and replayed without another payment", async () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const url = "https://api.example.com/paid/data";
    const account = privateKeyToAccount(TEST_PRIVATE_KEY as `0x${string}`);
    let calls = 0;
    let paidCalls = 0;
    const fetchImpl: typeof fetch = async (_input, init) => {
      calls += 1;
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
        return new Response("", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": encodePaymentRequiredHeader(paymentRequired(url)) },
        });
      }
      paidCalls += 1;
      return new Response('{"data":{"items":[]}}', {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-RESPONSE": encodePaymentResponseHeader({
            success: true,
            payer: account.address,
            transaction: `0x${"56".repeat(32)}`,
            network: BASE_MAINNET,
            amount: "40",
          }),
        },
      });
    };
    const engine = new PaymentEngine({
      store,
      privateKey: TEST_PRIVATE_KEY,
      fetchImpl,
      receiptVerifier: async () => {},
    });
    const input = {
      url,
      idempotencyKey: "invalid-delivery-once",
      purpose: "Acquire a result with provenance",
      requiredJsonPaths: ["data.items", "provenance.source"],
    };

    await assert.rejects(
      engine.paidFetch(root.capability, input),
      (error: unknown) => {
        assert.ok(error instanceof SpendTreeError);
        assert.equal(error.code, "OUTPUT_INVALID");
        assert.equal(error.details?.paid, true);
        assert.equal(error.details?.settled, true);
        assert.equal(error.details?.paymentStatus, "settled");
        assert.deepEqual(error.details?.missingPaths, ["provenance.source"]);
        assert.match(String(error.details?.responseHash), /^[0-9a-f]{64}$/);
        return true;
      },
    );
    const payment = store.summary(root.capability).recentPayments[0];
    assert.equal(payment?.status, "settled");
    assert.equal(payment?.responseBodyBase64, Buffer.from('{"data":{"items":[]}}').toString("base64"));
    assert.equal(store.summary(root.capability).mandate.spentAtomic, "40");

    await assert.rejects(
      engine.paidFetch(root.capability, input),
      (error: unknown) => {
        assert.ok(error instanceof SpendTreeError);
        assert.equal(error.code, "OUTPUT_INVALID");
        assert.equal(error.details?.replayed, true);
        assert.deepEqual(error.details?.missingPaths, ["provenance.source"]);
        return true;
      },
    );
    assert.equal(calls, 2, "replay must not contact the merchant again");
    assert.equal(paidCalls, 1, "replay must not submit another payment signature");
  } finally {
    store.close();
  }
});

test("missing settlement proof leaves committed budget indeterminate and never re-signs", async () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const url = "https://api.example.com/paid/data";
    let paidCalls = 0;
    const fetchImpl: typeof fetch = async (_input, init) => {
      const signature = new Headers(init?.headers).get("PAYMENT-SIGNATURE");
      if (!signature) {
        return new Response("", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": encodePaymentRequiredHeader(paymentRequired(url)) },
        });
      }
      paidCalls += 1;
      return new Response("merchant dropped receipt", { status: 500 });
    };
    const engine = new PaymentEngine({
      store,
      privateKey: TEST_PRIVATE_KEY,
      fetchImpl,
      receiptVerifier: async () => {},
    });
    const input = { url, idempotencyKey: "unknown", purpose: "Acquire data" };
    await assert.rejects(engine.paidFetch(root.capability, input), /no replacement will be signed/i);
    assert.equal(store.summary(root.capability).mandate.spentAtomic, "40");
    assert.equal(store.summary(root.capability).recentPayments[0]?.status, "indeterminate");
    await assert.rejects(engine.paidFetch(root.capability, input), /already exists with status indeterminate/i);
    assert.equal(paidCalls, 1);
  } finally {
    store.close();
  }
});

test("the signer rejects mutated typed data and is one-use", async () => {
  const account = privateKeyToAccount(TEST_PRIVATE_KEY as `0x${string}`);
  const signer = createConstrainedSigner(account, quote("40", PAY_TO), "reservation-1");
  const validInput = {
    domain: {
      name: "USD Coin",
      version: "2",
      chainId: 8453,
      verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    types: {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    message: {
      from: account.address,
      to: PAY_TO,
      value: 40n,
      validAfter: 0n,
      validBefore: BigInt(Math.floor(Date.now() / 1000) + 30),
      nonce: `0x${"aa".repeat(32)}`,
    },
  };
  const signature = await signer.signTypedData(validInput);
  assert.match(signature, /^0x[0-9a-f]{130}$/i);
  await assert.rejects(signer.signTypedData(validInput), /one-use only/);

  const mutated = createConstrainedSigner(account, quote("40", PAY_TO), "reservation-2");
  await assert.rejects(
    mutated.signTypedData({
      ...validInput,
      domain: { ...validInput.domain, chainId: 1 },
    }),
    /Unexpected EIP-712 domain/,
  );
});

test("receipt proof binds the exact Transfer to the signed EIP-3009 authorization nonce", () => {
  const account = privateKeyToAccount(TEST_PRIVATE_KEY as `0x${string}`);
  const nonce = `0x${"ab".repeat(32)}`;
  const transfer = {
    address: BASE_USDC,
    topics: [
      keccak256(toBytes("Transfer(address,address,uint256)")),
      addressTopic(account.address),
      addressTopic(PAY_TO),
    ],
    data: toHex(40n, { size: 32 }),
  };
  const authorizationUsed = {
    address: BASE_USDC,
    topics: [
      keccak256(toBytes("AuthorizationUsed(address,bytes32)")),
      addressTopic(account.address),
      nonce,
    ],
    data: "0x",
  };

  assert.doesNotThrow(() =>
    assertBaseUsdcPaymentReceipt([transfer, authorizationUsed], quote(), account.address, nonce),
  );
  assert.throws(
    () => assertBaseUsdcPaymentReceipt([transfer], quote(), account.address, nonce),
    /AuthorizationUsed/,
    "a prior same-value Transfer is not proof of this authorization",
  );
  assert.throws(
    () =>
      assertBaseUsdcPaymentReceipt(
        [transfer, { ...authorizationUsed, topics: [...authorizationUsed.topics.slice(0, 2), `0x${"cd".repeat(32)}`] }],
        quote(),
        account.address,
        nonce,
      ),
    /AuthorizationUsed/,
    "an AuthorizationUsed event for a different nonce must be rejected",
  );
});

test("a paid response remains deliverable when onchain verification is temporarily unavailable", async () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const url = "https://api.example.com/paid/data";
    const account = privateKeyToAccount(TEST_PRIVATE_KEY as `0x${string}`);
    const fetchImpl: typeof fetch = async (_input, init) => {
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
        return new Response("", {
          status: 402,
          headers: { "PAYMENT-REQUIRED": encodePaymentRequiredHeader(paymentRequired(url)) },
        });
      }
      return new Response("delivered", {
        status: 200,
        headers: {
          "Content-Type": "text/plain",
          "PAYMENT-RESPONSE": encodePaymentResponseHeader({
            success: true,
            payer: account.address,
            transaction: `0x${"34".repeat(32)}`,
            network: BASE_MAINNET,
            amount: "40",
          }),
        },
      });
    };
    const engine = new PaymentEngine({
      store,
      privateKey: TEST_PRIVATE_KEY,
      fetchImpl,
      receiptVerifier: async () => {
        throw new Error("RPC unavailable");
      },
    });
    const result = await engine.paidFetch(root.capability, {
      url,
      idempotencyKey: "rpc-down",
      purpose: "Acquire data",
    });
    assert.equal(result.onchainVerified, false);
    assert.equal(Buffer.from(result.response.bodyBase64, "base64").toString(), "delivered");
    assert.equal(store.summary(root.capability).recentPayments[0]?.status, "reported_settled");
  } finally {
    store.close();
  }
});

function addressTopic(address: string): string {
  return `0x${address.slice(2).padStart(64, "0")}`;
}
