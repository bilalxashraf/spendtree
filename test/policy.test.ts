import assert from "node:assert/strict";
import test from "node:test";
import { requestHash, sha256, stableJson, validatePaidFetchInput } from "../src/canonical.js";
import { assertRequestAllowed } from "../src/policy.js";
import { SpendStore } from "../src/store.js";
import { OTHER_PAY_TO, PAY_TO, future, rootPolicy } from "./helpers.js";

test("delegation can narrow but cannot broaden parent authority", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const child = store.delegate(root.capability, {
      name: "search-child",
      subject: "search-agent",
      budgetAtomic: "50",
      maxPerPaymentAtomic: "20",
      expiresAt: future(600),
      allowedOrigins: [
        {
          origin: "https://api.example.com",
          payTo: [PAY_TO],
          methods: ["GET"],
          pathPrefixes: ["/paid/search"],
          maxPerPaymentAtomic: "20",
        },
      ],
    });

    assert.equal(child.mandate.parentId, root.mandate.id);
    assert.equal(child.mandate.allowedOrigins[0]?.pathPrefixes[0], "/paid/search");

    assert.throws(
      () =>
        store.delegate(root.capability, {
          name: "bad-child",
          subject: "bad-agent",
          budgetAtomic: "50",
          maxPerPaymentAtomic: "20",
          expiresAt: future(600),
          allowedOrigins: [
            {
              origin: "https://api.example.com",
              payTo: [OTHER_PAY_TO],
              methods: ["GET"],
              pathPrefixes: ["/paid"],
              maxPerPaymentAtomic: "20",
            },
          ],
        }),
      /Receiving address expands parent policy/,
    );
  } finally {
    store.close();
  }
});

test("required JSON paths are canonical, bounded, safe, and request-bound", () => {
  const base = {
    url: "https://api.example.com/paid/search?q=x",
    method: "GET" as const,
    idempotencyKey: "contract-request-1",
    purpose: "Test output contract",
  };
  const withoutContract = validatePaidFetchInput(base);
  const legacyHash = sha256(
    stableJson({
      url: withoutContract.url.href,
      method: withoutContract.method,
      bodyHash: sha256(""),
      contentType: null,
    }),
  );
  assert.equal(requestHash(withoutContract), legacyHash, "empty contracts preserve the v0 request identity");

  const withContract = validatePaidFetchInput({
    ...base,
    requiredJsonPaths: [" provenance.source ", "data.items", "data.items"],
  });
  assert.deepEqual(withContract.requiredJsonPaths, ["data.items", "provenance.source"]);
  assert.notEqual(requestHash(withContract), legacyHash);
  assert.equal(
    requestHash(withContract),
    requestHash(validatePaidFetchInput({ ...base, requiredJsonPaths: ["data.items", "provenance.source"] })),
    "path order and duplicates do not change the request identity",
  );

  for (const path of ["data..items", "data.__proto__.value", "a.b.c.d.e.f.g.h.i", "data.items[*]"]) {
    assert.throws(() => validatePaidFetchInput({ ...base, requiredJsonPaths: [path] }), /safe dot-separated/);
  }
  assert.throws(
    () => validatePaidFetchInput({ ...base, requiredJsonPaths: Array.from({ length: 17 }, (_, i) => `p${i}`) }),
    /at most 16/,
  );
});
test("request policy is exact-origin, method, and path scoped", () => {
  const store = new SpendStore(":memory:");
  try {
    const root = store.createRoot(rootPolicy());
    const mandate = store.requireMandateByCapability(root.capability);
    assert.doesNotThrow(() =>
      assertRequestAllowed(
        mandate,
        validatePaidFetchInput({
          url: "https://api.example.com/paid/search?q=x",
          method: "GET",
          idempotencyKey: "request-1",
          purpose: "Test",
        }),
      ),
    );
    assert.throws(
      () =>
        assertRequestAllowed(
          mandate,
          validatePaidFetchInput({
            url: "https://evil.example/paid/search",
            method: "GET",
            idempotencyKey: "request-2",
            purpose: "Test",
          }),
        ),
      /Origin is not allowed/,
    );
    assert.throws(
      () =>
        assertRequestAllowed(
          mandate,
          validatePaidFetchInput({
            url: "https://api.example.com/admin",
            method: "GET",
            idempotencyKey: "request-3",
            purpose: "Test",
          }),
        ),
      /Path is not allowed/,
    );
  } finally {
    store.close();
  }
});
