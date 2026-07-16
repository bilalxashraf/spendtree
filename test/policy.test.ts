import assert from "node:assert/strict";
import test from "node:test";
import { validatePaidFetchInput } from "../src/canonical.js";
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
