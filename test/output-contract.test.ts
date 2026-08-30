import assert from "node:assert/strict";
import test from "node:test";
import { sha256 } from "../src/canonical.js";
import { SpendTreeError } from "../src/errors.js";
import { validateOutputContract } from "../src/output-contract.js";
import type { StoredResponse } from "../src/types.js";

test("output contracts require own nested JSON paths and return stable evidence", () => {
  const response = stored('{"data":{"items":null},"provenance":{"source":"merchant"}}');
  const evidence = validateOutputContract(response, ["data.items", "provenance.source"], {
    paid: true,
  });
  assert.deepEqual(evidence, {
    schema: "spendtree.required-json-paths.v1",
    digest: evidence?.digest,
    requiredJsonPaths: ["data.items", "provenance.source"],
    valid: true,
  });
  assert.match(evidence?.digest ?? "", /^[0-9a-f]{64}$/);

  const inherited = Object.create({ hidden: true }) as Record<string, unknown>;
  inherited.visible = true;
  assert.throws(
    () => validateOutputContract(stored(JSON.stringify(inherited)), ["hidden"], {}),
    missingPath("hidden"),
  );
});

test("output contracts fail closed on malformed, truncated, and non-success responses", () => {
  assert.throws(
    () => validateOutputContract(stored("not-json"), ["data"], { paid: false }),
    outputInvalid,
  );
  assert.throws(
    () => validateOutputContract({ ...stored('{"data":true}'), truncated: true }, ["data"], {}),
    outputInvalid,
  );
  assert.throws(
    () => validateOutputContract({ ...stored('{"data":true}'), status: 500 }, ["data"], {}),
    outputInvalid,
  );
  assert.equal(validateOutputContract(stored("not-json"), [], {}), undefined);
});

function stored(body: string): StoredResponse {
  return {
    status: 200,
    contentType: "application/json",
    bodyBase64: Buffer.from(body).toString("base64"),
    responseHash: sha256(body),
    truncated: false,
  };
}

function outputInvalid(error: unknown): boolean {
  assert.ok(error instanceof SpendTreeError);
  assert.equal(error.code, "OUTPUT_INVALID");
  return true;
}

function missingPath(path: string): (error: unknown) => boolean {
  return (error) => {
    outputInvalid(error);
    assert.deepEqual((error as SpendTreeError).details?.missingPaths, [path]);
    return true;
  };
}
