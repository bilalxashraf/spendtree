import { sha256, stableJson } from "./canonical.js";
import { SpendTreeError } from "./errors.js";
import type { OutputContractEvidence, StoredResponse } from "./types.js";

export const OUTPUT_CONTRACT_SCHEMA = "spendtree.required-json-paths.v1" as const;

export function validateOutputContract(
  response: StoredResponse,
  requiredJsonPaths: string[],
  context: Record<string, unknown>,
): OutputContractEvidence | undefined {
  if (requiredJsonPaths.length === 0) return undefined;
  const digest = sha256(stableJson({ schema: OUTPUT_CONTRACT_SCHEMA, requiredJsonPaths }));
  const failure = (message: string, details: Record<string, unknown> = {}): never => {
    throw new SpendTreeError("OUTPUT_INVALID", message, {
      ...context,
      outputContractSchema: OUTPUT_CONTRACT_SCHEMA,
      outputContractDigest: digest,
      requiredJsonPaths,
      responseHash: response.responseHash,
      ...details,
    });
  };

  if (response.status < 200 || response.status >= 300) {
    failure("The response status does not satisfy the buyer-owned output contract", {
      responseStatus: response.status,
    });
  }
  if (response.truncated) {
    failure("The response was truncated before its output contract could be verified");
  }

  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(response.bodyBase64, "base64").toString("utf8"));
  } catch {
    failure("The response is not valid JSON");
  }

  const missingPaths = requiredJsonPaths.filter((path) => !hasOwnPath(value, path));
  if (missingPaths.length > 0) {
    failure("The response is missing buyer-required JSON paths", { missingPaths });
  }
  return {
    schema: OUTPUT_CONTRACT_SCHEMA,
    digest,
    requiredJsonPaths,
    valid: true,
  };
}

function hasOwnPath(value: unknown, path: string): boolean {
  let current = value;
  for (const segment of path.split(".")) {
    if (
      current === null ||
      typeof current !== "object" ||
      !Object.prototype.hasOwnProperty.call(current, segment)
    ) {
      return false;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return true;
}
