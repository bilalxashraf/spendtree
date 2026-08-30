export type SpendTreeErrorCode =
  | "BAD_INPUT"
  | "CAPABILITY_INVALID"
  | "MANDATE_EXPIRED"
  | "MANDATE_REVOKED"
  | "POLICY_DENIED"
  | "BUDGET_EXCEEDED"
  | "DUPLICATE_PAYMENT"
  | "PAYMENT_REQUIRED_INVALID"
  | "PAYMENT_INDETERMINATE"
  | "OUTPUT_INVALID"
  | "UPSTREAM_ERROR"
  | "NOT_FOUND"
  | "INTERNAL_ERROR";

export class SpendTreeError extends Error {
  readonly code: SpendTreeErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(
    code: SpendTreeErrorCode,
    message: string,
    details?: Record<string, unknown>,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "SpendTreeError";
    this.code = code;
    if (details) this.details = details;
  }
}

export function toSpendTreeError(error: unknown): SpendTreeError {
  if (error instanceof SpendTreeError) return error;
  return new SpendTreeError(
    "INTERNAL_ERROR",
    error instanceof Error ? error.message : "Unknown error",
    undefined,
    error instanceof Error ? { cause: error } : undefined,
  );
}
