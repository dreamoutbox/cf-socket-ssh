import { SshErrorCode } from "./SshErrorCode.js";

/**
 * Structured error thrown by SSH-2 transport, crypto, auth, and channel operations.
 */
export class SshError extends Error {
  public readonly code: SshErrorCode;

  /**
   * Creates a typed SSH error with a machine-readable code and optional underlying cause.
   *
   * @param code - Categorized SSH error code.
   * @param message - Human-readable diagnostic description.
   * @param cause - Optional underlying error that triggered this failure.
   */
  public constructor(code: SshErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "SshError";
    this.code = code;
  }
}
