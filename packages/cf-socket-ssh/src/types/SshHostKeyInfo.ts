import { SshHostKeyAlgorithm } from "./SshHostKeyAlgorithm.js";

/**
 * Verified host key metadata presented by the remote SSH server during key exchange.
 */
export interface SshHostKeyInfo {
  /** Algorithm negotiated for the server host key. */
  readonly algorithm: SshHostKeyAlgorithm;
  /** Raw SSH wire-format host key blob (RFC 4253). */
  readonly keyBlob: Uint8Array;
  /** OpenSSH-style SHA-256 fingerprint, e.g. `SHA256:...`. */
  readonly sha256Fingerprint: string;
}
