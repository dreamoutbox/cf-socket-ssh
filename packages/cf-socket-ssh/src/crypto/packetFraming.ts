import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";

/** RFC 4253 minimum random padding length in bytes. */
export const MIN_PACKET_PADDING = 4;

/** Conservative upper bound for a single SSH packet payload (256 KiB) to guard memory. */
export const MAX_SSH_PACKET_LENGTH = 262_144;

/**
 * Computes RFC 4253 padding length so `(unpaddedLength + paddingLength)` aligns to `blockSize`
 * with at least `MIN_PACKET_PADDING` bytes of random padding.
 *
 * @param unpaddedLength - Length of the encrypted region excluding padding.
 * @param blockSize - Cipher block alignment (8 for plaintext, 16 for AES).
 * @returns Required padding length in bytes.
 */
export function computePaddingLength(
  unpaddedLength: number,
  blockSize: number
): number {
  let paddingLength = blockSize - (unpaddedLength % blockSize);
  if (paddingLength < MIN_PACKET_PADDING) {
    paddingLength += blockSize;
  }
  return paddingLength;
}

/**
 * Generates cryptographically secure random padding bytes.
 *
 * @param length - Number of random padding bytes to produce.
 */
export function randomPaddingBytes(length: number): Uint8Array {
  const padding = new Uint8Array(length);
  crypto.getRandomValues(padding);
  return padding;
}

/**
 * Extracts the SSH payload from a decrypted `(padding_length || payload || padding)` body
 * after validating RFC 4253 bounds.
 *
 * @param body - Decrypted packet body starting at `padding_length`.
 * @returns Unpadded payload bytes.
 */
export function stripPacketPadding(body: Uint8Array): Uint8Array {
  if (body.byteLength < 1 + MIN_PACKET_PADDING) {
    throw new SshError(SshErrorCode.ProtocolError, "SSH packet body is shorter than minimum");
  }

  const paddingLength = body[0] ?? 0;
  const payloadEnd = body.byteLength - paddingLength;
  if (paddingLength < MIN_PACKET_PADDING || payloadEnd < 1) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      `Invalid SSH packet padding length: ${paddingLength} for body length ${body.byteLength}`
    );
  }

  return body.subarray(1, payloadEnd);
}

/**
 * Validates that a decoded `packet_length` field falls within safe protocol limits.
 *
 * @param packetLength - Value read from the 4-byte `packet_length` header.
 */
export function assertValidPacketLength(packetLength: number): void {
  if (packetLength < 1 + MIN_PACKET_PADDING || packetLength > MAX_SSH_PACKET_LENGTH) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      `Invalid SSH packet length: ${packetLength}`
    );
  }
}
