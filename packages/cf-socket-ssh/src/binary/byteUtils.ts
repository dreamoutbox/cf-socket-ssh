/**
 * Concatenates multiple byte arrays into a single contiguous Uint8Array.
 *
 * @param parts - Ordered byte slices to concatenate.
 * @returns Combined byte array.
 *
 * @example
 * const merged = concatBytes([new Uint8Array([1, 2]), new Uint8Array([3])]);
 */
export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const part of parts) {
    totalLength += part.byteLength;
  }

  const output = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

/**
 * Compares two byte arrays in constant time relative to their length to avoid timing leaks on MACs.
 *
 * @param left - First byte array.
 * @param right - Second byte array.
 * @returns `true` if both arrays have identical lengths and contents.
 *
 * @example
 * if (!constantTimeEqual(computedMac, receivedMac)) throw new Error("MAC mismatch");
 */
export function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) {
    return false;
  }

  let diff = 0;
  for (let i = 0; i < left.byteLength; i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Decodes a base64 string (with optional whitespace) into raw bytes using standard Web APIs.
 *
 * @param input - Base64-encoded string.
 * @returns Decoded byte array.
 *
 * @example
 * const raw = decodeBase64("aGVsbG8=");
 */
export function decodeBase64(input: string): Uint8Array {
  const cleaned = input.replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encodes raw bytes into a base64 string using standard Web APIs.
 *
 * @param bytes - Input bytes to encode.
 * @param stripPadding - When `true`, removes trailing `=` padding (OpenSSH fingerprint convention).
 * @returns Base64-encoded string.
 *
 * @example
 * const fp = `SHA256:${encodeBase64(digest, true)}`;
 */
export function encodeBase64(bytes: Uint8Array, stripPadding = false): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    const slice = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...slice);
  }

  const encoded = btoa(binary);
  return stripPadding ? encoded.replace(/=+$/, "") : encoded;
}

/**
 * Increments an unsigned big-endian integer subrange of a byte array in place (mod 2^(8 * len)).
 * Used to advance AES-GCM 64-bit invocation counters and AES-CTR 128-bit block counters.
 *
 * @param bytes - Mutable byte array containing the counter.
 * @param startOffset - First byte index of the big-endian counter field.
 * @param delta - Non-negative integer increment to add.
 *
 * @example
 * incrementBigEndian(gcmIv, 4, 1);
 */
export function incrementBigEndian(
  bytes: Uint8Array,
  startOffset: number,
  delta: number
): void {
  let carry = delta;
  for (let i = bytes.byteLength - 1; i >= startOffset && carry > 0; i--) {
    const sum = (bytes[i] ?? 0) + (carry & 0xff);
    bytes[i] = sum & 0xff;
    carry = Math.floor(carry / 256) + (sum >> 8);
  }
}

/**
 * Returns a standalone ArrayBuffer matching the exact byte range of a Uint8Array view.
 * Web Crypto APIs require clean ArrayBuffer views without SharedArrayBuffer ambiguity.
 *
 * @param bytes - Byte view to convert.
 * @returns Exact-sized ArrayBuffer copy or slice.
 */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Encodes a 32-bit unsigned integer into a 4-byte big-endian Uint8Array.
 *
 * @param value - Unsigned 32-bit integer.
 * @returns 4-byte big-endian representation.
 */
export function encodeUint32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  const view = new DataView(out.buffer);
  view.setUint32(0, value >>> 0, false);
  return out;
}

/**
 * Reads a 32-bit unsigned big-endian integer from a byte array at a given offset.
 *
 * @param bytes - Source byte array.
 * @param offset - Byte offset to read from (defaults to 0).
 * @returns Unsigned 32-bit integer value.
 */
export function decodeUint32(bytes: Uint8Array, offset = 0): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 4);
  return view.getUint32(0, false);
}
