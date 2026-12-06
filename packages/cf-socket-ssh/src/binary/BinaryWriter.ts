import { concatBytes, encodeUint32 } from "./byteUtils.js";

const utf8Encoder = new TextEncoder();

/**
 * Sequential big-endian writer for SSH-2 binary wire types (RFC 4251 section 5).
 */
export class BinaryWriter {
  private readonly chunks: Uint8Array[] = [];

  /**
   * Appends a single unsigned byte.
   *
   * @param value - Byte value (0-255).
   */
  public writeByte(value: number): this {
    this.chunks.push(new Uint8Array([value & 0xff]));
    return this;
  }

  /**
   * Appends an SSH boolean (`1` for true, `0` for false).
   *
   * @param value - Boolean flag.
   */
  public writeBoolean(value: boolean): this {
    return this.writeByte(value ? 1 : 0);
  }

  /**
   * Appends a big-endian 32-bit unsigned integer.
   *
   * @param value - Unsigned 32-bit integer.
   */
  public writeUint32(value: number): this {
    this.chunks.push(encodeUint32(value));
    return this;
  }

  /**
   * Appends raw bytes without a length prefix.
   *
   * @param bytes - Raw bytes to append.
   */
  public writeRawBytes(bytes: Uint8Array): this {
    if (bytes.byteLength > 0) {
      this.chunks.push(bytes);
    }
    return this;
  }

  /**
   * Appends an SSH length-prefixed binary `string`.
   *
   * @param bytes - Byte payload to frame with a 4-byte big-endian length prefix.
   */
  public writeStringBytes(bytes: Uint8Array): this {
    this.writeUint32(bytes.byteLength);
    return this.writeRawBytes(bytes);
  }

  /**
   * Appends a UTF-8 string as an SSH length-prefixed `string`.
   *
   * @param text - UTF-8 text to encode.
   */
  public writeUtf8String(text: string): this {
    return this.writeStringBytes(utf8Encoder.encode(text));
  }

  /**
   * Appends a comma-separated SSH `name-list`.
   *
   * @param names - Ordered list of algorithm or language identifiers.
   */
  public writeNameList(names: readonly string[]): this {
    return this.writeUtf8String(names.join(","));
  }

  /**
   * Appends a non-negative unsigned big-endian integer encoded as an SSH `mpint` (RFC 4251 section 5).
   * Leading zero bytes are stripped, and a single 0x00 byte is prepended if the high bit is set.
   *
   * @param unsignedBigEndian - Unsigned big-endian integer bytes (e.g. X25519 shared secret).
   */
  public writeMpint(unsignedBigEndian: Uint8Array): this {
    let firstNonZero = 0;
    while (
      firstNonZero < unsignedBigEndian.byteLength &&
      unsignedBigEndian[firstNonZero] === 0
    ) {
      firstNonZero += 1;
    }

    if (firstNonZero === unsignedBigEndian.byteLength) {
      return this.writeUint32(0);
    }

    const trimmed = unsignedBigEndian.subarray(firstNonZero);
    const needsSignByte = ((trimmed[0] ?? 0) & 0x80) !== 0;
    this.writeUint32(trimmed.byteLength + (needsSignByte ? 1 : 0));
    if (needsSignByte) {
      this.writeByte(0);
    }
    return this.writeRawBytes(trimmed);
  }

  /**
   * Materializes all written chunks into a single contiguous Uint8Array.
   *
   * @example
   * const payload = new BinaryWriter().writeByte(5).writeUtf8String("ssh-userauth").toUint8Array();
   */
  public toUint8Array(): Uint8Array {
    return concatBytes(this.chunks);
  }
}
