import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";

const utf8Decoder = new TextDecoder();

/**
 * Sequential big-endian reader for SSH-2 binary wire types (RFC 4251 section 5).
 */
export class BinaryReader {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private offset = 0;

  /**
   * Wraps a byte buffer for bounds-checked sequential decoding.
   *
   * @param bytes - Raw SSH wire-format payload to read.
   *
   * @example
   * const reader = new BinaryReader(payload);
   * const msgType = reader.readByte();
   */
  public constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  /**
   * Returns the number of unread bytes remaining in the buffer.
   */
  public remaining(): number {
    return this.bytes.byteLength - this.offset;
  }

  /**
   * Reads a single unsigned byte.
   */
  public readByte(): number {
    this.ensureAvailable(1);
    const value = this.bytes[this.offset] ?? 0;
    this.offset += 1;
    return value;
  }

  /**
   * Reads an SSH boolean (non-zero is `true`).
   */
  public readBoolean(): boolean {
    return this.readByte() !== 0;
  }

  /**
   * Reads a big-endian 32-bit unsigned integer.
   */
  public readUint32(): number {
    this.ensureAvailable(4);
    const value = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return value;
  }

  /**
   * Reads a fixed-length slice of raw bytes without copying.
   *
   * @param length - Number of bytes to read.
   */
  public readBytes(length: number): Uint8Array {
    this.ensureAvailable(length);
    const slice = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }

  /**
   * Reads an SSH length-prefixed `string` as raw bytes.
   */
  public readStringBytes(): Uint8Array {
    const length = this.readUint32();
    return this.readBytes(length);
  }

  /**
   * Reads an SSH length-prefixed `string` decoded as UTF-8 text.
   */
  public readUtf8String(): string {
    return utf8Decoder.decode(this.readStringBytes());
  }

  /**
   * Reads an SSH comma-separated `name-list` into an array of algorithm names.
   */
  public readNameList(): string[] {
    const raw = this.readUtf8String();
    if (raw.length === 0) {
      return [];
    }
    return raw.split(",");
  }

  /**
   * Reads all remaining unread bytes in the buffer.
   */
  public readRemaining(): Uint8Array {
    return this.readBytes(this.remaining());
  }

  private ensureAvailable(length: number): void {
    if (length < 0 || this.offset + length > this.bytes.byteLength) {
      throw new SshError(
        SshErrorCode.ProtocolError,
        `Unexpected end of SSH buffer: need ${length} bytes, have ${this.remaining()}`
      );
    }
  }
}
