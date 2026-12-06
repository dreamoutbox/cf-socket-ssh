import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";

const LF_BYTE = 0x0a;
const CR_BYTE = 0x0d;
const utf8Decoder = new TextDecoder();

/**
 * Buffered exact-byte and line reader over a Web `ReadableStream<Uint8Array>`.
 * Avoids quadratic copies by maintaining an internal FIFO queue of unread chunks.
 */
export class StreamByteBuffer {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly chunks: Uint8Array[] = [];
  private headOffset = 0;
  private bufferedBytes = 0;
  private streamEnded = false;

  /**
   * Acquires a reader lock on the given readable byte stream.
   *
   * @param stream - Inbound byte stream from the SSH transport.
   */
  public constructor(stream: ReadableStream<Uint8Array>) {
    this.reader = stream.getReader();
  }

  /**
   * Reads exactly `byteCount` bytes from the stream, waiting for additional chunks as needed.
   *
   * @param byteCount - Exact number of bytes to consume.
   * @throws {SshError} With `SshErrorCode.ConnectionFailed` if the stream ends early.
   */
  public async readExact(byteCount: number): Promise<Uint8Array> {
    if (byteCount === 0) {
      return new Uint8Array(0);
    }

    while (this.bufferedBytes < byteCount) {
      await this.pullChunk();
    }

    const result = new Uint8Array(byteCount);
    let written = 0;

    while (written < byteCount) {
      const head = this.chunks[0];
      if (!head) {
        break;
      }

      const available = head.byteLength - this.headOffset;
      const toCopy = Math.min(available, byteCount - written);
      result.set(head.subarray(this.headOffset, this.headOffset + toCopy), written);

      written += toCopy;
      this.headOffset += toCopy;
      this.bufferedBytes -= toCopy;

      if (this.headOffset >= head.byteLength) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }

    return result;
  }

  /**
   * Reads a single LF-terminated text line (stripping an optional preceding CR).
   * Used exclusively during RFC 4253 version identification exchange.
   *
   * @param maxLength - Maximum permitted byte length of the line to guard against unbounded input.
   */
  public async readLine(maxLength: number): Promise<string> {
    const lineBytes: number[] = [];

    while (lineBytes.length <= maxLength) {
      const nextByte = (await this.readExact(1))[0];
      if (nextByte === undefined) {
        break;
      }
      if (nextByte === LF_BYTE) {
        if (lineBytes.length > 0 && lineBytes[lineBytes.length - 1] === CR_BYTE) {
          lineBytes.pop();
        }
        return utf8Decoder.decode(new Uint8Array(lineBytes));
      }
      lineBytes.push(nextByte);
    }

    throw new SshError(
      SshErrorCode.ProtocolError,
      `SSH banner line exceeded ${maxLength} bytes`
    );
  }

  /**
   * Cancels and releases the underlying stream reader.
   */
  public async release(): Promise<void> {
    try {
      await this.reader.cancel();
    } catch {
      // Ignore cancel errors if stream is already closed or errored.
    }
    try {
      this.reader.releaseLock();
    } catch {
      // Ignore release errors if lock was already released.
    }
  }

  private async pullChunk(): Promise<void> {
    if (this.streamEnded) {
      throw new SshError(SshErrorCode.Closed, "SSH transport closed unexpectedly");
    }

    const { done, value } = await this.reader.read();
    if (done || !value) {
      this.streamEnded = true;
      throw new SshError(SshErrorCode.Closed, "SSH transport reached EOF");
    }

    if (value.byteLength > 0) {
      this.chunks.push(value);
      this.bufferedBytes += value.byteLength;
    }
  }
}
