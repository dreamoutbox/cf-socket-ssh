import { BinaryWriter } from "../binary/BinaryWriter.js";
import { PacketCipher } from "../crypto/PacketCipher.js";
import { PlainPacketCipher } from "../crypto/PlainPacketCipher.js";
import { SshDisconnectReason } from "../types/SshDisconnectReason.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshMessageType } from "../types/SshMessageType.js";
import { SshTransport } from "../types/SshTransport.js";
import { StreamByteBuffer } from "./StreamByteBuffer.js";

const MAX_BANNER_LINE_BYTES = 255;
const MAX_PRE_BANNER_LINES = 64;
const SSH_VERSION_PREFIX = "SSH-2.0-";
const utf8Encoder = new TextEncoder();

/**
 * Manages framed, sequenced, and optionally encrypted SSH-2 binary packet I/O over an `SshTransport`.
 */
export class PacketTransport {
  private readonly transport: SshTransport;
  private readonly inputBuffer: StreamByteBuffer;
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private sendCipher: PacketCipher = new PlainPacketCipher();
  private receiveCipher: PacketCipher = new PlainPacketCipher();
  private sendSequenceNumber = 0;
  private receiveSequenceNumber = 0;
  private writeQueue: Promise<void> = Promise.resolve();
  private closed = false;

  /**
   * Initializes packet framing over an open byte stream transport.
   *
   * @param transport - Connected full-duplex byte transport.
   */
  public constructor(transport: SshTransport) {
    this.transport = transport;
    this.inputBuffer = new StreamByteBuffer(transport.readable);
    this.writer = transport.writable.getWriter();
  }

  /**
   * Performs the RFC 4253 section 4.2 protocol version identification exchange.
   *
   * @param clientVersion - Client identification string without trailing CRLF (e.g. `SSH-2.0-cf_socket_ssh_0.1`).
   * @returns Remote server identification string without trailing CRLF.
   */
  public async exchangeVersions(clientVersion: string): Promise<string> {
    await this.writeRaw(utf8Encoder.encode(`${clientVersion}\r\n`));

    for (let lineIndex = 0; lineIndex < MAX_PRE_BANNER_LINES; lineIndex++) {
      const line = await this.inputBuffer.readLine(MAX_BANNER_LINE_BYTES);
      if (!line.startsWith("SSH-")) {
        continue;
      }
      if (!line.startsWith(SSH_VERSION_PREFIX)) {
        throw new SshError(
          SshErrorCode.ProtocolError,
          `Unsupported SSH protocol version: ${line}`
        );
      }
      return line;
    }

    throw new SshError(
      SshErrorCode.ProtocolError,
      "SSH server did not send a valid SSH-2.0 identification string"
    );
  }

  /**
   * Encrypts and writes a single SSH payload in strict FIFO sequence order.
   *
   * @param payload - Raw SSH message payload beginning with the message type byte.
   */
  public sendPacket(payload: Uint8Array): Promise<void> {
    const task = this.writeQueue.then(async () => {
      if (this.closed) {
        throw new SshError(SshErrorCode.Closed, "Cannot send packet on closed SSH transport");
      }

      const seqNo = this.sendSequenceNumber;
      this.sendSequenceNumber = (this.sendSequenceNumber + 1) >>> 0;
      const wireBytes = await this.sendCipher.encryptPacket(payload, seqNo);
      await this.writer.write(wireBytes);
    });

    // Keep the queue alive for cleanup even if one write fails.
    this.writeQueue = task.catch(() => undefined);
    return task;
  }

  /**
   * Reads and decrypts the next SSH binary packet payload from the server.
   */
  public async readPacket(): Promise<Uint8Array> {
    if (this.closed) {
      throw new SshError(SshErrorCode.Closed, "Cannot read packet from closed SSH transport");
    }

    const seqNo = this.receiveSequenceNumber;
    this.receiveSequenceNumber = (this.receiveSequenceNumber + 1) >>> 0;
    return this.receiveCipher.decryptPacket(
      (count) => this.inputBuffer.readExact(count),
      seqNo
    );
  }

  /**
   * Activates a new outbound cipher after sending `SSH_MSG_NEWKEYS`.
   * Serialized on the write queue so queued cleartext packets flush before switching keys.
   *
   * @param cipher - Newly negotiated client-to-server packet cipher.
   * @param resetSequenceNumber - When `true` (strict KEX), resets outbound sequence counter to 0.
   */
  public activateSendCipher(
    cipher: PacketCipher,
    resetSequenceNumber: boolean
  ): Promise<void> {
    const task = this.writeQueue.then(() => {
      this.sendCipher = cipher;
      if (resetSequenceNumber) {
        this.sendSequenceNumber = 0;
      }
    });
    this.writeQueue = task.catch(() => undefined);
    return task;
  }

  /**
   * Activates a new inbound cipher immediately after receiving `SSH_MSG_NEWKEYS`.
   *
   * @param cipher - Newly negotiated server-to-client packet cipher.
   * @param resetSequenceNumber - When `true` (strict KEX), resets inbound sequence counter to 0.
   */
  public activateReceiveCipher(
    cipher: PacketCipher,
    resetSequenceNumber: boolean
  ): void {
    this.receiveCipher = cipher;
    if (resetSequenceNumber) {
      this.receiveSequenceNumber = 0;
    }
  }

  /**
   * Best-effort transmission of `SSH_MSG_DISCONNECT` prior to closing the socket.
   *
   * @param reason - RFC 4253 disconnect reason code.
   * @param description - Human-readable disconnect message.
   */
  public async sendDisconnect(
    reason: SshDisconnectReason,
    description: string
  ): Promise<void> {
    if (this.closed) {
      return;
    }

    const payload = new BinaryWriter()
      .writeByte(SshMessageType.Disconnect)
      .writeUint32(reason)
      .writeUtf8String(description)
      .writeUtf8String("")
      .toUint8Array();

    try {
      await this.sendPacket(payload);
    } catch {
      // Best-effort disconnect; ignore transport write failures on teardown.
    }
  }

  /**
   * Releases reader/writer locks and closes the underlying transport.
   */
  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;

    await this.inputBuffer.release();
    try {
      await this.writer.close();
    } catch {
      // Ignore close errors if writable side was already closed or errored.
    }
    try {
      this.writer.releaseLock();
    } catch {
      // Ignore lock release errors.
    }
    await this.transport.close();
  }

  private writeRaw(bytes: Uint8Array): Promise<void> {
    const task = this.writeQueue.then(async () => {
      await this.writer.write(bytes);
    });
    this.writeQueue = task.catch(() => undefined);
    return task;
  }
}
