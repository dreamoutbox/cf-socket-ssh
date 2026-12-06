import { BinaryWriter } from "../binary/BinaryWriter.js";
import { PacketTransport } from "../transport/PacketTransport.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshExitStatus } from "../types/SshExitStatus.js";
import { SshMessageType } from "../types/SshMessageType.js";

/** Initial local receive window advertised to the SSH server (2 MiB). */
export const CHANNEL_INITIAL_WINDOW_SIZE = 2 * 1024 * 1024;

/** Maximum inbound SSH channel packet size advertised to the server (32 KiB). */
export const CHANNEL_MAX_PACKET_SIZE = 32 * 1024;

const WINDOW_REPLENISH_THRESHOLD = CHANNEL_INITIAL_WINDOW_SIZE / 2;

interface WindowWaiter {
  resolve: () => void;
  reject: (reason: Error) => void;
}

/**
 * Bidirectional streaming SSH-2 session channel exposing standard Web Streams
 * for `stdout`, `stderr`, and `stdin`, plus a `result` promise for exit status.
 */
export class SshChannel {
  public readonly localId: number;
  public readonly remoteId: number;
  public readonly stdout: ReadableStream<Uint8Array>;
  public readonly stderr: ReadableStream<Uint8Array>;
  public readonly stdin: WritableStream<Uint8Array>;
  public readonly result: Promise<SshExitStatus>;

  private readonly transport: PacketTransport;
  private readonly remoteMaxPacketSize: number;
  private readonly onClosed: (localId: number) => void;

  private stdoutController: ReadableStreamDefaultController<Uint8Array> | null = null;
  private stderrController: ReadableStreamDefaultController<Uint8Array> | null = null;
  private resolveResult!: (status: SshExitStatus) => void;
  private rejectResult!: (error: Error) => void;

  private remoteWindowRemaining: number;
  private localBytesConsumedSinceAdjust = 0;
  private windowWaiters: WindowWaiter[] = [];

  private exitCode: number | null = null;
  private exitSignal: string | null = null;
  private localEofSent = false;
  private localCloseSent = false;
  private remoteClosed = false;
  private streamsFinalized = false;

  /**
   * Constructs a live SSH channel after `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` is received.
   *
   * @param params - Negotiated channel IDs, flow-control limits, transport, and cleanup hook.
   */
  public constructor(params: {
    localId: number;
    remoteId: number;
    remoteWindowSize: number;
    remoteMaxPacketSize: number;
    transport: PacketTransport;
    onClosed: (localId: number) => void;
  }) {
    this.localId = params.localId;
    this.remoteId = params.remoteId;
    this.remoteWindowRemaining = params.remoteWindowSize;
    this.remoteMaxPacketSize = Math.max(1024, params.remoteMaxPacketSize);
    this.transport = params.transport;
    this.onClosed = params.onClosed;

    this.result = new Promise<SshExitStatus>((resolve, reject) => {
      this.resolveResult = resolve;
      this.rejectResult = reject;
    });

    this.stdout = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.stdoutController = controller;
      },
    });

    this.stderr = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.stderrController = controller;
      },
    });

    this.stdin = new WritableStream<Uint8Array>({
      write: (chunk) => this.writeStdinChunk(chunk),
      close: () => this.sendEof(),
      abort: () => this.close(),
    });
  }

  /**
   * Sends `SSH_MSG_CHANNEL_CLOSE` if not already sent and cleans up channel state.
   */
  public async close(): Promise<void> {
    if (this.localCloseSent) {
      return;
    }
    this.localCloseSent = true;

    const payload = new BinaryWriter()
      .writeByte(SshMessageType.ChannelClose)
      .writeUint32(this.remoteId)
      .toUint8Array();

    try {
      await this.transport.sendPacket(payload);
    } catch {
      // Ignore send errors if the underlying connection already terminated.
    }

    if (this.remoteClosed) {
      this.finalizeNormally();
    }
  }

  /**
   * Internal hook invoked by `SshClient` when `SSH_MSG_CHANNEL_DATA` arrives for this channel.
   *
   * @param chunk - Raw stdout payload bytes.
   */
  public handleStdoutData(chunk: Uint8Array): void {
    if (this.streamsFinalized || chunk.byteLength === 0) {
      return;
    }
    this.stdoutController?.enqueue(new Uint8Array(chunk));
    this.accountLocalWindowConsumption(chunk.byteLength);
  }

  /**
   * Internal hook invoked by `SshClient` when `SSH_MSG_CHANNEL_EXTENDED_DATA` (stderr) arrives.
   *
   * @param chunk - Raw stderr payload bytes.
   */
  public handleStderrData(chunk: Uint8Array): void {
    if (this.streamsFinalized || chunk.byteLength === 0) {
      return;
    }
    this.stderrController?.enqueue(new Uint8Array(chunk));
    this.accountLocalWindowConsumption(chunk.byteLength);
  }

  /**
   * Internal hook invoked when the remote peer grants additional outbound window bytes.
   *
   * @param bytesToAdd - Positive window increment from `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
   */
  public handleWindowAdjust(bytesToAdd: number): void {
    this.remoteWindowRemaining += bytesToAdd;
    const pending = this.windowWaiters;
    this.windowWaiters = [];
    for (const waiter of pending) {
      waiter.resolve();
    }
  }

  /**
   * Internal hook recording process exit code from `"exit-status"` channel request.
   *
   * @param code - Numeric process exit status.
   */
  public handleExitStatus(code: number): void {
    this.exitCode = code;
  }

  /**
   * Internal hook recording terminating signal from `"exit-signal"` channel request.
   *
   * @param signalName - POSIX signal name without `SIG` prefix.
   */
  public handleExitSignal(signalName: string): void {
    this.exitSignal = signalName;
  }

  /**
   * Internal hook invoked on `SSH_MSG_CHANNEL_EOF`.
   */
  public handleRemoteEof(): void {
    this.closeReadableStreams();
  }

  /**
   * Internal hook invoked on `SSH_MSG_CHANNEL_CLOSE`.
   */
  public handleRemoteClose(): void {
    this.remoteClosed = true;
    this.rejectPendingWindowWaiters(
      new SshError(SshErrorCode.Closed, "Remote peer closed SSH channel")
    );
    void this.close();
    this.finalizeNormally();
  }

  /**
   * Internal hook invoked if the parent SSH connection drops unexpectedly.
   *
   * @param error - Terminal connection error.
   */
  public handleTransportFailure(error: Error): void {
    this.rejectPendingWindowWaiters(error);
    if (this.streamsFinalized) {
      return;
    }
    this.streamsFinalized = true;
    this.stdoutController?.error(error);
    this.stderrController?.error(error);
    this.rejectResult(error);
    this.onClosed(this.localId);
  }

  private async writeStdinChunk(chunk: Uint8Array): Promise<void> {
    let offset = 0;

    while (offset < chunk.byteLength) {
      if (this.remoteClosed || this.localCloseSent) {
        throw new SshError(SshErrorCode.Closed, "Cannot write stdin to closed SSH channel");
      }

      if (this.remoteWindowRemaining === 0) {
        await this.waitForRemoteWindow();
      }

      const sliceLength = Math.min(
        chunk.byteLength - offset,
        this.remoteMaxPacketSize,
        this.remoteWindowRemaining
      );
      const slice = chunk.subarray(offset, offset + sliceLength);
      this.remoteWindowRemaining -= sliceLength;
      offset += sliceLength;

      const payload = new BinaryWriter()
        .writeByte(SshMessageType.ChannelData)
        .writeUint32(this.remoteId)
        .writeStringBytes(slice)
        .toUint8Array();

      await this.transport.sendPacket(payload);
    }
  }

  private async sendEof(): Promise<void> {
    if (this.localEofSent || this.localCloseSent || this.remoteClosed) {
      return;
    }
    this.localEofSent = true;

    const payload = new BinaryWriter()
      .writeByte(SshMessageType.ChannelEof)
      .writeUint32(this.remoteId)
      .toUint8Array();
    await this.transport.sendPacket(payload);
  }

  private waitForRemoteWindow(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      this.windowWaiters.push({ resolve, reject });
    });
  }

  private rejectPendingWindowWaiters(error: Error): void {
    const waiters = this.windowWaiters;
    this.windowWaiters = [];
    for (const waiter of waiters) {
      waiter.reject(error);
    }
  }

  private accountLocalWindowConsumption(byteCount: number): void {
    this.localBytesConsumedSinceAdjust += byteCount;
    if (this.localBytesConsumedSinceAdjust < WINDOW_REPLENISH_THRESHOLD) {
      return;
    }

    const bytesToReplenish = this.localBytesConsumedSinceAdjust;
    this.localBytesConsumedSinceAdjust = 0;

    const adjustPayload = new BinaryWriter()
      .writeByte(SshMessageType.ChannelWindowAdjust)
      .writeUint32(this.remoteId)
      .writeUint32(bytesToReplenish)
      .toUint8Array();

    void this.transport.sendPacket(adjustPayload).catch(() => undefined);
  }

  private closeReadableStreams(): void {
    if (this.streamsFinalized) {
      return;
    }
    try {
      this.stdoutController?.close();
    } catch {
      // Already closed.
    }
    try {
      this.stderrController?.close();
    } catch {
      // Already closed.
    }
  }

  private finalizeNormally(): void {
    if (this.streamsFinalized) {
      return;
    }
    this.closeReadableStreams();
    this.streamsFinalized = true;
    this.resolveResult({
      exitCode: this.exitCode,
      exitSignal: this.exitSignal,
    });
    this.onClosed(this.localId);
  }
}
