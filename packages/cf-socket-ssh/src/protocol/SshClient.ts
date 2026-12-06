import { BinaryReader } from "../binary/BinaryReader.js";
import { BinaryWriter } from "../binary/BinaryWriter.js";
import { concatBytes } from "../binary/byteUtils.js";
import { OpenSshEd25519Key } from "../crypto/OpenSshEd25519Key.js";
import { CloudflareSocketTransport } from "../transport/CloudflareSocketTransport.js";
import { PacketTransport } from "../transport/PacketTransport.js";
import { SshConnectOptions } from "../types/SshConnectOptions.js";
import { SshDisconnectReason } from "../types/SshDisconnectReason.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshExecResult } from "../types/SshExecResult.js";
import { SshExtendedDataType } from "../types/SshExtendedDataType.js";
import { SshHostKeyInfo } from "../types/SshHostKeyInfo.js";
import { SshMessageType } from "../types/SshMessageType.js";
import { SshAuthenticator } from "./SshAuthenticator.js";
import {
  CHANNEL_INITIAL_WINDOW_SIZE,
  CHANNEL_MAX_PACKET_SIZE,
  SshChannel,
} from "./SshChannel.js";
import { SshKexNegotiator } from "./SshKexNegotiator.js";

const CLIENT_VERSION = "SSH-2.0-cf_socket_ssh_0.1";
const DEFAULT_SSH_PORT = 22;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;
const SESSION_CHANNEL_TYPE = "session";
const EXEC_REQUEST_TYPE = "exec";

interface PendingChannelOpen {
  readonly resolve: (confirmation: {
    remoteId: number;
    remoteWindowSize: number;
    remoteMaxPacketSize: number;
  }) => void;
  readonly reject: (error: Error) => void;
}

interface PendingChannelReply {
  readonly resolve: () => void;
  readonly reject: (error: Error) => void;
}

/**
 * Zero-dependency SSH-2 client built for Cloudflare Workers (`cloudflare:sockets`) and Web Crypto API.
 * Supports one-shot `exec()` and multiplexed streaming `execStream()` channels over a persistent connection.
 */
export class SshClient {
  public readonly hostKey: SshHostKeyInfo;

  private readonly transport: PacketTransport;
  private readonly channels = new Map<number, SshChannel>();
  private readonly pendingOpens = new Map<number, PendingChannelOpen>();
  private readonly pendingReplies = new Map<number, PendingChannelReply[]>();

  private nextLocalChannelId = 0;
  private closed = false;

  private constructor(transport: PacketTransport, hostKey: SshHostKeyInfo) {
    this.transport = transport;
    this.hostKey = hostKey;
    void this.runReadLoop();
  }

  /**
   * Opens a TCP connection, completes SSH-2 key exchange and Ed25519 authentication,
   * and returns an active `SshClient` ready to execute commands.
   *
   * @param options - Connection, key, and host verification settings.
   * @returns Authenticated `SshClient` instance.
   *
   * @example
   * const client = await SshClient.connect({
   *   host: "198.51.100.10",
   *   username: "root",
   *   privateKey: env.SSH_PRIVATE_KEY,
   *   hostKeyFingerprint: env.SSH_HOST_FINGERPRINT,
   * });
   * const res = await client.exec("uname -a");
   * await client.close();
   */
  public static async connect(options: SshConnectOptions): Promise<SshClient> {
    assertHostKeyPolicyConfigured(options);
    const parsedKey = await OpenSshEd25519Key.fromPem(options.privateKey);
    const port = options.port ?? DEFAULT_SSH_PORT;
    const timeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;

    const rawTransport =
      options.transport ?? (await CloudflareSocketTransport.open(options.host, port));
    const packetTransport = new PacketTransport(rawTransport);

    try {
      const hostKey = await withTimeout(timeoutMs, async () => {
        const serverVersion = await packetTransport.exchangeVersions(CLIENT_VERSION);
        const kexNegotiator = new SshKexNegotiator(packetTransport, options);
        const kexResult = await kexNegotiator.performInitialKex(
          CLIENT_VERSION,
          serverVersion
        );

        const authenticator = new SshAuthenticator(packetTransport);
        await authenticator.authenticatePublicKey(
          options.username,
          parsedKey,
          kexResult.sessionId
        );
        return kexResult.hostKey;
      });

      return new SshClient(packetTransport, hostKey);
    } catch (error) {
      await packetTransport.close();
      throw error;
    }
  }

  /**
   * Returns `true` once the SSH connection has been closed or disconnected.
   */
  public get isClosed(): boolean {
    return this.closed;
  }

  /**
   * Opens a new SSH session channel, starts `command`, and returns streaming `stdout`, `stderr`, and `stdin`.
   *
   * @param command - Remote shell command to execute via SSH `exec`.
   * @returns Live `SshChannel` whose `.result` resolves once the command finishes.
   *
   * @example
   * const channel = await client.execStream("cat /etc/os-release");
   * const reader = channel.stdout.getReader();
   */
  public async execStream(command: string): Promise<SshChannel> {
    if (this.closed) {
      throw new SshError(SshErrorCode.Closed, "SSH client is closed");
    }

    const localId = this.nextLocalChannelId;
    this.nextLocalChannelId += 1;

    const confirmation = await this.openSessionChannel(localId);
    const channel = new SshChannel({
      localId,
      remoteId: confirmation.remoteId,
      remoteWindowSize: confirmation.remoteWindowSize,
      remoteMaxPacketSize: confirmation.remoteMaxPacketSize,
      transport: this.transport,
      onClosed: (id) => {
        this.channels.delete(id);
        this.pendingReplies.delete(id);
      },
    });
    this.channels.set(localId, channel);

    try {
      await this.sendExecRequest(localId, confirmation.remoteId, command);
    } catch (error) {
      await channel.close();
      this.channels.delete(localId);
      throw error;
    }

    return channel;
  }

  /**
   * Executes a single remote command, collects its UTF-8 `stdout` and `stderr`, and returns exit metadata.
   *
   * @param command - Remote shell command to run.
   * @returns Collected output strings and exit status.
   *
   * @example
   * const { stdout, exitCode } = await client.exec("hostname");
   */
  public async exec(command: string): Promise<SshExecResult> {
    const channel = await this.execStream(command);
    const [stdoutBytes, stderrBytes, exitStatus] = await Promise.all([
      readStreamToBytes(channel.stdout),
      readStreamToBytes(channel.stderr),
      channel.result,
    ]);

    const decoder = new TextDecoder();
    return {
      stdout: decoder.decode(stdoutBytes),
      stderr: decoder.decode(stderrBytes),
      exitCode: exitStatus.exitCode,
      exitSignal: exitStatus.exitSignal,
    };
  }

  /**
   * Sends `SSH_MSG_DISCONNECT` and closes the underlying TCP socket cleanly.
   */
  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;

    const closeError = new SshError(SshErrorCode.Closed, "SSH client closed by caller");
    this.failAllPendingOperations(closeError);
    await this.transport.sendDisconnect(
      SshDisconnectReason.ByApplication,
      "Client closed connection"
    );
    await this.transport.close();
  }

  private async openSessionChannel(localId: number): Promise<{
    remoteId: number;
    remoteWindowSize: number;
    remoteMaxPacketSize: number;
  }> {
    const confirmationPromise = new Promise<{
      remoteId: number;
      remoteWindowSize: number;
      remoteMaxPacketSize: number;
    }>((resolve, reject) => {
      this.pendingOpens.set(localId, { resolve, reject });
    });

    const openPayload = new BinaryWriter()
      .writeByte(SshMessageType.ChannelOpen)
      .writeUtf8String(SESSION_CHANNEL_TYPE)
      .writeUint32(localId)
      .writeUint32(CHANNEL_INITIAL_WINDOW_SIZE)
      .writeUint32(CHANNEL_MAX_PACKET_SIZE)
      .toUint8Array();

    try {
      await this.transport.sendPacket(openPayload);
    } catch (error) {
      this.pendingOpens.delete(localId);
      throw error;
    }

    return confirmationPromise;
  }

  private async sendExecRequest(
    localId: number,
    remoteId: number,
    command: string
  ): Promise<void> {
    const replyPromise = new Promise<void>((resolve, reject) => {
      const queue = this.pendingReplies.get(localId) ?? [];
      queue.push({ resolve, reject });
      this.pendingReplies.set(localId, queue);
    });

    const requestPayload = new BinaryWriter()
      .writeByte(SshMessageType.ChannelRequest)
      .writeUint32(remoteId)
      .writeUtf8String(EXEC_REQUEST_TYPE)
      .writeBoolean(true)
      .writeUtf8String(command)
      .toUint8Array();

    await this.transport.sendPacket(requestPayload);
    return replyPromise;
  }

  private async runReadLoop(): Promise<void> {
    try {
      while (!this.closed) {
        const payload = await this.transport.readPacket();
        await this.dispatchPacket(payload);
      }
    } catch (error) {
      if (this.closed) {
        return;
      }
      this.closed = true;
      const terminalError =
        error instanceof Error
          ? error
          : new SshError(SshErrorCode.ConnectionFailed, String(error));
      this.failAllPendingOperations(terminalError);
      await this.transport.close();
    }
  }

  private async dispatchPacket(payload: Uint8Array): Promise<void> {
    const messageType = payload[0] as SshMessageType | undefined;
    const reader = new BinaryReader(payload.subarray(1));

    switch (messageType) {
      case SshMessageType.Ignore:
      case SshMessageType.Debug:
      case SshMessageType.ExtInfo:
        return;

      case SshMessageType.Disconnect: {
        const reasonCode = reader.readUint32();
        const description = reader.remaining() > 0 ? reader.readUtf8String() : "";
        throw new SshError(
          SshErrorCode.Disconnected,
          `SSH server disconnected (code ${reasonCode}): ${description}`
        );
      }

      case SshMessageType.GlobalRequest: {
        reader.readUtf8String(); // requestName (e.g. hostkeys-00@openssh.com)
        const wantReply = reader.readBoolean();
        if (wantReply) {
          await this.transport.sendPacket(new Uint8Array([SshMessageType.RequestFailure]));
        }
        return;
      }

      case SshMessageType.ChannelOpenConfirmation: {
        const localId = reader.readUint32();
        const remoteId = reader.readUint32();
        const remoteWindowSize = reader.readUint32();
        const remoteMaxPacketSize = reader.readUint32();
        const pending = this.pendingOpens.get(localId);
        this.pendingOpens.delete(localId);
        pending?.resolve({ remoteId, remoteWindowSize, remoteMaxPacketSize });
        return;
      }

      case SshMessageType.ChannelOpenFailure: {
        const localId = reader.readUint32();
        const reasonCode = reader.readUint32();
        const description = reader.readUtf8String();
        const pending = this.pendingOpens.get(localId);
        this.pendingOpens.delete(localId);
        pending?.reject(
          new SshError(
            SshErrorCode.ChannelOpenFailed,
            `Failed to open SSH channel (code ${reasonCode}): ${description}`
          )
        );
        return;
      }

      case SshMessageType.ChannelWindowAdjust: {
        const localId = reader.readUint32();
        const bytesToAdd = reader.readUint32();
        this.channels.get(localId)?.handleWindowAdjust(bytesToAdd);
        return;
      }

      case SshMessageType.ChannelData: {
        const localId = reader.readUint32();
        const data = reader.readStringBytes();
        this.channels.get(localId)?.handleStdoutData(data);
        return;
      }

      case SshMessageType.ChannelExtendedData: {
        const localId = reader.readUint32();
        const dataType = reader.readUint32() as SshExtendedDataType;
        const data = reader.readStringBytes();
        if (dataType === SshExtendedDataType.Stderr) {
          this.channels.get(localId)?.handleStderrData(data);
        }
        return;
      }

      case SshMessageType.ChannelEof: {
        const localId = reader.readUint32();
        this.channels.get(localId)?.handleRemoteEof();
        return;
      }

      case SshMessageType.ChannelClose: {
        const localId = reader.readUint32();
        this.channels.get(localId)?.handleRemoteClose();
        return;
      }

      case SshMessageType.ChannelSuccess: {
        const localId = reader.readUint32();
        this.popPendingReply(localId)?.resolve();
        return;
      }

      case SshMessageType.ChannelFailure: {
        const localId = reader.readUint32();
        this.popPendingReply(localId)?.reject(
          new SshError(
            SshErrorCode.ChannelRequestFailed,
            "SSH server rejected channel request"
          )
        );
        return;
      }

      case SshMessageType.ChannelRequest: {
        await this.handleServerChannelRequest(reader);
        return;
      }

      default:
        return;
    }
  }

  private async handleServerChannelRequest(reader: BinaryReader): Promise<void> {
    const localId = reader.readUint32();
    const requestType = reader.readUtf8String();
    const wantReply = reader.readBoolean();
    const channel = this.channels.get(localId);

    if (requestType === "exit-status") {
      channel?.handleExitStatus(reader.readUint32());
      return;
    }

    if (requestType === "exit-signal") {
      channel?.handleExitSignal(reader.readUtf8String());
      return;
    }

    if (wantReply && channel) {
      const failure = new BinaryWriter()
        .writeByte(SshMessageType.ChannelFailure)
        .writeUint32(channel.remoteId)
        .toUint8Array();
      await this.transport.sendPacket(failure);
    }
  }

  private popPendingReply(localId: number): PendingChannelReply | undefined {
    const queue = this.pendingReplies.get(localId);
    if (!queue || queue.length === 0) {
      return undefined;
    }
    const next = queue.shift();
    if (queue.length === 0) {
      this.pendingReplies.delete(localId);
    }
    return next;
  }

  private failAllPendingOperations(error: Error): void {
    for (const pending of this.pendingOpens.values()) {
      pending.reject(error);
    }
    this.pendingOpens.clear();

    for (const queue of this.pendingReplies.values()) {
      for (const reply of queue) {
        reply.reject(error);
      }
    }
    this.pendingReplies.clear();

    for (const channel of this.channels.values()) {
      channel.handleTransportFailure(error);
    }
    this.channels.clear();
  }
}

function assertHostKeyPolicyConfigured(options: SshConnectOptions): void {
  const hasPolicy =
    options.hostKeyFingerprint !== undefined ||
    options.verifyHostKey !== undefined ||
    options.insecureSkipHostKeyVerification === true;

  if (!hasPolicy) {
    throw new SshError(
      SshErrorCode.HostKeyRejected,
      "Host key verification required: pass `hostKeyFingerprint`, `verifyHostKey`, or `insecureSkipHostKeyVerification: true`"
    );
  }
}

async function readStreamToBytes(
  stream: ReadableStream<Uint8Array>
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return concatBytes(chunks);
}

async function withTimeout<T>(
  timeoutMs: number,
  operation: () => Promise<T>
): Promise<T> {
  let timerId: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timerId = setTimeout(() => {
      reject(
        new SshError(
          SshErrorCode.Timeout,
          `SSH handshake timed out after ${timeoutMs}ms`
        )
      );
    }, timeoutMs);
  });

  try {
    return await Promise.race([operation(), timeoutPromise]);
  } finally {
    if (timerId !== undefined) {
      clearTimeout(timerId);
    }
  }
}
