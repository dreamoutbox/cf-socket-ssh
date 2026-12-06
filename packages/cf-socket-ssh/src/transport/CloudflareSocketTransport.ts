import { CloudflareSocketLike } from "../types/CloudflareSocketLike.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshTransport } from "../types/SshTransport.js";

/**
 * `SshTransport` implementation backed by Cloudflare Workers `cloudflare:sockets`.
 */
export class CloudflareSocketTransport implements SshTransport {
  public readonly readable: ReadableStream<Uint8Array>;
  public readonly writable: WritableStream<Uint8Array>;
  private readonly socket: CloudflareSocketLike;

  private constructor(socket: CloudflareSocketLike) {
    this.socket = socket;
    this.readable = socket.readable;
    this.writable = socket.writable;
  }

  /**
   * Opens an outbound TCP socket using `cloudflare:sockets`.
   *
   * @param host - Target SSH hostname or IP address.
   * @param port - Target SSH TCP port.
   * @returns Connected `SshTransport` wrapping the Cloudflare socket.
   *
   * @example
   * const transport = await CloudflareSocketTransport.open("203.0.113.10", 22);
   */
  public static async open(
    host: string,
    port: number
  ): Promise<CloudflareSocketTransport> {
    let connectFn: (typeof import("cloudflare:sockets"))["connect"];
    try {
      const socketsModule = await import("cloudflare:sockets");
      connectFn = socketsModule.connect;
    } catch (error) {
      throw new SshError(
        SshErrorCode.ConnectionFailed,
        "Failed to import `cloudflare:sockets`. Run inside Cloudflare Workers or supply a custom `transport`.",
        error
      );
    }

    try {
      const socket = connectFn({ hostname: host, port });
      return new CloudflareSocketTransport(socket);
    } catch (error) {
      throw new SshError(
        SshErrorCode.ConnectionFailed,
        `Failed to open TCP socket to ${host}:${port}`,
        error
      );
    }
  }

  /**
   * Closes the underlying Cloudflare TCP socket.
   */
  public async close(): Promise<void> {
    try {
      await this.socket.close();
    } catch {
      // Ignore already-closed socket errors during teardown.
    }
  }
}
