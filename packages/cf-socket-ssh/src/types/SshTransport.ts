/**
 * Full-duplex byte stream transport used by the SSH-2 client.
 * Compatible with Cloudflare Workers `cloudflare:sockets` and custom test transports.
 */
export interface SshTransport {
  /** Inbound byte stream from the remote SSH server. */
  readonly readable: ReadableStream<Uint8Array>;
  /** Outbound byte stream to the remote SSH server. */
  readonly writable: WritableStream<Uint8Array>;
  /** Closes the underlying network socket and releases resources. */
  close(): Promise<void>;
}
