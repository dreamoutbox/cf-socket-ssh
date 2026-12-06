/**
 * Minimal structural typing for Cloudflare Workers `cloudflare:sockets` Socket object.
 * Avoids requiring `@cloudflare/workers-types` as a mandatory compile-time dependency.
 */
export interface CloudflareSocketLike {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  readonly closed: Promise<void>;
  close(): Promise<void>;
}

/**
 * Minimal structural signature of `connect()` exported by `cloudflare:sockets`.
 */
export type CloudflareSocketConnectFn = (
  address: { hostname: string; port: number },
  options?: { allowHalfOpen?: boolean }
) => CloudflareSocketLike;
