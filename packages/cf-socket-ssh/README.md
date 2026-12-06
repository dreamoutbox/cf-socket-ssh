# cf-socket-ssh

Zero-dependency SSH-2 client for Cloudflare Workers and Durable Objects built on `cloudflare:sockets` and the Web Crypto API.

## Features

- Native `cloudflare:sockets` outbound TCP transport (no `nodejs_compat` or native binaries required).
- Pure Web Crypto cryptography:
  - Key exchange: `curve25519-sha256`, `curve25519-sha256@libssh.org` with strict KEX (`kex-strict-c-v00@openssh.com`).
  - Host key & user auth: `ssh-ed25519` (unencrypted OpenSSH PEM private keys).
  - Ciphers: `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr` / `aes128-ctr` + `hmac-sha2-256`.
- One-shot `exec()` and streaming Web Streams `execStream()` (`stdin`, `stdout`, `stderr`, `result`).
- Persistent multiplexed connections suitable for Durable Objects.
- Explicit host key verification (`hostKeyFingerprint` or `verifyHostKey`).

## Usage

### One-shot command in a Worker

```ts
import { SshClient } from "cf-socket-ssh";

export default {
  async fetch(_request: Request, env: Env): Promise<Response> {
    const client = await SshClient.connect({
      host: env.SSH_HOST,
      port: 22,
      username: env.SSH_USERNAME,
      privateKey: env.SSH_PRIVATE_KEY,
      hostKeyFingerprint: env.SSH_HOST_FINGERPRINT,
    });

    try {
      const result = await client.exec("uname -a");
      return Response.json(result);
    } finally {
      await client.close();
    }
  },
};
```

### Streaming channel

```ts
const channel = await client.execStream("cat");
const writer = channel.stdin.getWriter();
await writer.write(new TextEncoder().encode("hello over ssh\n"));
await writer.close();

const response = new Response(channel.stdout);
```

## Security

- Always store `privateKey` as a Wrangler secret (`.dev.vars` locally, `wrangler secret put` in production).
- Pin `hostKeyFingerprint` (obtain via `ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -`) or supply a `verifyHostKey` callback.
- Only unencrypted OpenSSH Ed25519 private keys (`-----BEGIN OPENSSH PRIVATE KEY-----`) are supported in v0.1.
