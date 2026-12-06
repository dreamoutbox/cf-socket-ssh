# cf-socket-ssh

Cloudflare Workers + Durable Objects SSH-2 demo and publishable zero-dependency package built on `cloudflare:sockets` and the Web Crypto API.

## Structure

- `packages/cf-socket-ssh/` — Publishable SSH-2 client package (`SshClient`, `SshChannel`, `CloudflareSocketTransport`). See `packages/cf-socket-ssh/README.md` for library API documentation.
- `src/` — Cloudflare Worker and persistent `MyDurableObject` example exposing HTTP endpoints to test SSH commands.

## Setup

1. Install dependencies and build the workspace package:

```bash
pnpm install
pnpm --filter cf-socket-ssh run build
```

2. Create `.dev.vars` from `.dev.vars.example` and fill in your VPS host, username, Ed25519 host key fingerprint, and unencrypted OpenSSH Ed25519 private key:

```bash
cp .dev.vars.example .dev.vars
```

You can obtain the server host key fingerprint with:

```bash
ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -
```

## Run Locally

Start the local Wrangler dev server:

```bash
pnpm run dev
```

Then in another terminal:

```bash
curl "http://127.0.0.1:8787/worker?cmd=uname%20-a"
curl "http://127.0.0.1:8787/do?cmd=hostname"
curl "http://127.0.0.1:8787/do?cmd=uptime"
curl "http://127.0.0.1:8787/stream?cmd=cat%20/etc/os-release"
curl -X POST "http://127.0.0.1:8787/do/disconnect"
```

### Routes

- `GET /worker?cmd=<command>` — Opens a one-shot SSH connection from the Worker, runs the command, and closes the socket.
- `GET /do?cmd=<command>` — Runs the command over a persistent SSH session held inside `MyDurableObject` (reused across sequential calls).
- `POST /do/disconnect` — Closes the persistent SSH connection held by `MyDurableObject`.
- `GET /stream?cmd=<command>` — Streams command `stdout` directly from `client.execStream()`.

## Tests

```bash
pnpm --filter cf-socket-ssh run test
```

## Publishing the Package

Update metadata fields in `packages/cf-socket-ssh/package.json` as needed, then run:

```bash
pnpm --filter cf-socket-ssh publish
```
