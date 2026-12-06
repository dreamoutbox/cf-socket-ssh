import { SshConnectOptions } from "cf-socket-ssh";

const DEFAULT_SSH_PORT = 22;

/**
 * Builds `SshConnectOptions` from Worker environment variables / secrets.
 * Converts escaped `\n` sequences in `.dev.vars` private key strings back into real newlines.
 *
 * @param env - Cloudflare Worker environment bindings containing SSH credentials.
 * @returns Validated connection options for `SshClient.connect()`.
 */
export function buildSshConnectOptions(env: Env): SshConnectOptions {
	const parsedPort = Number.parseInt(env.SSH_PORT, 10);
	const port = Number.isFinite(parsedPort) ? parsedPort : DEFAULT_SSH_PORT;

	return {
		host: env.SSH_HOST,
		port,
		username: env.SSH_USERNAME,
		privateKey: env.SSH_PRIVATE_KEY.replace(/\\n/g, "\n"),
		hostKeyFingerprint: env.SSH_HOST_FINGERPRINT,
	};
}
