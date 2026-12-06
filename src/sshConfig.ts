import { SshConnectOptions, SshError, SshErrorCode } from "cf-socket-ssh";
import { SshCustomConnection } from "./SshCustomConnection";

const DEFAULT_SSH_PORT = 22;
const MIN_TCP_PORT = 1;
const MAX_TCP_PORT = 65535;
const utf8Encoder = new TextEncoder();

/**
 * Builds `SshConnectOptions` from Worker environment defaults merged with optional client overrides.
 * Converts escaped `\n` sequences in private keys back into newlines and prevents accidentally
 * reusing the default server's host fingerprint against a different custom host.
 *
 * @param env - Cloudflare Worker environment bindings containing default SSH credentials.
 * @param custom - Optional client-supplied connection overrides.
 * @returns Validated connection options for `SshClient.connect()`.
 */
export function buildSshConnectOptions(
	env: Env,
	custom?: SshCustomConnection
): SshConnectOptions {
	const customHost = custom?.host?.trim() || undefined;
	const host = customHost ?? env.SSH_HOST;
	const port = resolvePort(custom?.port, env.SSH_PORT);
	const username = custom?.username?.trim() || env.SSH_USERNAME;
	const rawPrivateKey = custom?.privateKey?.trim() || env.SSH_PRIVATE_KEY;

	if (!host) {
		throw new SshError(SshErrorCode.ConnectionFailed, "SSH host is required");
	}
	if (!username) {
		throw new SshError(SshErrorCode.ConnectionFailed, "SSH username is required");
	}
	if (!rawPrivateKey) {
		throw new SshError(SshErrorCode.InvalidKey, "SSH private key is required");
	}

	const isDifferentHost = customHost !== undefined && customHost !== env.SSH_HOST;
	const customFingerprint = custom?.hostKeyFingerprint?.trim() || undefined;
	const hostKeyFingerprint =
		customFingerprint ?? (isDifferentHost ? undefined : env.SSH_HOST_FINGERPRINT);

	return {
		host,
		port,
		username,
		privateKey: rawPrivateKey.replace(/\\n/g, "\n"),
		hostKeyFingerprint,
		insecureSkipHostKeyVerification:
			custom?.insecureSkipHostKeyVerification === true ? true : undefined,
	};
}

/**
 * Computes a SHA-256 hex digest identifying an SSH connection target and key.
 * Used by `MyDurableObject` to detect when connection parameters changed without holding raw keys.
 *
 * @param options - Resolved SSH connection options.
 * @returns Hex-encoded SHA-256 signature.
 */
export async function computeSessionSignature(
	options: SshConnectOptions
): Promise<string> {
	const material = [
		options.host,
		String(options.port ?? DEFAULT_SSH_PORT),
		options.username,
		options.hostKeyFingerprint ?? "",
		String(Boolean(options.insecureSkipHostKeyVerification)),
		options.privateKey,
	].join("\0");

	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", utf8Encoder.encode(material))
	);
	return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function resolvePort(
	customPort: number | undefined,
	envPort: string | undefined
): number {
	if (customPort !== undefined) {
		if (
			!Number.isInteger(customPort) ||
			customPort < MIN_TCP_PORT ||
			customPort > MAX_TCP_PORT
		) {
			throw new SshError(
				SshErrorCode.ConnectionFailed,
				`Invalid SSH port: ${customPort}`
			);
		}
		return customPort;
	}

	const parsedEnvPort = envPort ? Number.parseInt(envPort, 10) : NaN;
	return Number.isFinite(parsedEnvPort) ? parsedEnvPort : DEFAULT_SSH_PORT;
}
