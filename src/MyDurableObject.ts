import { DurableObject } from "cloudflare:workers";
import { SshClient, SshExecResult } from "cf-socket-ssh";
import { SshCustomConnection } from "./SshCustomConnection";
import { buildSshConnectOptions, computeSessionSignature } from "./sshConfig";

/**
 * Result returned by `MyDurableObject.exec()`, including whether the persistent SSH session was reused.
 */
export interface DurableObjectSshResponse extends SshExecResult {
	readonly reusedSession: boolean;
	readonly hostKeyFingerprint: string;
}

/**
 * Durable Object holding a persistent SSH-2 connection across sequential RPC invocations.
 * Automatically reconnects if the socket closes or if the caller switches host/credentials.
 */
export class MyDurableObject extends DurableObject<Env> {
	private client: SshClient | null = null;
	private activeSessionSignature: string | null = null;

	/**
	 * Executes a shell command over the Durable Object's persistent SSH session,
	 * lazily connecting or reconnecting if the target changed or the socket closed.
	 *
	 * @param command - Remote shell command to run on the VPS.
	 * @param customConnection - Optional custom SSH host/key overrides.
	 * @returns Command stdout, stderr, exit metadata, and session reuse indicator.
	 */
	public async exec(
		command: string,
		customConnection?: SshCustomConnection
	): Promise<DurableObjectSshResponse> {
		const options = buildSshConnectOptions(this.env, customConnection);
		const signature = await computeSessionSignature(options);
		const needsReconnect =
			!this.client ||
			this.client.isClosed ||
			this.activeSessionSignature !== signature;

		let reusedSession = true;
		if (needsReconnect) {
			await this.disconnect();
			reusedSession = false;
			this.client = await SshClient.connect(options);
			this.activeSessionSignature = signature;
		}

		const activeClient = this.client;
		if (!activeClient) {
			throw new Error("SSH client failed to initialize");
		}

		try {
			const result = await activeClient.exec(command);
			return {
				...result,
				reusedSession,
				hostKeyFingerprint: activeClient.hostKey.sha256Fingerprint,
			};
		} catch (error) {
			await this.disconnect();
			throw error;
		}
	}

	/**
	 * Closes the active SSH connection held by this Durable Object instance.
	 */
	public async disconnect(): Promise<void> {
		const activeClient = this.client;
		this.client = null;
		this.activeSessionSignature = null;
		if (!activeClient) {
			return;
		}
		await activeClient.close();
	}
}
