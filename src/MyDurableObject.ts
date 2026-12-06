import { DurableObject } from "cloudflare:workers";
import { SshClient, SshExecResult } from "cf-socket-ssh";
import { buildSshConnectOptions } from "./sshConfig";

/**
 * Result returned by `MyDurableObject.exec()`, including whether the persistent SSH session was reused.
 */
export interface DurableObjectSshResponse extends SshExecResult {
	readonly reusedSession: boolean;
	readonly hostKeyFingerprint: string;
}

/**
 * Durable Object holding a persistent SSH-2 connection across sequential RPC invocations.
 * Keeping the `SshClient` instance in memory avoids repeating TCP + X25519/Ed25519 handshakes.
 */
export class MyDurableObject extends DurableObject<Env> {
	private client: SshClient | null = null;

	/**
	 * Executes a shell command over the Durable Object's persistent SSH session,
	 * lazily connecting or reconnecting if the socket closed.
	 *
	 * @param command - Remote shell command to run on the VPS.
	 * @returns Command stdout, stderr, exit metadata, and session reuse indicator.
	 */
	public async exec(command: string): Promise<DurableObjectSshResponse> {
		let reusedSession = true;

		if (!this.client || this.client.isClosed) {
			reusedSession = false;
			this.client = await SshClient.connect(buildSshConnectOptions(this.env));
		}

		try {
			const result = await this.client.exec(command);
			return {
				...result,
				reusedSession,
				hostKeyFingerprint: this.client.hostKey.sha256Fingerprint,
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
		if (!this.client) {
			return;
		}
		const activeClient = this.client;
		this.client = null;
		await activeClient.close();
	}
}
