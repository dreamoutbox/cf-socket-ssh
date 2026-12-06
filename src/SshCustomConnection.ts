/**
 * Optional per-request SSH connection overrides supplied by the client over POST JSON.
 */
export interface SshCustomConnection {
	readonly host?: string;
	readonly port?: number;
	readonly username?: string;
	readonly privateKey?: string;
	readonly hostKeyFingerprint?: string;
	readonly insecureSkipHostKeyVerification?: boolean;
}
