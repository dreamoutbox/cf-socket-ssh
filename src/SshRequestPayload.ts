import { SshCustomConnection } from "./SshCustomConnection";

/**
 * JSON request body accepted by POST `/worker`, `/do`, and `/stream`.
 */
export interface SshRequestPayload {
	readonly command?: string;
	readonly connection?: SshCustomConnection;
}
