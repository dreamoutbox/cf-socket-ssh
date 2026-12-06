import { SshChannel } from "cf-socket-ssh";
import { SshStreamEventType } from "./SshStreamEventType";

const encoder = new TextEncoder();

/**
 * Merges an `SshChannel`'s `stdout`, `stderr`, and final `exit` status into a single
 * real-time NDJSON `ReadableStream<Uint8Array>`.
 *
 * @param channel - Live SSH channel created by `SshClient.execStream()`.
 * @param onDone - Teardown callback invoked after streaming completes or cancels (e.g. `client.close()`).
 * @returns NDJSON byte stream suitable for an HTTP `Response`.
 */
export function createChannelNdjsonStream(
	channel: SshChannel,
	onDone: () => Promise<void>
): ReadableStream<Uint8Array> {
	let cleanedUp = false;

	const cleanup = async (): Promise<void> => {
		if (cleanedUp) {
			return;
		}
		cleanedUp = true;
		await onDone();
	};

	return new ReadableStream<Uint8Array>({
		async start(controller) {
			const emit = (payload: Record<string, unknown>): void => {
				controller.enqueue(encoder.encode(`${JSON.stringify(payload)}\n`));
			};

			const pump = async (
				stream: ReadableStream<Uint8Array>,
				type: SshStreamEventType.Stdout | SshStreamEventType.Stderr
			): Promise<void> => {
				const reader = stream.getReader();
				const decoder = new TextDecoder();
				try {
					while (true) {
						const { done, value } = await reader.read();
						if (done) {
							break;
						}
						if (value && value.byteLength > 0) {
							const text = decoder.decode(value, { stream: true });
							if (text.length > 0) {
								emit({ type, data: text });
							}
						}
					}
					const trailing = decoder.decode();
					if (trailing.length > 0) {
						emit({ type, data: trailing });
					}
				} finally {
					reader.releaseLock();
				}
			};

			try {
				const [, , exitStatus] = await Promise.all([
					pump(channel.stdout, SshStreamEventType.Stdout),
					pump(channel.stderr, SshStreamEventType.Stderr),
					channel.result,
				]);
				emit({
					type: SshStreamEventType.Exit,
					exitCode: exitStatus.exitCode,
					exitSignal: exitStatus.exitSignal,
				});
				controller.close();
			} catch (error) {
				controller.error(error);
			} finally {
				await cleanup();
			}
		},
		async cancel() {
			await cleanup();
		},
	});
}
