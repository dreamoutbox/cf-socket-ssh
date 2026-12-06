import { SshClient, SshError } from "cf-socket-ssh";
import { MyDurableObject } from "./MyDurableObject";
import { SshRoute } from "./SshRoute";
import { buildSshConnectOptions } from "./sshConfig";
import { createChannelNdjsonStream } from "./streamChannelNdjson";

export { MyDurableObject };

const DEFAULT_COMMAND = "uname -a";
const DEFAULT_DO_NAME = "vps-session";

/**
 * Local test Worker demonstrating `cf-socket-ssh` in stateless Worker, streaming, and Durable Object modes.
 * Do not deploy unauthenticated command execution routes to a public endpoint without authorization.
 */
export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);
		const command = url.searchParams.get("cmd") ?? DEFAULT_COMMAND;

		try {
			switch (url.pathname) {
				case SshRoute.WorkerExec:
					return await handleWorkerExec(env, command);

				case SshRoute.DurableObjectExec:
					return await handleDurableObjectExec(env, command);

				case SshRoute.DurableObjectDisconnect:
					return await handleDurableObjectDisconnect(env);

				case SshRoute.StreamExec:
					return await handleStreamExec(env, ctx, command);

				default:
					return await env.ASSETS.fetch(request);
			}
		} catch (error) {
			return formatErrorResponse(error);
		}
	},
} satisfies ExportedHandler<Env>;

async function handleWorkerExec(env: Env, command: string): Promise<Response> {
	const startedAt = Date.now();
	const client = await SshClient.connect(buildSshConnectOptions(env));

	try {
		const result = await client.exec(command);
		return Response.json({
			mode: "worker",
			durationMs: Date.now() - startedAt,
			hostKeyFingerprint: client.hostKey.sha256Fingerprint,
			...result,
		});
	} finally {
		await client.close();
	}
}

async function handleDurableObjectExec(
	env: Env,
	command: string
): Promise<Response> {
	const startedAt = Date.now();
	const stub = env.MY_DURABLE_OBJECT.getByName(DEFAULT_DO_NAME);
	const result = await stub.exec(command);

	return Response.json({
		mode: "durable-object",
		durationMs: Date.now() - startedAt,
		...result,
	});
}

async function handleDurableObjectDisconnect(env: Env): Promise<Response> {
	const stub = env.MY_DURABLE_OBJECT.getByName(DEFAULT_DO_NAME);
	await stub.disconnect();
	return Response.json({ disconnected: true });
}

async function handleStreamExec(
	env: Env,
	ctx: ExecutionContext,
	command: string
): Promise<Response> {
	const client = await SshClient.connect(buildSshConnectOptions(env));

	try {
		const channel = await client.execStream(command);
		const ndjsonStream = createChannelNdjsonStream(channel, () => {
			const closing = client.close();
			ctx.waitUntil(closing);
			return closing;
		});

		return new Response(ndjsonStream, {
			headers: {
				"Content-Type": "application/x-ndjson; charset=utf-8",
				"X-SSH-Host-Fingerprint": client.hostKey.sha256Fingerprint,
			},
		});
	} catch (error) {
		await client.close();
		throw error;
	}
}

function formatErrorResponse(error: unknown): Response {
	if (error instanceof SshError) {
		return Response.json(
			{ error: error.message, code: error.code },
			{ status: 502 }
		);
	}
	const message = error instanceof Error ? error.message : String(error);
	return Response.json({ error: message }, { status: 500 });
}
