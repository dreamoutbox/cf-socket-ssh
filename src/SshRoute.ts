/**
 * Closed set of HTTP routes exposed by the SSH test Worker.
 */
export enum SshRoute {
	Index = "/",
	WorkerExec = "/worker",
	DurableObjectExec = "/do",
	DurableObjectDisconnect = "/do/disconnect",
	StreamExec = "/stream",
}
