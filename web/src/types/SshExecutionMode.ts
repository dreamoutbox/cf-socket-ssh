/**
 * Backend execution route used to run an SSH command.
 */
export enum SshExecutionMode {
  DurableObject = 'do',
  Worker = 'worker',
  Stream = 'stream',
}
