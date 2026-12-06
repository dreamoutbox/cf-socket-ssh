/**
 * Event types emitted over the `/stream` NDJSON SSH response.
 */
export enum SshStreamEventType {
  Stdout = 'stdout',
  Stderr = 'stderr',
  Exit = 'exit',
}
