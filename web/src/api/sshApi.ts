import type { SshCustomConnection } from '../types/SshCustomConnection'
import { SshExecutionMode } from '../types/SshExecutionMode'
import { SshStreamEventType } from '../types/SshStreamEventType'

/**
 * JSON response returned by `/worker` and `/do` SSH endpoints.
 */
export interface SshJsonApiResponse {
  readonly stdout: string
  readonly stderr: string
  readonly exitCode: number | null
  readonly exitSignal: string | null
  readonly durationMs: number
  readonly hostKeyFingerprint: string
  readonly reusedSession?: boolean
}

/**
 * Callbacks invoked incrementally while reading the `/stream` NDJSON SSH response.
 */
export interface SshStreamHandlers {
  readonly onStdout: (text: string) => void
  readonly onStderr: (text: string) => void
  readonly onExit?: (exitCode: number | null, exitSignal: string | null) => void
}

type SshNdjsonEvent =
  | { readonly type: SshStreamEventType.Stdout; readonly data: string }
  | { readonly type: SshStreamEventType.Stderr; readonly data: string }
  | {
      readonly type: SshStreamEventType.Exit
      readonly exitCode: number | null
      readonly exitSignal: string | null
    }

/**
 * Runs an SSH command via POST JSON to `/worker` or `/do`.
 *
 * @param mode - Target execution mode (`DurableObject` or `Worker`).
 * @param command - Shell command string to execute on the remote host.
 * @param connection - Optional custom SSH host/key overrides.
 * @returns Parsed JSON command output and timing metadata.
 */
export async function runSshJson(
  mode: SshExecutionMode.DurableObject | SshExecutionMode.Worker,
  command: string,
  connection?: SshCustomConnection
): Promise<SshJsonApiResponse> {
  const response = await fetch(`/${mode}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command, connection }),
  })
  const payload = (await response.json()) as Partial<SshJsonApiResponse> & {
    error?: string
  }

  if (!response.ok) {
    throw new Error(payload.error ?? `Request failed with status ${response.status}`)
  }

  return payload as SshJsonApiResponse
}

/**
 * Streams an SSH command's stdout, stderr, and exit metadata incrementally via POST `/stream`.
 *
 * @param command - Shell command string to execute.
 * @param handlers - Incremental stdout, stderr, and exit event callbacks.
 * @param connection - Optional custom SSH host/key overrides.
 * @returns Host key fingerprint header and total elapsed duration in milliseconds.
 */
export async function runSshStream(
  command: string,
  handlers: SshStreamHandlers,
  connection?: SshCustomConnection
): Promise<{ hostKeyFingerprint: string | null; durationMs: number }> {
  const startedAt = performance.now()
  const response = await fetch(`/${SshExecutionMode.Stream}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command, connection }),
  })

  if (!response.ok) {
    const errorText = await response.text()
    throw new Error(extractErrorMessage(errorText, response.status))
  }

  const hostKeyFingerprint = response.headers.get('X-SSH-Host-Fingerprint')
  if (!response.body) {
    return { hostKeyFingerprint, durationMs: Math.round(performance.now() - startedAt) }
  }

  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let lineBuffer = ''

  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) {
        break
      }
      if (!value) {
        continue
      }

      lineBuffer += decoder.decode(value, { stream: true })
      lineBuffer = dispatchCompleteLines(lineBuffer, handlers)
    }

    lineBuffer += decoder.decode()
    if (lineBuffer.trim().length > 0) {
      dispatchNdjsonLine(lineBuffer, handlers)
    }
  } finally {
    reader.releaseLock()
  }

  return {
    hostKeyFingerprint,
    durationMs: Math.round(performance.now() - startedAt),
  }
}

/**
 * Closes the persistent SSH connection held by the Durable Object.
 */
export async function disconnectDurableObject(): Promise<void> {
  const response = await fetch('/do/disconnect', { method: 'POST' })
  if (!response.ok) {
    throw new Error(`Disconnect failed with status ${response.status}`)
  }
}

function dispatchCompleteLines(
  buffer: string,
  handlers: SshStreamHandlers
): string {
  let newlineIdx = buffer.indexOf('\n')
  let remaining = buffer

  while (newlineIdx !== -1) {
    const line = remaining.slice(0, newlineIdx).trim()
    remaining = remaining.slice(newlineIdx + 1)
    if (line.length > 0) {
      dispatchNdjsonLine(line, handlers)
    }
    newlineIdx = remaining.indexOf('\n')
  }

  return remaining
}

function dispatchNdjsonLine(line: string, handlers: SshStreamHandlers): void {
  const event = JSON.parse(line) as SshNdjsonEvent
  switch (event.type) {
    case SshStreamEventType.Stdout:
      handlers.onStdout(event.data)
      return
    case SshStreamEventType.Stderr:
      handlers.onStderr(event.data)
      return
    case SshStreamEventType.Exit:
      handlers.onExit?.(event.exitCode, event.exitSignal)
      return
  }
}

function extractErrorMessage(bodyText: string, status: number): string {
  try {
    const parsed = JSON.parse(bodyText) as { error?: string }
    if (parsed.error) {
      return parsed.error
    }
  } catch {
    // Fall back to plain response text when response is not JSON.
  }
  return bodyText || `Request failed with status ${status}`
}
