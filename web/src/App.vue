<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref } from 'vue'
import {
  disconnectDurableObject,
  runSshJson,
  runSshStream,
} from './api/sshApi'
import ConnectionSettingsModal from './components/ConnectionSettingsModal.vue'
import type { SshCustomConnection } from './types/SshCustomConnection'
import { SshExecutionMode } from './types/SshExecutionMode'
import type { SshLogEntry } from './types/SshLogEntry'

interface ModeOption {
  readonly value: SshExecutionMode
  readonly label: string
}

const MODE_OPTIONS: readonly ModeOption[] = [
  { value: SshExecutionMode.DurableObject, label: 'Durable Object' },
  { value: SshExecutionMode.Worker, label: 'Worker' },
  { value: SshExecutionMode.Stream, label: 'Stream' },
]

const QUICK_COMMANDS: readonly string[] = [
  'uname -a',
  'hostname',
  'uptime',
  'df -h',
  'free -h',
]

const mode = ref<SshExecutionMode>(SshExecutionMode.DurableObject)
const customConnection = ref<SshCustomConnection | null>(null)
const isSettingsOpen = ref(false)
const commandInput = ref('')
const isRunning = ref(false)
const statusNotice = ref<string | null>(null)
const logs = ref<SshLogEntry[]>([])
const commandHistory = ref<string[]>([])
const historyCursor = ref(-1)
const outputContainer = ref<HTMLElement | null>(null)
const promptInput = ref<HTMLInputElement | null>(null)

let nextEntryId = 1

const promptUser = computed(() => customConnection.value?.username || 'root')
const promptHost = computed(() => customConnection.value?.host || 'vps')
const connectionBadgeLabel = computed(() => {
  const conn = customConnection.value
  if (!conn) {
    return 'Default SSH'
  }
  const user = conn.username || 'root'
  const host = conn.host || 'default'
  const portSuffix = conn.port && conn.port !== 22 ? `:${conn.port}` : ''
  return `${user}@${host}${portSuffix}`
})

async function scrollAndFocus(): Promise<void> {
  await nextTick()
  if (outputContainer.value) {
    outputContainer.value.scrollTop = outputContainer.value.scrollHeight
  }
  if (!isSettingsOpen.value) {
    promptInput.value?.focus()
  }
}

function handleConsoleClick(): void {
  const selection = window.getSelection()?.toString()
  if (selection && selection.length > 0) {
    return
  }
  promptInput.value?.focus()
}

function handleSaveConnection(nextConnection: SshCustomConnection | null): void {
  customConnection.value = nextConnection
  statusNotice.value = nextConnection
    ? `SSH target updated to ${connectionBadgeLabel.value}${nextConnection.privateKey ? ' (custom key)' : ''}.`
    : 'Reset SSH connection to Worker .dev.vars defaults.'
  void scrollAndFocus()
}

function appendEmptyPromptLine(text = ''): void {
  logs.value.push({
    id: nextEntryId++,
    command: text,
    mode: mode.value,
    stdout: '',
    stderr: '',
    exitCode: null,
    durationMs: null,
    reusedSession: null,
    hostKeyFingerprint: null,
    error: null,
    running: false,
  })
}

async function executeCommand(rawCommand?: string): Promise<void> {
  if (isRunning.value) {
    return
  }

  const command = (rawCommand ?? commandInput.value).trim()
  commandInput.value = ''
  statusNotice.value = null
  historyCursor.value = -1

  // Pressing Enter on an empty prompt prints a blank prompt line like bash.
  if (!command) {
    appendEmptyPromptLine()
    await scrollAndFocus()
    return
  }

  if (command === 'clear') {
    clearLogs()
    return
  }

  commandHistory.value.unshift(command)

  const entry = reactive<SshLogEntry>({
    id: nextEntryId++,
    command,
    mode: mode.value,
    stdout: '',
    stderr: '',
    exitCode: null,
    durationMs: null,
    reusedSession: null,
    hostKeyFingerprint: null,
    error: null,
    running: true,
  })
  logs.value.push(entry)
  isRunning.value = true
  await scrollAndFocus()

  const activeConnection = customConnection.value ?? undefined

  try {
    if (mode.value === SshExecutionMode.Stream) {
      const meta = await runSshStream(
        command,
        {
          onStdout: (chunk) => {
            entry.stdout += chunk
            void scrollAndFocus()
          },
          onStderr: (chunk) => {
            entry.stderr += chunk
            void scrollAndFocus()
          },
          onExit: (exitCode) => {
            entry.exitCode = exitCode
          },
        },
        activeConnection
      )
      entry.hostKeyFingerprint = meta.hostKeyFingerprint
      entry.durationMs = meta.durationMs
    } else {
      const result = await runSshJson(mode.value, command, activeConnection)
      entry.stdout = result.stdout
      entry.stderr = result.stderr
      entry.exitCode = result.exitCode
      entry.durationMs = result.durationMs
      entry.hostKeyFingerprint = result.hostKeyFingerprint
      entry.reusedSession = result.reusedSession ?? null
    }
  } catch (error) {
    entry.error = error instanceof Error ? error.message : String(error)
  } finally {
    entry.running = false
    isRunning.value = false
    await scrollAndFocus()
  }
}

async function handleDisconnect(): Promise<void> {
  statusNotice.value = null
  try {
    await disconnectDurableObject()
    statusNotice.value = 'Disconnected Durable Object SSH session.'
  } catch (error) {
    statusNotice.value = error instanceof Error ? error.message : String(error)
  }
  await scrollAndFocus()
}

function clearLogs(): void {
  logs.value = []
  statusNotice.value = null
  void scrollAndFocus()
}

function handlePromptKeydown(event: KeyboardEvent): void {
  if (event.ctrlKey && event.key.toLowerCase() === 'l') {
    event.preventDefault()
    clearLogs()
    return
  }

  if (event.ctrlKey && event.key.toLowerCase() === 'c') {
    event.preventDefault()
    appendEmptyPromptLine(`${commandInput.value}^C`)
    commandInput.value = ''
    historyCursor.value = -1
    void scrollAndFocus()
    return
  }

  if (event.key === 'Enter') {
    event.preventDefault()
    void executeCommand()
    return
  }

  if (event.key === 'ArrowUp') {
    event.preventDefault()
    handleHistoryKey('up')
    return
  }

  if (event.key === 'ArrowDown') {
    event.preventDefault()
    handleHistoryKey('down')
  }
}

function handleHistoryKey(direction: 'up' | 'down'): void {
  if (commandHistory.value.length === 0) {
    return
  }

  if (direction === 'up') {
    historyCursor.value = Math.min(
      historyCursor.value + 1,
      commandHistory.value.length - 1
    )
    commandInput.value = commandHistory.value[historyCursor.value] ?? ''
    return
  }

  if (historyCursor.value <= 0) {
    historyCursor.value = -1
    commandInput.value = ''
    return
  }

  historyCursor.value -= 1
  commandInput.value = commandHistory.value[historyCursor.value] ?? ''
}

function formatEntryMeta(entry: SshLogEntry): string {
  const parts: string[] = [entry.mode]
  if (entry.durationMs !== null) {
    parts.push(`${entry.durationMs}ms`)
  }
  if (entry.exitCode !== null && entry.exitCode !== 0) {
    parts.push(`exit ${entry.exitCode}`)
  }
  if (entry.reusedSession === true) {
    parts.push('reused')
  }
  return parts.join(' | ')
}

onMounted(() => {
  promptInput.value?.focus()
})
</script>

<template>
  <div class="h-screen bg-zinc-950 text-zinc-100 flex flex-col overflow-hidden">
    <header class="border-b border-zinc-800 px-3 py-2 shrink-0">
      <div class="w-full flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3">
          <h1 class="text-sm font-semibold tracking-tight text-zinc-100">
            cf-socket-ssh
          </h1>
          <div class="hidden sm:flex items-center gap-1.5">
            <button
              v-for="preset in QUICK_COMMANDS"
              :key="preset"
              type="button"
              :disabled="isRunning"
              class="px-2 py-0.5 text-[11px] font-mono rounded bg-zinc-900 border border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:border-zinc-600 disabled:opacity-40 cursor-pointer"
              @click="executeCommand(preset)"
            >
              {{ preset }}
            </button>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            class="px-2.5 py-1 text-xs font-mono rounded border transition-colors cursor-pointer"
            :class="
              customConnection
                ? 'border-emerald-700 bg-emerald-950/60 text-emerald-300 hover:bg-emerald-950'
                : 'border-zinc-700 text-zinc-300 hover:bg-zinc-800'
            "
            @click="isSettingsOpen = true"
          >
            {{ connectionBadgeLabel }}
          </button>

          <div class="inline-flex rounded-md border border-zinc-800 bg-zinc-900 p-0.5">
            <button
              v-for="option in MODE_OPTIONS"
              :key="option.value"
              type="button"
              class="px-2.5 py-1 text-xs rounded transition-colors cursor-pointer"
              :class="
                mode === option.value
                  ? 'bg-emerald-600 text-white font-medium'
                  : 'text-zinc-400 hover:text-zinc-200'
              "
              @click="mode = option.value"
            >
              {{ option.label }}
            </button>
          </div>

          <button
            v-if="mode === SshExecutionMode.DurableObject"
            type="button"
            class="px-2.5 py-1 text-xs rounded border border-zinc-700 text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
            @click="handleDisconnect"
          >
            Disconnect DO
          </button>

          <button
            type="button"
            class="px-2.5 py-1 text-xs rounded border border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900 transition-colors cursor-pointer"
            @click="clearLogs"
          >
            Clear
          </button>
        </div>
      </div>
    </header>

    <main class="flex-1 flex flex-col w-full min-h-0">
      <section
        ref="outputContainer"
        class="flex-1 w-full overflow-y-auto bg-[#0b0b0d] px-3 py-2 font-mono text-[13px] leading-5 cursor-text select-text"
        @click="handleConsoleClick"
      >
        <p v-if="statusNotice" class="text-xs text-emerald-400 mb-2">
          # {{ statusNotice }}
        </p>

        <div
          v-for="entry in logs"
          :key="entry.id"
          class="group mb-1.5"
        >
          <div class="flex items-baseline justify-between gap-4">
            <div class="break-all">
              <span class="text-emerald-400">{{ promptUser }}@{{ promptHost }}</span><span class="text-zinc-500">:</span><span class="text-sky-400">~</span><span class="text-zinc-400 mr-2">#</span><span class="text-zinc-100">{{ entry.command }}</span>
            </div>
            <span
              v-if="entry.durationMs !== null || entry.exitCode !== null"
              class="text-[11px] text-zinc-600 opacity-0 group-hover:opacity-100 transition-opacity shrink-0 select-none"
            >
              {{ formatEntryMeta(entry) }}
            </span>
          </div>

          <pre
            v-if="entry.stdout"
            class="whitespace-pre-wrap break-words text-zinc-200"
          >{{ entry.stdout }}</pre>

          <pre
            v-if="entry.stderr"
            class="whitespace-pre-wrap break-words text-amber-400"
          >{{ entry.stderr }}</pre>

          <p v-if="entry.error" class="text-rose-400">
            ssh: {{ entry.error }}
          </p>
        </div>

        <div v-if="isRunning" class="pt-0.5">
          <span class="inline-block w-2 h-4 bg-zinc-400 animate-pulse align-middle" />
        </div>

        <div v-else class="flex items-center">
          <span class="shrink-0 select-none">
            <span class="text-emerald-400">{{ promptUser }}@{{ promptHost }}</span><span class="text-zinc-500">:</span><span class="text-sky-400">~</span><span class="text-zinc-400 mr-2">#</span>
          </span>
          <input
            ref="promptInput"
            v-model="commandInput"
            type="text"
            autocomplete="off"
            autocapitalize="off"
            autocorrect="off"
            spellcheck="false"
            aria-label="SSH shell command"
            class="flex-1 bg-transparent text-zinc-100 caret-emerald-400 focus:outline-none min-w-0"
            @keydown="handlePromptKeydown"
          />
        </div>
      </section>
    </main>

    <ConnectionSettingsModal
      :open="isSettingsOpen"
      :connection="customConnection"
      @close="isSettingsOpen = false; void scrollAndFocus()"
      @save="handleSaveConnection"
    />
  </div>
</template>
