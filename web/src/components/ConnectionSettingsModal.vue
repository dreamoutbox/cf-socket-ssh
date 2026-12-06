<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import type { SshCustomConnection } from '../types/SshCustomConnection'

const props = defineProps<{
  open: boolean
  connection: SshCustomConnection | null
}>()

const emit = defineEmits<{
  close: []
  save: [connection: SshCustomConnection | null]
}>()

const form = reactive({
  host: '',
  port: '22',
  username: '',
  hostKeyFingerprint: '',
  insecureSkipHostKeyVerification: false,
  privateKey: '',
})

const fileInput = ref<HTMLInputElement | null>(null)
const formError = ref<string | null>(null)

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      return
    }
    formError.value = null
    form.host = props.connection?.host ?? ''
    form.port = props.connection?.port ? String(props.connection.port) : '22'
    form.username = props.connection?.username ?? ''
    form.hostKeyFingerprint = props.connection?.hostKeyFingerprint ?? ''
    form.insecureSkipHostKeyVerification =
      props.connection?.insecureSkipHostKeyVerification ?? false
    form.privateKey = props.connection?.privateKey ?? ''
  }
)

function triggerFilePicker(): void {
  fileInput.value?.click()
}

async function handleKeyFileChange(event: Event): Promise<void> {
  const target = event.target as HTMLInputElement
  const file = target.files?.[0]
  if (!file) {
    return
  }

  form.privateKey = (await file.text()).trim()
  target.value = ''
}

function handleReset(): void {
  emit('save', null)
  emit('close')
}

function handleSubmit(): void {
  formError.value = null
  const host = form.host.trim()
  const username = form.username.trim()
  const privateKey = form.privateKey.trim()
  const hostKeyFingerprint = form.hostKeyFingerprint.trim()
  const parsedPort = Number.parseInt(form.port.trim(), 10)

  if (form.port.trim() && (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535)) {
    formError.value = 'Port must be a number between 1 and 65535.'
    return
  }

  if (host && !hostKeyFingerprint && !form.insecureSkipHostKeyVerification) {
    formError.value =
      'Provide a SHA256 host key fingerprint or enable "Skip host key verification" for a custom host.'
    return
  }

  const hasCustomValues =
    host.length > 0 ||
    username.length > 0 ||
    privateKey.length > 0 ||
    hostKeyFingerprint.length > 0 ||
    form.insecureSkipHostKeyVerification ||
    (Number.isInteger(parsedPort) && parsedPort !== 22)

  if (!hasCustomValues) {
    emit('save', null)
    emit('close')
    return
  }

  const nextConnection: SshCustomConnection = {
    host: host || undefined,
    port: Number.isInteger(parsedPort) ? parsedPort : undefined,
    username: username || undefined,
    privateKey: privateKey || undefined,
    hostKeyFingerprint: hostKeyFingerprint || undefined,
    insecureSkipHostKeyVerification: form.insecureSkipHostKeyVerification || undefined,
  }

  emit('save', nextConnection)
  emit('close')
}
</script>

<template>
  <div
    v-if="open"
    class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
    @click.self="emit('close')"
    @keydown.esc="emit('close')"
  >
    <div class="w-full max-w-lg rounded-lg border border-zinc-800 bg-zinc-950 text-zinc-100 shadow-2xl">
      <div class="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
        <div>
          <h2 class="text-sm font-semibold text-zinc-100">
            SSH Connection Settings
          </h2>
          <p class="text-xs text-zinc-400">
            Leave fields blank to fall back to Worker .dev.vars defaults.
          </p>
        </div>
        <button
          type="button"
          class="text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
          @click="emit('close')"
        >
          Close
        </button>
      </div>

      <form class="space-y-3 p-4 text-xs" @submit.prevent="handleSubmit">
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label class="sm:col-span-2 block space-y-1">
            <span class="text-zinc-400">Host</span>
            <input
              v-model="form.host"
              type="text"
              placeholder="203.0.113.10"
              class="w-full rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-zinc-100 placeholder-zinc-600 focus:border-emerald-600 focus:outline-none"
            />
          </label>

          <label class="block space-y-1">
            <span class="text-zinc-400">Port</span>
            <input
              v-model="form.port"
              type="number"
              min="1"
              max="65535"
              placeholder="22"
              class="w-full rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-zinc-100 placeholder-zinc-600 focus:border-emerald-600 focus:outline-none"
            />
          </label>
        </div>

        <label class="block space-y-1">
          <span class="text-zinc-400">Username</span>
          <input
            v-model="form.username"
            type="text"
            placeholder="root"
            class="w-full rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-zinc-100 placeholder-zinc-600 focus:border-emerald-600 focus:outline-none"
          />
        </label>

        <div class="space-y-1.5">
          <label class="block space-y-1">
            <span class="text-zinc-400">Host Key Fingerprint (SHA256)</span>
            <input
              v-model="form.hostKeyFingerprint"
              type="text"
              placeholder="SHA256:..."
              :disabled="form.insecureSkipHostKeyVerification"
              class="w-full rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-zinc-100 placeholder-zinc-600 focus:border-emerald-600 focus:outline-none disabled:opacity-40"
            />
          </label>

          <label class="inline-flex items-center gap-2 text-zinc-400 cursor-pointer select-none">
            <input
              v-model="form.insecureSkipHostKeyVerification"
              type="checkbox"
              class="rounded border-zinc-700 bg-zinc-900 accent-emerald-600"
            />
            <span>Skip host key verification (insecure, dev only)</span>
          </label>
        </div>

        <div class="space-y-1">
          <div class="flex items-center justify-between">
            <span class="text-zinc-400">OpenSSH Ed25519 Private Key</span>
            <button
              type="button"
              class="text-emerald-400 hover:text-emerald-300 cursor-pointer"
              @click="triggerFilePicker"
            >
              Load key file
            </button>
            <input
              ref="fileInput"
              type="file"
              class="hidden"
              @change="handleKeyFileChange"
            />
          </div>
          <textarea
            v-model="form.privateKey"
            rows="5"
            spellcheck="false"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            class="w-full rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-[11px] text-zinc-100 placeholder-zinc-600 focus:border-emerald-600 focus:outline-none resize-y"
          />
          <p class="text-[11px] text-zinc-500">
            Kept in memory only for this tab; sent over POST JSON body and never stored in localStorage.
          </p>
        </div>

        <p v-if="formError" class="text-rose-400">
          {{ formError }}
        </p>

        <div class="flex items-center justify-between pt-2 border-t border-zinc-800">
          <button
            type="button"
            class="px-2.5 py-1.5 rounded border border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900 cursor-pointer"
            @click="handleReset"
          >
            Reset to Defaults
          </button>

          <div class="flex items-center gap-2">
            <button
              type="button"
              class="px-3 py-1.5 rounded border border-zinc-800 text-zinc-300 hover:bg-zinc-900 cursor-pointer"
              @click="emit('close')"
            >
              Cancel
            </button>
            <button
              type="submit"
              class="px-3 py-1.5 rounded bg-emerald-600 font-medium text-white hover:bg-emerald-500 cursor-pointer"
            >
              Apply
            </button>
          </div>
        </div>
      </form>
    </div>
  </div>
</template>
