import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    proxy: {
      '/worker': 'http://127.0.0.1:8787',
      '/do': 'http://127.0.0.1:8787',
      '/stream': 'http://127.0.0.1:8787',
    },
  },
})
