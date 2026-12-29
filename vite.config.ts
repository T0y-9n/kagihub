/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { VitePWA } from 'vite-plugin-pwa'

export default defineConfig({
  // At most two test files at once: when whole-suite runs overlapped other heavy work, the PC froze and
  // 20 files exceeded their 5 s timeout under the load.
  test: { maxWorkers: 2 },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'public-suffix-list', test: /node_modules\/(?:tldts|tldts-core)\// },
            // The offline cache refuses files over 2 MiB; with the dictionary inside, the main file passed it.
            { name: 'english', test: /src[\\/]i18n[\\/]en[A-Za-z]*\.ts$/ },
          ],
        },
      },
    },
  },
  plugins: [
    react(),
    VitePWA({
      registerType: 'prompt',
      injectRegister: null,
      includeAssets: ['favicon.svg', 'vault-icon.svg', 'apple-touch-icon.png'],
      manifest: {
        name: 'KagiHub',
        short_name: 'KagiHub',
        description: '所属関係がわかる、階層型の安全なパスワード金庫 / A password vault that keeps your logins organized by service',
        lang: 'ja',
        start_url: '/',
        display: 'standalone',
        background_color: '#edf1ee',
        theme_color: '#173f32',
        icons: [
          { src: '/vault-icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
          { src: '/vault-icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'maskable' },
        ],
      },
      workbox: {
        navigateFallback: '/index.html',
        globPatterns: ['**/*.{js,css,html,svg,png,woff2}'],
        cleanupOutdatedCaches: true,
      },
    }),
  ],
})
