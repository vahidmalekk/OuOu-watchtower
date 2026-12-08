import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // assetsInlineLimit 0: never inline assets as data: URIs, so the Content-Security-Policy can stay 'self'-only.
  build: { outDir: 'dist', sourcemap: false, target: 'es2022', assetsInlineLimit: 0 },
  server: { proxy: { '/api': process.env.WATCHTOWER_API ?? 'http://localhost:8080' } },
})
