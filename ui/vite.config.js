import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    chunkSizeWarningLimit: 700,
  },
  server: {
    proxy: {
      // Inside docker compose dev the backend is reachable as http://web:8000
      '/api': process.env.VITE_API_PROXY || 'http://localhost:8000',
    },
  },
})
