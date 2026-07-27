import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// En local : http://localhost:8000 (par defaut)
// Dans docker-compose : http://backend:8000 (nom du service)
const apiTarget = process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})
