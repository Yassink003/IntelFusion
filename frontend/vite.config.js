import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const htmlUtf8Plugin = () => ({
  name: 'html-utf8-plugin',
  configureServer(server) {
    server.middlewares.use((req, res, next) => {
      const path = req.url?.split('?')[0] || ''
      const isHtml = path === '/' || path.endsWith('/index.html') || path.endsWith('.html')
      if (isHtml) {
        const originalWriteHead = res.writeHead.bind(res)
        res.writeHead = function (statusCode, statusMessageOrHeaders, headers) {
          if (typeof statusMessageOrHeaders === 'object' && statusMessageOrHeaders !== null) {
            originalWriteHead(statusCode, {
              ...statusMessageOrHeaders,
              'Content-Type': 'text/html; charset=UTF-8',
            })
            return
          }
          if (typeof headers === 'object' && headers !== null) {
            originalWriteHead(statusCode, statusMessageOrHeaders, {
              ...headers,
              'Content-Type': 'text/html; charset=UTF-8',
            })
            return
          }
          originalWriteHead.apply(this, arguments)
        }

        const originalSetHeader = res.setHeader.bind(res)
        res.setHeader = (name, value) => {
          if (typeof name === 'string' && name.toLowerCase() === 'content-type') {
            originalSetHeader(name, 'text/html; charset=UTF-8')
            return
          }
          originalSetHeader(name, value)
        }
      }
      next()
    })
  },
  configurePreviewServer(server) {
    server.middlewares.use((req, res, next) => {
      const path = req.url?.split('?')[0] || ''
      const isHtml = path === '/' || path.endsWith('/index.html') || path.endsWith('.html')
      if (isHtml) {
        const originalWriteHead = res.writeHead.bind(res)
        res.writeHead = function (statusCode, statusMessageOrHeaders, headers) {
          if (typeof statusMessageOrHeaders === 'object' && statusMessageOrHeaders !== null) {
            originalWriteHead(statusCode, {
              ...statusMessageOrHeaders,
              'Content-Type': 'text/html; charset=UTF-8',
            })
            return
          }
          if (typeof headers === 'object' && headers !== null) {
            originalWriteHead(statusCode, statusMessageOrHeaders, {
              ...headers,
              'Content-Type': 'text/html; charset=UTF-8',
            })
            return
          }
          originalWriteHead.apply(this, arguments)
        }

        const originalSetHeader = res.setHeader.bind(res)
        res.setHeader = (name, value) => {
          if (typeof name === 'string' && name.toLowerCase() === 'content-type') {
            originalSetHeader(name, 'text/html; charset=UTF-8')
            return
          }
          originalSetHeader(name, value)
        }
      }
      next()
    })
  },
})

// En local : http://localhost:8000 (par defaut)
// Dans docker-compose : http://backend:8000 (nom du service)
const apiTarget = process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000'

export default defineConfig({
  plugins: [react(), htmlUtf8Plugin()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    // Docker Desktop (Windows) : le watch inotify est peu fiable sur volumes montés
    watch: {
      usePolling: true,
      interval: 800,
    },
    hmr: {
      protocol: 'ws',
      host: '127.0.0.1',
      clientPort: 5173,
    },
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
      '/threat-map/ws': {
        target: apiTarget,
        changeOrigin: true,
        ws: true,
      },
    },
  },
})
