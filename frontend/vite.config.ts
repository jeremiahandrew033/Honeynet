import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const demo = process.env.HONEYNET_DEMO === '1'
const combined = !demo && process.env.HONEYNET_COMBINED === '1'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: demo ? 5175 : 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: demo ? 'http://127.0.0.1:8003' : 'http://127.0.0.1:8001',
        changeOrigin: true,
        configure: (proxy) => proxy.on('proxyReq', (req) => req.removeHeader('cookie')),
      },
      ...(combined ? {
        '/demo-api': {
          target: 'http://127.0.0.1:8003',
          changeOrigin: true,
          rewrite: (path: string) => path.replace(/^\/demo-api(?=\/|$)/, '/api'),
          configure: (proxy) => proxy.on('proxyReq', (req) => req.removeHeader('cookie')),
        },
      } : {}),
    },
  },
})
