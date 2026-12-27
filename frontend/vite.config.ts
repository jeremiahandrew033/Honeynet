import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { resolve } from 'node:path'

const demo = process.env.HONEYNET_DEMO === '1'
const combined = !demo && process.env.HONEYNET_COMBINED === '1'
const uiPort = Number(process.env.HONEYNET_UI_PORT || (demo ? 5175 : 5173))
const apiPort = Number(process.env.HONEYNET_API_PORT || (demo ? 8003 : 8001))
const demoPort = Number(process.env.HONEYNET_DEMO_PORT || '8003')

const productionCsp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-src 'none'; frame-ancestors 'none'; form-action 'self'; worker-src 'none'; media-src 'self'; manifest-src 'self'"
// Vite's injected React Refresh preamble needs inline scripts in local dev only.
// Never use this development policy on a deployed build.
const developmentCsp = productionCsp
  .replace("script-src 'self';", "script-src 'self' 'unsafe-inline';")
  .replace("connect-src 'self';", `connect-src 'self' ws://127.0.0.1:${uiPort} ws://localhost:${uiPort};`)
const securityHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), fullscreen=(self)',
  'X-XSS-Protection': '0',
}

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  build: {
    outDir: mode === 'public-site' ? 'dist-public' : 'dist',
    rollupOptions: { input: mode === 'public-site' ? [resolve(process.cwd(), 'index.html')] : [resolve(process.cwd(), 'index.html'), resolve(process.cwd(), 'workspace.html')] },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
    headers: { ...securityHeaders, 'Content-Security-Policy': productionCsp },
  },
  server: {
    host: '127.0.0.1',
    port: uiPort,
    strictPort: true,
    headers: { ...securityHeaders, 'Content-Security-Policy': developmentCsp },
    proxy: mode === 'public-site' ? {} : {
      '/api': {
        target: `http://127.0.0.1:${apiPort}`,
        changeOrigin: true,
        configure: (proxy) => proxy.on('proxyReq', (req) => { if (demo) req.removeHeader('cookie'); }),
      },
      ...(combined ? {
        '/demo-api': {
          target: `http://127.0.0.1:${demoPort}`,
          changeOrigin: true,
          rewrite: (path: string) => path.replace(/^\/demo-api(?=\/|$)/, '/api'),
          configure: (proxy) => proxy.on('proxyReq', (req) => req.removeHeader('cookie')),
        },
      } : {}),
    },
  },
}))
