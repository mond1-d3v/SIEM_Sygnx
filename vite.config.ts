// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import { readFileSync } from 'node:fs'
import { BASE_HEADERS, cspString, prodHeaders } from './security-headers.ts'

/**
 * Durcissement du build :
 * - CSP injectée en <meta> dans index.html (filet de sécurité si le serveur n'envoie pas l'en-tête) ;
 * - fichier `_headers` généré pour les hébergeurs statiques (Netlify, Cloudflare Pages) ;
 * - en-têtes complets sur `vite preview`.
 * Le serveur de dev n'a pas de CSP : le rechargement à chaud de React a besoin d'un script en ligne.
 */
function securityHeaders(): Plugin {
  return {
    name: 'vigilo-security-headers',
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        if (ctx.server) return html // dev : pas de CSP
        return html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${cspString({ meta: true, https: false })}" />`)
      },
    },
    generateBundle() {
      const lines = ['/*', ...Object.entries(prodHeaders(true)).map(([k, v]) => `  ${k}: ${v}`),
        '', '/', '  Cache-Control: no-store', '/index.html', '  Cache-Control: no-store',
        '', '/assets/*', '  Cache-Control: public, max-age=31536000, immutable', '']
      this.emitFile({ type: 'asset', fileName: '_headers', source: lines.join('\n') })
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), securityHeaders()],
  // Version du produit, lue dans package.json (source unique, partagée avec le serveur).
  define: { __SYGNX_VERSION__: JSON.stringify((JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as { version: string }).version) },
  server: {
    host: 'localhost', // jamais exposé sur le réseau par défaut
    strictPort: true,
    headers: BASE_HEADERS,
    // Espace réel en développement : l'API et les scripts d'agent sont servis par le serveur Sygnx (npm run server).
    proxy: { '/api': { target: 'http://127.0.0.1:8787', changeOrigin: false }, '/agent': { target: 'http://127.0.0.1:8787', changeOrigin: false } },
  },
  preview: {
    host: 'localhost',
    strictPort: true,
    headers: { ...prodHeaders(false), 'Cache-Control': 'no-store' },
    proxy: { '/api': { target: 'http://127.0.0.1:8787', changeOrigin: false }, '/agent': { target: 'http://127.0.0.1:8787', changeOrigin: false } },
  },
  build: {
    sourcemap: false, // pas de code source lisible en production
    assetsInlineLimit: 0, // aucune ressource en data: (CSP plus stricte pour les polices)
    target: 'es2022',
    rolldownOptions: {
      output: {
        // Bibliothèques dans un fichier séparé, mis en cache indépendamment du code de l'application.
        codeSplitting: { groups: [{ name: 'vendor', test: /node_modules[\\/](react|react-dom|scheduler|lucide-react)[\\/]/ }] },
      },
    },
  },
})
