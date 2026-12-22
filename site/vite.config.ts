import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// Production pages may load nothing but their own files and may open no connection.
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

export default defineConfig({
  base: '/win-agent-guard/',
  plugins: [
    react(),
    {
      name: 'csp',
      apply: 'build',
      transformIndexHtml: () => [
        { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head-prepend' },
      ],
    },
  ],
  // README.md, SECURITY.md and src/*.rs are imported from the repository root.
  server: { fs: { allow: ['..'] } },
  build: { assetsInlineLimit: 0 },
});
