import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const page = (name: string) => fileURLToPath(new URL(`./${name}/index.html`, import.meta.url));

export default defineConfig({
  plugins: [react()],
  build: { rollupOptions: { input: { shop: page('shop'), wallet: page('wallet'), carrier: page('carrier'), lab: page('lab'), provider: page('provider') } } },
});
