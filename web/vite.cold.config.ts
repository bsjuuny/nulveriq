import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';
import { Plugin, defineConfig } from 'vite';

/**
 * Puts the script and style inside the cold wallet's page. Its policy can then allow exactly those bytes by
 * hash and no URL at all, so the page has nothing it is permitted to request.
 */
function inline(): Plugin {
  return {
    name: 'nq-inline',
    enforce: 'post',
    generateBundle(_, bundle) {
      const html = Object.values(bundle).find((file) => file.fileName.endsWith('index.html'));
      if (html?.type !== 'asset') throw new Error('cold page not found');
      let page = String(html.source);
      for (const [name, file] of Object.entries(bundle)) {
        if (file === html) continue;
        const reference = new RegExp(file.type === 'chunk'
          ? `<script[^>]*${file.fileName}[^>]*></script>` : `<link[^>]*${file.fileName}[^>]*>`);
        if (!reference.test(page)) throw new Error(`cold page does not use ${file.fileName}`);
        const body = file.type === 'chunk'
          ? `<script type="module">${file.code.replace(/<\/script/gi, '<\\/script').replace(/<!--/g, '<\\!--')}</script>`
          : `<style>${file.source}</style>`;
        page = page.replace(reference, () => body);
        delete bundle[name];
      }
      html.source = page;
    },
  };
}

export default defineConfig({
  plugins: [react(), inline()],
  build: {
    emptyOutDir: false, // runs after the main build, into the same folder
    modulePreload: false,
    rollupOptions: {
      input: { cold: fileURLToPath(new URL('./cold/index.html', import.meta.url)) },
      output: { codeSplitting: false },
    },
  },
});
