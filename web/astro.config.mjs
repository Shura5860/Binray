import { defineConfig } from 'astro/config';
import react from '@astrojs/react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  output: 'static',
  site: 'https://binray.dev',
  integrations: [react()],
  vite: {
    plugins: [tailwindcss()],
    optimizeDeps: {
      include: [
        '@tanstack/react-virtual',
        'react-resizable-panels',
        '@uiw/react-codemirror',
        '@codemirror/lang-python',
        '@codemirror/lang-javascript',
        '@codemirror/theme-one-dark',
        'cmdk',
        'motion/react',
        'lucide-react',
      ],
    },
    worker: {
      format: 'es',
    },
  },
});
