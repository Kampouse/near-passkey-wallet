import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const __BUILD_STAMP__ = JSON.stringify(new Date().toISOString().slice(5,16).replace('T','·'))

export default defineConfig({
  define: { __BUILD_STAMP__ },
  plugins: [react()],
  build: {
    target: 'esnext',
  },
  resolve: {
    dedupe: ['@noble/hashes'],
  },
});
