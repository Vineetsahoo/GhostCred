import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { viteSingleFile } from 'vite-plugin-singlefile'
// `npm run build -- --mode single` makes one self-contained HTML file
export default defineConfig(({ mode }) => ({ plugins: [react(), ...(mode === 'single' ? [viteSingleFile()] : [])], build: { outDir: mode === 'single' ? 'dist-single' : 'dist' } }))
