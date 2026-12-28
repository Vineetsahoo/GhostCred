# GhostCred site

React, Vite, GSAP and Lenis, with one WebGL2 shader for the 3D scene.

- `npm install`, then `npm run dev`
- `npm run build` writes `dist/` (this is what Vercel should deploy)
- `npm run build -- --mode single` writes one self-contained HTML file to `dist-single/`

Where things are: `src/App.tsx` (sections and copy), `src/gl/scene.ts` (hero key), `src/gl/tunnel.ts` (the leak corridor), `src/gl/studio.ts` (morphing chrome tools and logo), `src/Liquid.tsx` (drips and waves), `src/Icons.tsx` (logo), `src/art/` (pre-rendered 3D images), `src/styles.css` (colours and layout). Logo files are in `logo/`.

`src/bits/` holds four React Bits components by David Haz, under MIT + Commons Clause. Keep `src/bits/LICENSE.md` with them.
`src/bits/HoverButton.tsx` is adapted from Magic UI (MIT).
Fonts: Gasoek One, Gabarito and DM Mono (SIL Open Font License).
