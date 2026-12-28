import { useEffect, useRef } from 'react'
import gsap from 'gsap'
const still = matchMedia('(prefers-reduced-motion: reduce)').matches
function useLiquid(draw: (p: number, v: number, t: number) => void) {
  const ref = useRef<SVGSVGElement>(null)
  useEffect(() => {
    let last = scrollY, v = 0, lp = .5
    draw(.5, 0, 0); if (still) return
    const tick = (t: number) => {
      const y = scrollY, dv = Math.min(1, Math.abs(y - last) / 60); last = y; v += (dv - v) * .08
      const r = ref.current!.getBoundingClientRect(); if (r.top > innerHeight * 1.1 || r.bottom < 0) return
      const p = Math.min(1, Math.max(0, (innerHeight - r.top) / innerHeight)); lp += (p - lp) * .12; draw(lp, v, t)
    }
    gsap.ticker.add(tick); return () => gsap.ticker.remove(tick)
  }, [])
  return ref
}
// Paint running down from the section above. It gets longer as you scroll.
const D = [[90, 62, .5], [205, 40, .95], [300, 74, .38], [430, 46, .72], [540, 88, 1], [672, 44, .5], [770, 60, .84], [882, 36, .3], [945, 52, .62]]
export function Drip({ color, len = 1 }: { color: string; len?: number }) {
  const path = useRef<SVGPathElement>(null), dots = useRef<(SVGEllipseElement | null)[]>([])
  const ref = useLiquid((p, v, t) => {
    let d = 'M-10 -4H1010V26', x0 = 1010
    ;[...D].reverse().forEach(([x, w, l], k) => {
      const L = 40 + l * (50 + p * 330) * len * (1 + v * .5) + Math.sin(t * 1.3 + k * 2) * 7, r = w / 2, e = x + r, g = Math.min(26, Math.max(6, (x0 - e) / 2))
      d += `L${e + g} 26Q${e} 26 ${e} ${26 + g * 1.3}V${L}A${r} ${r * 1.12} 0 0 1 ${x - r} ${L}V${26 + g * 1.3}Q${x - r} 26 ${x - r - 8} 26`; x0 = x - r - 8
    })
    path.current?.setAttribute('d', d + 'L-10 26Z')
    ;[1, 4, 6].forEach((k, i) => { const [x, w, l] = D[k], f = (t * .22 + i * .37) % 1, b = 40 + l * (50 + p * 330) * len + w / 2; dots.current[i]?.setAttribute('cx', String(x)); dots.current[i]?.setAttribute('cy', String(b + f * f * 260)); dots.current[i]?.setAttribute('rx', String(w * .20 * (1 - f))); dots.current[i]?.setAttribute('ry', String(w * .27 * (1 - f))) })
  })
  return <svg ref={ref} className="drip" viewBox="0 0 1000 720" aria-hidden="true" style={{ color }}><path ref={path} fill="currentColor" />{[0, 1, 2].map(i => <ellipse key={i} ref={e => { dots.current[i] = e }} fill="currentColor" />)}</svg>
}
// A liquid edge. Its height follows how fast you scroll.
export function Wave({ color }: { color: string }) {
  const path = useRef<SVGPathElement>(null), g = useRef<SVGGElement>(null)
  const ref = useLiquid((p, v, t) => {
    const a = 26 + v * 46; let d = 'M0 0'
    const y = (x: number) => 92 + Math.sin(x * .0062 + t * .8 + p * 3) * a + Math.sin(x * .013 - t * .6) * a * .45
    for (let x = 0; x <= 1000; x += 20) d += `L${x} ${y(x).toFixed(1)}`
    path.current?.setAttribute('d', d + 'L1000 0Z')
    g.current?.childNodes.forEach((c, i) => { const x = [120, 640, 700][i]; (c as Element).setAttribute('cy', String(y(x) + 34 + i * 12 + Math.sin(t + i * 2) * 10 + v * 40)) })
  })
  return <svg ref={ref} className="wave" viewBox="0 0 1000 240" aria-hidden="true" style={{ color }}><path ref={path} fill="currentColor" /><g ref={g} fill="currentColor"><circle cx="120" r="15" /><circle cx="640" r="18" /><circle cx="700" r="8" /></g></svg>
}
