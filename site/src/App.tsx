import { useEffect, useMemo, useRef, useState } from 'react'
import gsap from 'gsap'
import { ScrollTrigger } from 'gsap/ScrollTrigger'
import Lenis from 'lenis'
import ScrollVelocity from './bits/ScrollVelocity'
import DecryptedText from './bits/DecryptedText'
import Magnet from './bits/Magnet'
import SplitFlapText from './bits/SplitFlapText'
import HoverButton from './bits/HoverButton'
import { createScene } from './gl/scene'
import { createStudio } from './gl/studio'
import { createTunnel, STOPS } from './gl/tunnel'
import { Drip, Wave } from './Liquid'
import { Icon, Mark, Wordmark } from './Icons'
import c1 from './art/c1.webp'
import c2 from './art/c2.webp'
import c3 from './art/c3.webp'
import c4 from './art/c4.webp'
import c5 from './art/c5.webp'
import c6 from './art/c6.webp'
import c7 from './art/c7.webp'
import road from './art/road.webp'
import mirrorW from './art/mirror-w.webp'
import mirrorT from './art/mirror-t.webp'
gsap.registerPlugin(ScrollTrigger)

const REPO = 'https://github.com/Vineetsahoo/GhostCred'
const INSTALL = "pip install 'ghostcred[app] @ git+https://github.com/Vineetsahoo/GhostCred.git'"
const still = matchMedia('(prefers-reduced-motion: reduce)').matches
const clamp = gsap.utils.clamp
const flap = Math.round(clamp(26, 62, innerWidth * (innerWidth < innerHeight ? .073 : .038)))

function Hero() {
  const wrap = useRef<HTMLElement>(null), pin = useRef<HTMLDivElement>(null), cv = useRef<HTMLCanvasElement>(null)
  const scene = useRef<ReturnType<typeof createScene>>(null)
  useEffect(() => {
    const s = scene.current = createScene(cv.current!, pin.current!, still)
    if (!s) pin.current!.classList.add('nogl')
    if (still) return () => s?.dispose()
    const caps = gsap.utils.toArray<HTMLElement>('.cap'), at = [[0, .05], [.23, .37], [.40, .61], [.66, .90]]
    const t = ScrollTrigger.create({
      trigger: wrap.current, start: 'top top', end: 'bottom bottom',
      onUpdate: self => {
        if (s) { s.st.p = self.progress; s.st.vel = gsap.utils.clamp(-1, 1, self.getVelocity() / 3500) }
        caps.forEach((c, i) => c.classList.toggle('on', self.progress >= at[i][0] && self.progress < at[i][1]))
      },
    })
    const move = (e: PointerEvent) => { if (s && e.pointerType === 'mouse') s.st.mx = e.clientX / innerWidth - .5 }
    addEventListener('pointermove', move)
    return () => { t.kill(); removeEventListener('pointermove', move); s?.dispose() }
  }, [])
  return (
    <section className="hero" id="top" ref={wrap}>
      <div className="hero__pin" ref={pin}>
        <canvas ref={cv} role="img" aria-label="A chrome key hanging over a sunset sea, seen through a giant keyhole. As you scroll it melts and comes back with new teeth." />
        <div className="cap cap--first on">
          <h1>Your keys<br />got out.</h1>
          <p>GhostCred finds the API keys your AI tools leave in config files, and walks you through replacing them.</p>
          <span className="hint">Go through the keyhole <Icon name="down" /></span>
        </div>
        <div className="cap"><h2>Found in<br />mcp.json.</h2><label htmlFor="cut">Type a made-up key and it recuts the teeth</label>
          <input id="cut" defaultValue="sk-proj-4Hn2xKq8" maxLength={40} spellCheck={false} autoComplete="off" onChange={e => scene.current?.cut(e.target.value)} /></div>
        <div className="cap"><h2>Melt the<br />old one.</h2><p>Follow the steps for that provider. Revoking is a dry run unless you say otherwise.</p></div>
        <div className="cap"><h2>Cast a<br />new one.</h2><p>Swap in the new key, mark the old one rotated, then scan again.</p></div>
      </div>
    </section>
  )
}

const FILES = [
  { f: '.cursor/mcp.json', k: 'MCP server config', c: c1 }, { f: '.env', k: 'Environment file', c: c2 }, { f: 'claude_desktop_config.json', k: 'Claude desktop config', c: c4 },
  { f: '.zsh_history', k: 'Shell history', c: c3 }, { f: '.vscode/settings.json', k: 'Editor settings', c: c5 }, { f: '.aws/credentials', k: 'Cloud credentials', c: c6 }, { f: '.windsurf/mcp.json', k: 'MCP server config', c: c7 },
]
const N = FILES.length
function Gallery() {
  const wrap = useRef<HTMLElement>(null), ring = useRef<HTMLDivElement>(null), [on, set] = useState(0)
  useEffect(() => {
    const el = wrap.current!, cards = gsap.utils.toArray<HTMLElement>('.shot', el)
    let pos = 0, vel = 0, cur = 0
    const place = () => {
      const w = cards[0].offsetWidth, step = innerWidth < innerHeight ? 34 : 21, R = w / 2 / Math.tan(step * Math.PI / 360) * 1.06
      ring.current!.style.setProperty('--p', R * .92 + 'px')
      cards.forEach((c, i) => {
        // endless ring: repeat the seven files on either side
        let d = i - pos; d = ((d + cards.length / 2) % cards.length + cards.length) % cards.length - cards.length / 2
        const a = d * step
        c.style.visibility = Math.abs(a) > 82 ? 'hidden' : 'visible'
        c.style.transform = `translateZ(${R * .86}px) rotateY(${-a}deg) translateZ(${-R}px) rotateZ(${vel * -5}deg) scaleY(${1 + Math.abs(vel) * .10})`
        c.style.zIndex = String(50 - Math.round(Math.abs(d) * 5))
      })
    }
    const st = ScrollTrigger.create({ trigger: el, start: 'top top', end: 'bottom bottom' })
    const tick = () => {
      const r = el.getBoundingClientRect(); if (r.top > innerHeight || r.bottom < 0) return
      const target = clamp(0, 1, -r.top / (r.height - innerHeight)) * (N - 1)
      vel += (clamp(-1, 1, st.getVelocity() / 3000) - vel) * .12; pos += (target - pos) * (still ? 1 : .12)
      const k = Math.round(pos); if (k !== cur) { cur = k; set(k) } place()
    }
    place(); gsap.ticker.add(tick); return () => { gsap.ticker.remove(tick); st.kill() }
  }, [])
  const go = (i: number) => { const el = wrap.current!; scrollTo({ top: el.offsetTop + (el.offsetHeight - innerHeight) * i / (N - 1), behavior: still ? 'auto' : 'smooth' }) }
  const f = FILES[on]
  return (
    <section className="files" ref={wrap}><div className="files__pin">
      <h2>Every AI tool<br />wants a key.</h2>
      <div className="ring" ref={ring}><div className="ring__in">{[...FILES, ...FILES].map((x, i) => <button key={i} className={`shot${i % N === on ? ' on' : ''}`} onClick={() => go(i % N)} tabIndex={i < N ? 0 : -1} aria-hidden={i >= N} aria-label={`Show ${x.f}`}><img src={x.c} alt="" draggable={false} /></button>)}</div></div>
      <div className="files__cap" aria-live="polite"><DecryptedText key={f.f} text={f.f} animateOn="view" sequential speed={22} characters="abcdefghijklmnopqrstuvwxyz._/" /><p>{f.k}. GhostCred checks it.</p></div>
    </div></section>
  )
}

const TRAIL = [
  'It sits in one file, copied out of a tutorial.',
  'Someone commits it. Deleting the line later does not remove it.',
  'The build copies it into an image layer.',
  'A failed job prints it in the log.',
  'A test report saves it one more time.',
]
function Leak() {
  const wrap = useRef<HTMLElement>(null), cv = useRef<HTMLCanvasElement>(null), [on, set] = useState(-1)
  useEffect(() => {
    const el = wrap.current!, s = createTunnel(cv.current!, still)
    if (!s) el.classList.add('nogl')
    if (still) { if (s) s.st.p = .30; return () => s?.dispose() }
    let cur = -1
    const st = ScrollTrigger.create({ trigger: el, start: 'top bottom', end: 'bottom bottom', onUpdate: x => {
      const r = el.getBoundingClientRect(), p = clamp(0, 1, -r.top / (r.height - innerHeight)), k = p > .952 ? 6 : p > .885 ? 5 : clamp(-1, 4, Math.floor((25.6 * p / .84 - 2.5) / 4.4))
      if (s) { s.st.p = p; s.st.vel = clamp(-1, 1, x.getVelocity() / 4200) }
      if (k !== cur) { cur = k; set(k) }
    } })
    const mv = (e: PointerEvent) => { if (s && e.pointerType === 'mouse') { s.st.mx = e.clientX / innerWidth - .5; s.st.my = e.clientY / innerHeight - .5 } }
    addEventListener('pointermove', mv); return () => { st.kill(); removeEventListener('pointermove', mv); s?.dispose() }
  }, [])
  const at = clamp(0, 4, on), title = on < 0 ? 'One leak' : on > 4 ? 'Found it' : STOPS[on]
  return (
    <section className="leak" ref={wrap}>
      <Drip color="var(--3)" len={.6} />
      <div className={`leak__pin${on > 5 ? ' out' : ''}`}>
        <canvas ref={cv} role="img" aria-label="A corridor with walls made of giant words. A chrome key flies through it toward a keyhole full of light." />
        <div className="leak__bar">
          <h2><span className="sr">One leak travels: </span><SplitFlapText key={flap} text={title.toUpperCase()} padTo={12} fontSize={flap} gap={3} tileRadius={6} tileColor="#1D0920" textColor="#F2C9C4" flipDuration={.05} stagger={.025} flipsPerChar={5} loop={false} depth={.3} aria-hidden="true" /></h2>
          <p key={on}>{on < 0 ? 'Watch where a single key ends up.' : on > 4 ? 'GhostCred follows the same key through all five, and scores the spread out of 100.' : TRAIL[on]}</p>
          <ol aria-label="Places one key can end up">{STOPS.map((x, i) => <li key={x} className={on >= i ? 'hit' : ''} aria-current={at === i && on >= 0 && on < 5 ? 'step' : undefined}><i /><span>{x}</span></li>)}</ol>
        </div>
      </div>
    </section>
  )
}

const row = (l: string[]) => <>{l.map(f => <span className="file" key={f}>{f}<Mark /></span>)}</>
const Bands = () => <div className="bands" aria-label="Keys it recognises: OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google"><ScrollVelocity texts={[row(['OpenAI', 'Anthropic', 'GitHub', 'AWS']), row(['Stripe', 'Slack', 'Google', 'Private keys'])]} velocity={still ? 0 : 60} numCopies={5} skewWithVelocity={still ? 0 : 14} scaleWithVelocity={still ? 0 : .22} scrollerClassName="roll" parallaxClassName="lane" draggable /></div>

const TOOLS = [
  { n: 'Scan', t: 'Reads your code and the config files your AI tools write.', c: 'ghostcred scan --path . --ai-toolchain' },
  { n: 'Trace', t: 'Finds the same key in git history, Docker images and CI logs.', c: 'ghostcred scan --path . --lineage' },
  { n: 'Revoke', t: 'Shuts off GitHub tokens from the command line. It is a dry run by default.', c: 'ghostcred revoke --provider github_pat' },
  { n: 'Watch', t: 'Rescans on a timer and exports metrics.', c: 'ghostcred watch --path . --interval 120' },
  { n: 'Decoy', t: 'Plants fake keys where a thief would look first.', c: 'ghostcred plant-decoys --path .' },
]
function Tools() {
  const wrap = useRef<HTMLElement>(null), cv = useRef<HTMLCanvasElement>(null), [on, set] = useState(0)
  useEffect(() => {
    const el = wrap.current!, s = createStudio(cv.current!, still), layers = gsap.utils.toArray<HTMLElement>('.tool', el)
    let cur = 0
    const apply = (p: number) => {
      const x = clamp(0, 4.999, p * 5), i = Math.floor(x), f = x - i, u = i < 4 ? clamp(0, 1, (f - .56) / .44) : 0, n = u * u * (3 - 2 * u), R = Math.hypot(innerWidth, innerHeight) * .62
      if (s) { s.st.a = i; s.st.b = Math.min(4, i + 1); s.st.n = n }
      layers.forEach((l, k) => { l.style.clipPath = k <= i ? 'none' : k === i + 1 ? `circle(${(n * R).toFixed(0)}px at 50% 48%)` : 'circle(0px at 50% 48%)'; l.style.visibility = k < i || k > i + 1 ? 'hidden' : 'visible' })
      const c = n > .5 ? Math.min(4, i + 1) : i; if (c !== cur) { cur = c; set(c) }
    }
    ;(window as any).__tools = apply
    apply(0)
    const st = ScrollTrigger.create({ trigger: el, start: 'top top', end: 'bottom bottom', onUpdate: x => { apply(x.progress); if (s) s.st.vel = clamp(-1, 1, x.getVelocity() / 3500) } })
    const mv = (e: PointerEvent) => { if (s) { s.st.mx = e.clientX / innerWidth - .5; s.st.my = e.clientY / innerHeight - .5 } }
    addEventListener('pointermove', mv); return () => { st.kill(); removeEventListener('pointermove', mv); s?.dispose() }
  }, [])
  const go = (i: number) => { const el = wrap.current!; scrollTo({ top: el.offsetTop + (el.offsetHeight - innerHeight) * (i + .25) / 5, behavior: still ? 'auto' : 'smooth' }) }
  return (
    <section className="tools" id="tools" ref={wrap}><div className="tools__pin">
      {TOOLS.map((t, i) => <article key={t.n} className={`tool tool--${i + 1}`} aria-hidden={on !== i}>
        <i className="orb orb--a" /><i className="orb orb--b" />
        <h2>{t.n}</h2><div className="tool__c"><p>{t.t}</p><code>{t.c}</code></div></article>)}
      <canvas ref={cv} role="img" aria-label="A drop of chrome that morphs into a magnifying glass, a chain of drops, a snapped key, a stopwatch and a fish hook" />
      <p className={`tools__lead l${on}`}>One drop of metal, five tools.</p>
      <div className={`caps l${on}`}>{TOOLS.map((t, i) => <button key={t.n} className={on === i ? 'on' : ''} onClick={() => go(i)} aria-label={t.n} aria-current={on === i}><i /></button>)}</div>
    </div></section>
  )
}

const PATS: [string, RegExp, number][] = [
  ['OpenAI key', /(?<![\w-])sk-(?:proj-[\w-]{20,200}|(?!ant-)(?=[\w-]*\d)[\w-]{20,200})/g, 8], ['Anthropic key', /sk-ant-[\w-]{20,200}/g, 7],
  ['GitHub token', /gh[pousr]_[A-Za-z0-9]{36,255}/g, 4], ['AWS access key', /(?:AKIA|ASIA)[A-Z0-9]{16}/g, 4]]
const SAMPLE = `{ "mcpServers": { "search": {
  "command": "npx",
  "env": {
    "OPENAI_API_KEY":
      "sk-proj-${'4Hn2xKq8Wd7LmZt3Rv9B'}",
    "AWS_KEY":
      "AKIA${'IOSFODNN7EXAMPLE'}"
  }
} } }`
function Mirror() {
  const [v, set] = useState(SAMPLE), wrap = useRef<HTMLElement>(null)
  const found = useMemo(() => PATS.flatMap(([n, r, k]) => [...v.matchAll(r)].map(m => ({ n, s: m[0].slice(0, k) + '••••••••', l: v.slice(0, m.index).split('\n').length }))).sort((a, b) => a.l - b.l), [v])
  useEffect(() => {
    if (still) return
    const ctx = gsap.context(() => {
      gsap.fromTo('.rear__bg img', { scale: 1.02 }, { scale: 1.75, ease: 'none', scrollTrigger: { trigger: wrap.current, start: 'top bottom', end: 'bottom top', scrub: .3 } })
      gsap.fromTo('.mirror', { rotation: -9, yPercent: 26 }, { rotation: 0, yPercent: 0, ease: 'none', scrollTrigger: { trigger: '.mirror', start: 'top bottom', end: 'center 58%', scrub: .5 } })
      const shake = gsap.quickTo('.mirror__f', 'rotation', { duration: .5, ease: 'elastic.out(1,.4)' })
      ScrollTrigger.create({ trigger: wrap.current, start: 'top bottom', end: 'bottom top', onUpdate: s => shake(clamp(-3, 3, s.getVelocity() / 900)) }); ScrollTrigger.addEventListener('scrollEnd', () => shake(0))
    }, wrap); return () => ctx.revert()
  }, [])
  return (
    <section className="rear" ref={wrap}>
      <div className="rear__bg" aria-hidden="true"><img src={road} alt="" /></div>
      <Wave color="var(--6)" />
      <div className="wrap"><div className="rear__h"><h2>Check your<br />mirrors.</h2><p>Edit the file in the mirror. The scan runs in this page as you type, so use made-up keys.</p></div>
        <div className="mirror"><div className="mirror__f"><div className="glass"><label htmlFor="sample">.cursor/mcp.json</label><textarea id="sample" value={v} onChange={e => set(e.target.value)} spellCheck={false} autoComplete="off" /></div>
          <picture><source media="(max-width:760px)" srcSet={mirrorT} /><img src={mirrorW} alt="" /></picture></div></div>
        <div className="found"><p className="found__n" aria-live="polite">{found.length ? `${found.length} ${found.length > 1 ? 'keys' : 'key'} behind you` : 'All clear'}</p>
          <ul>{found.map((f, i) => <li key={i + f.n}><DecryptedText key={f.s} text={f.s} animateOn="view" sequential speed={35} characters="ABCDEFabcdef0123456789" /><span>{f.n}, line {f.l}</span></li>)}</ul></div>
      </div>
    </section>
  )
}

const WONT = [['Keep your raw key', 'The history file holds a masked form and a fingerprint.'], ['Phone home', 'The app listens on 127.0.0.1. Opening it to a network is your choice.'], ['Revoke behind your back', 'The app shows you the steps. You press the button.'], ['Pretend a key is safe', 'Rotated means you said so. It cannot check the provider for you.']]
function Wont() {
  const wrap = useRef<HTMLElement>(null)
  useEffect(() => {
    if (still) return
    const ctx = gsap.context(() => {
      gsap.utils.toArray<HTMLElement>('.bar').forEach(li => {
        gsap.timeline({ defaults: { ease: 'none' }, scrollTrigger: { trigger: li, start: 'top 100%', end: 'top 42%', scrub: .5 } })
          .fromTo(li.querySelector('.bar__f'), { xPercent: 100 }, { xPercent: 0, duration: .6 }).fromTo(li.querySelector('b'), { backgroundSize: '0% 100%' }, { backgroundSize: '100% 100%', duration: .4 })
      })
      const sk = gsap.quickTo('.bars', 'skewX', { duration: .5, ease: 'power3' })
      ScrollTrigger.create({ trigger: wrap.current, start: 'top bottom', end: 'bottom top', onUpdate: s => sk(clamp(-9, 9, s.getVelocity() / 320)) }); ScrollTrigger.addEventListener('scrollEnd', () => sk(0))
      gsap.fromTo('.wont .orb', { yPercent: 30 }, { yPercent: -40, ease: 'none', scrollTrigger: { trigger: wrap.current, start: 'top bottom', end: 'bottom top', scrub: true } })
    }, wrap); return () => ctx.revert()
  }, [])
  return (
    <section className="wont" ref={wrap}><i className="orb orb--a" /><i className="orb orb--b" /><h2 className="wrap">Things it<br />won’t do.</h2>
      <ul className="bars">{WONT.map(([a, b], i) => <li key={a} className="bar" style={{ '--i': i } as React.CSSProperties}><div className="bar__f"><div className="bar__t"><span>{a}</span><i aria-hidden="true"><b>{a}</b></i></div><p>{b}</p></div></li>)}</ul></section>
  )
}

function End() {
  const [ok, set] = useState(''), wrap = useRef<HTMLElement>(null), cmd = useRef<HTMLElement>(null), cv = useRef<HTMLCanvasElement>(null)
  const copy = async () => {
    try { await navigator.clipboard.writeText(INSTALL); set('Copied') }
    catch { const r = document.createRange(); r.selectNodeContents(cmd.current!); const s = getSelection()!; s.removeAllRanges(); s.addRange(r); set('Selected') }
    setTimeout(() => set(''), 1600)
  }
  useEffect(() => {
    const s = createStudio(cv.current!, still); if (s) { s.st.a = s.st.b = 5; s.st.sway = .45 }
    if (still) return () => s?.dispose()
    const ctx = gsap.context(() => {
      if (s) gsap.fromTo(s.st, { gap: .95 }, { gap: 0, ease: 'none', scrollTrigger: { trigger: cv.current, start: 'top 90%', end: 'center 52%', scrub: .4, onUpdate: x => { s.st.vel = clamp(-1, 1, x.getVelocity() / 3500) } } })
      gsap.from('.word svg', { yPercent: 60, ease: 'none', scrollTrigger: { trigger: '.word', start: 'top bottom', end: 'bottom bottom', scrub: .4 } })
    }, wrap)
    const mv = (e: PointerEvent) => { if (s) { s.st.mx = e.clientX / innerWidth - .5; s.st.my = e.clientY / innerHeight - .5 } }
    addEventListener('pointermove', mv); return () => { ctx.revert(); removeEventListener('pointermove', mv); s?.dispose() }
  }, [])
  return (
    <footer className="end" id="install" ref={wrap}><Drip color="var(--6)" len={.55} />
      <div className="wrap end__g"><div><h2>Change<br />the locks.</h2>
        <code className="cmd" ref={cmd}>{INSTALL}</code>
        <div className="acts"><Magnet padding={60} magnetStrength={4} disabled={still}><HoverButton onClick={copy} icon={<Icon name="copy" />}><span aria-live="polite">{ok || 'Copy install command'}</span></HoverButton></Magnet><a href={REPO}>Read the code on GitHub</a></div>
        <p className="end__s">Then run <code>ghostcred app --path ~/code</code>. Linux and macOS first. MIT license.</p></div>
        <canvas ref={cv} role="img" aria-label="The GhostCred logo in chrome, its two halves locking together" /></div>
      <div className="word"><Wordmark /></div></footer>
  )
}

export default function App() {
  useEffect(() => {
    document.fonts.ready.then(() => ScrollTrigger.refresh())
    if (still) return
    const l = new Lenis({ lerp: .1, anchors: true }); l.on('scroll', ScrollTrigger.update)
    const tick = (t: number) => l.raf(t * 1000); gsap.ticker.add(tick); gsap.ticker.lagSmoothing(0)
    return () => { gsap.ticker.remove(tick); l.destroy() }
  }, [])
  return <><header className="nav"><a href="#top" className="logo" aria-label="GhostCred, back to top"><Wordmark /></a><a href="#install" className="nav__c">Install</a></header><main><Hero /><Gallery /><Leak /><Bands /><Tools /><Mirror /><Wont /></main><End /></>
}
