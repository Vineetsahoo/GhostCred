// Original GhostCred scene: a chrome key over a berry sunset, seen through a keyhole.
// One full-screen fragment shader, no model files.
const FS = `#version 300 es
precision highp float;
uniform vec2 R,C,H;uniform float T,S,A,W,Y,Z,O,F,Q,HR;uniform float K[5];out vec4 o;
const vec3 c1=vec3(.888,.584,.552),c2=vec3(.806,.352,.392),c3=vec3(.533,.020,.026),c4=vec3(.147,.012,.050),c5=vec3(.069,.010,.054),c6=vec3(.023,.0044,.027);
const float PY=-1.55;
float h2(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float n2(vec2 x){vec2 i=floor(x),f=fract(x);f=f*f*(3.-2.*f);return mix(mix(h2(i),h2(i+vec2(1,0)),f.x),mix(h2(i+vec2(0,1)),h2(i+vec2(1,1)),f.x),f.y);}
float fb(vec2 p){float a=.5,s=0.;for(int i=0;i<5;i++){s+=a*n2(p);p=mat2(1.6,1.2,-1.2,1.6)*p+3.1;a*=.5;}return s;}
float smin(float a,float b,float k){float h=max(k-abs(a-b),0.)/k;return min(a,b)-h*h*k*.25;}
float bx(vec2 p,vec2 b){vec2 d=abs(p)-b;return length(max(d,0.))+min(max(d.x,d.y),0.);}
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
float key(vec3 p){
 p.y+=S;float near=smoothstep(1.,0.,p.y-S-PY)*W;
 p.x+=sin(p.y*5.+T*2.)*.035*near;p.xz=rot(Y)*p.xz;p.yz=rot(.08*(1.-W))*p.yz;
 vec2 q=p.xy;float s=.03+near*.12;
 float d=abs(length(q-vec2(0.,1.))-.44)-.165;
 d=smin(d,bx(q-vec2(0.,-.28),vec2(.13,.86)),.1);
 for(int i=0;i<5;i++){float y=-1.03+float(i)*.205;d=smin(d,bx(q-vec2(.1+K[i]*.5,y),vec2(K[i]*.5+.03,.072)),s);}
 float g=bx(q-vec2(-.03,-.3),vec2(.022,.78)),e=abs(p.z)-.1+.045*smoothstep(.03,-.02,g);
 vec2 w=vec2(d,e)+.045;return min(max(w.x,w.y),0.)+length(max(w,0.))-.045;}
float map(vec3 p){
 float k=max(key(p),PY-.12-p.y);if(A<.004)return k;
 float r=length(p.xz),th=atan(p.z,p.x),ra=1.25*sqrt(A)*(1.+.09*sin(th*3.+1.)+.05*sin(th*5.+T*.6)),h=.13*smoothstep(0.,.25,A);
 float y=p.y-PY+.02-.022*W*sin(r*11.-T*5.)*exp(-r*1.2);
 float d=smin(k,(length(vec2(max(r-ra+h,0.),y))-h)*.85,.06+.34*W);
 float ph=fract(T*.55),dy=-1.15-S-ph*ph*1.1;
 if(W>.02&&dy>PY)d=smin(d,length((p-vec3(0.,dy,0.))*vec3(1.,.8,1.))-.075*W,.14);
 return d;}
vec3 nor(vec3 p){vec2 e=vec2(.0016,-.0016);return normalize(e.xyy*map(p+e.xyy)+e.yyx*map(p+e.yyx)+e.yxy*map(p+e.yxy)+e.xxx*map(p+e.xxx));}
vec3 grad(float y){y=max(y,0.);vec3 c=mix(c1,c2,smoothstep(0.,.07,y));c=mix(c,c3,smoothstep(.05,.20,y));c=mix(c,c4,smoothstep(.17,.36,y));return mix(c,c5,smoothstep(.34,.62,y));}
vec3 sky(vec3 d){
 vec3 c=grad(d.y);vec2 s=vec2(d.x/max(.3,-d.z),d.y);
 float sd=length(s-vec2(-.17,.075));c=mix(c,vec3(1.,.80,.72),smoothstep(.066,.063,sd));c+=c2*.5*exp(-sd*9.);
 vec2 q=s*vec2(3.0,4.2)+vec2(T*.018,0.);float b=fb(q+fb(q*1.7)*.75);
 float shape=.74-.46*exp(-pow((s.x-.40-(.2-s.y)*.9)*3.6,2.)-pow((s.y-.17)*6.5,2.))-.40*exp(-pow((s.x+.52)*3.4,2.)-pow((s.y-.20)*10.,2.));
 float m=smoothstep(shape,shape+.07,b);
 float lit=clamp(.5+(b-fb(q+vec2(.22,-.30)+fb(q*1.7)*.75))*3.2,0.,1.);
 vec3 cl=mix(mix(c5,c3,.35),c2,smoothstep(.1,.6,lit));cl=mix(cl,c1*1.12,smoothstep(.55,1.,lit));
 return mix(c,cl,m*smoothstep(.02,.07,s.y)*.97);}
vec3 env(vec3 r){
 vec3 c=r.y>0.?grad(r.y*.75):mix(c4,c2*.8,smoothstep(-.7,0.,r.y));
 vec3 st=mix(c6,c1*1.05,smoothstep(-.45,.75,r.y+r.x*.6));c=mix(c,st,smoothstep(.2,.8,r.z)*.9);
 c+=vec3(1.7,1.5,1.45)*smoothstep(.07,0.,abs(r.x-.55+r.y*.2)-.12)*smoothstep(-.35,0.,r.y);
 c+=vec3(1.1,.75,.7)*smoothstep(.05,0.,abs(r.x+.72)-.06)*smoothstep(-.5,0.,r.y);return c;}
vec3 shade(vec3 p,vec3 rd){vec3 n=nor(p),r=reflect(rd,n);float ao=clamp(map(p+n*.18)/.18,0.,1.),oc=smoothstep(0.,.25,map(p+r*.35));
 return mix(c6,env(r),.35+.65*oc)*mix(.5,1.,ao);}
void main(){
 vec2 u0=(gl_FragCoord.xy-.5*R)/R.y;
 vec2 k=(u0-H)/O;float cr=length(k)-HR,sk=max(abs(k.x)-HR*(.40+max(-k.y/HR-.6,0.)*.30),k.y+HR*.5);
 float hole=min(cr,sk)*O,px=1.5/R.y;
 if(hole>.03&&F<.001){float g=h2(floor(gl_FragCoord.xy));vec3 w=c6*(.55+.5*fb(u0*vec2(5.,2.5)))+c4*.9*exp(-hole*7.);
  o=vec4(pow(w,vec3(1./2.2))+(g-.5)*.018,1.);return;}
 vec2 uv=(u0-C)*Z;uv.x+=Q*uv.y*.05;
 vec3 ro=vec3(0.,.55,6.),f=normalize(vec3(0.,-.10,0.)-ro),x=normalize(cross(f,vec3(0,1,0))),u=cross(x,f),rd=normalize(f*1.75+uv.x*x+uv.y*u);
 vec3 c,p;float t=3.8,d;bool hit=false;
 vec3 oc=ro-vec3(0.,-.1,0.);float bb=dot(oc,rd),dd=dot(oc,oc)-bb*bb;
 if(dd<3.9)for(int i=0;i<80;i++){p=ro+rd*t;d=map(p);if(d<.0014){hit=true;break;}t+=d*.86;if(t>8.6)break;}
 float FY=PY-.14;
 if(hit)c=shade(p,rd);
 else if(rd.y<-.0015){
  float tf=(FY-ro.y)/rd.y;p=ro+rd*tf;float far=exp(-tf*.035);
  vec2 q=p.xz*vec2(1.4,3.6);float w1=n2(q+T*.5),w2=n2(q*2.7-T*.7);
  vec3 n=normalize(vec3((w1-.5)*.10*far,1.,(w2-.5)*.26*far));vec3 r=reflect(rd,n);r.y=abs(r.y);
  c=mix(c5,grad(r.y*.95),.86);
  float gl=exp(-pow((p.x/(abs(p.z-6.)+.5)+.17)*9.,2.))*smoothstep(.56,.8,w2*.6+w1*.5);c+=c1*gl*.9;
  if(length(p.xz)<3.4){float q2=.04;vec3 pr;for(int i=0;i<26;i++){pr=p+r*q2;d=map(pr);if(d<.01){c=mix(c,env(reflect(r,nor(pr)))*.55,.75);break;}q2+=max(d,.03);if(q2>4.5)break;}
   c*=mix(.45,1.,clamp(map(p+vec3(0,.05,0))/.35,0.,1.));}
  c=mix(grad(0.),c,smoothstep(0.,.05,-rd.y));
 }else c=sky(rd);
 c=pow(clamp(c,0.,1.),vec3(1./2.2));
 float rim=smoothstep(.03,0.,hole);c=mix(pow(c6*.6+c4*.9,vec3(1./2.2)),c,smoothstep(px,-px,hole));c*=mix(1.,.72,smoothstep(-.05*O,0.,hole)*step(O,20.));
 vec2 fc=C+vec2(0.,.27)/Z;float fl=length(u0-fc)-F*1.6;c=mix(c,vec3(.757,.153,.176),step(.0005,F)*smoothstep(px,-px,fl));
 c+=(h2(gl_FragCoord.xy+fract(T))-.5)*.014;o=vec4(c,1.);
}`
const ss = (a: number, b: number, x: number) => { x = Math.min(1, Math.max(0, (x - a) / (b - a))); return x * x * (3 - 2 * x) }
const teeth = (s: string, o: number) => Array.from({ length: 5 }, (_, i) => { let h = 2166136261 + o; for (let j = i; j < Math.max(s.length, 5); j += 5) h = Math.imul(h ^ (s.charCodeAt(j) || 7), 16777619); return .1 + ((h >>> 0) % 1000) / 1000 * .32 })

export function createScene(cv: HTMLCanvasElement, box: HTMLElement, still: boolean) {
  const gl = cv.getContext('webgl2', { antialias: false, alpha: false, powerPreference: 'high-performance', preserveDrawingBuffer: !!(window as any).__shot })
  if (!gl) return null
  const mk = (t: number, s: string) => { const h = gl.createShader(t)!; gl.shaderSource(h, s); gl.compileShader(h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(h)); return h }
  const P = gl.createProgram()!
  gl.attachShader(P, mk(gl.VERTEX_SHADER, '#version 300 es\nvoid main(){vec2 p=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);gl_Position=vec4(p,0,1);}'))
  gl.attachShader(P, mk(gl.FRAGMENT_SHADER, FS)); gl.linkProgram(P)
  if (!gl.getProgramParameter(P, gl.LINK_STATUS)) return null
  gl.useProgram(P)
  const U: Record<string, WebGLUniformLocation | null> = {}
  for (const n of 'R C H T S A W Y Z O F Q HR K'.split(' ')) U[n] = gl.getUniformLocation(P, n)
  const st = { p: 0, vel: 0, mx: 0, word: 'sk-proj-4Hn2xKq8' }
  let tA = teeth(st.word, 0), tB = teeth(st.word, 99), cA = [...tA], cB = [...tB]
  let q = 1, sp = 0, mx = 0, vel = 0, time = 1, last = 0, ema = 16, run = false, dead = false, raf = 0
  const size = () => { const w = cv.clientWidth, h = cv.clientHeight, d = Math.min(devicePixelRatio || 1, 2), f = Math.min(1, Math.sqrt(1.15e6 / (w * h * d * d))) * q * d; cv.width = Math.max(2, w * f | 0); cv.height = Math.max(2, h * f | 0); gl.viewport(0, 0, cv.width, cv.height) }
  const draw = (p: number) => {
    const asp = cv.clientWidth / cv.clientHeight, wide = asp > 1.05, open = ss(.03, .22, p)
    const base = wide ? 1.25 : Math.max(1.7, .92 / asp), hr = wide ? .27 : Math.min(.24, asp * .42), hy = wide ? .15 : .17
    gl.uniform2f(U.R, cv.width, cv.height); gl.uniform2f(U.H, 0, hy); gl.uniform1f(U.HR, hr)
    gl.uniform2f(U.C, wide ? asp * .19 * open : 0, (wide ? -.02 : .12) + (1 - open) * (wide ? .035 : -.02))
    gl.uniform1f(U.O, Math.exp(open * 3.6)); gl.uniform1f(U.T, time)
    gl.uniform1f(U.S, ss(.36, .60, p) * (1 - ss(.65, .84, p)) * 3.35 - .12)
    gl.uniform1f(U.A, ss(.34, .60, p) * (1 - ss(.64, .87, p))); gl.uniform1f(U.W, ss(.33, .42, p) * (1 - ss(.80, .88, p)))
    gl.uniform1f(U.Y, (still ? -.4 : Math.sin(time * .55) * .42 - .2) + mx * .5 + vel * .9 + open * Math.PI * 2)
    gl.uniform1f(U.Z, base * (1 + (1 - open) * (wide ? .42 : .32))); gl.uniform1f(U.Q, vel); gl.uniform1f(U.F, ss(.91, .995, p) ** 1.5)
    gl.uniform1fv(U.K, p > .62 ? cB : cA); gl.drawArrays(gl.TRIANGLES, 0, 3)
  }
  const frame = (now: number) => {
    if (dead) return
    const r = box.getBoundingClientRect(); if (r.bottom < 0 || document.hidden) { run = false; return }
    const dt = Math.min(60, now - last || 16); last = now
    ema += (dt - ema) * .06; if (ema > 30 && q > .4) { q -= .12; ema = 18; size() }
    sp += (st.p - sp) * Math.min(1, dt * .010); mx += (st.mx - mx) * .06; vel += (st.vel - vel) * .1; st.vel *= .92; if (!still) time += dt / 1000
    for (let i = 0; i < 5; i++) { cA[i] += (tA[i] - cA[i]) * .14; cB[i] += (tB[i] - cB[i]) * .14 }
    draw(still ? st.p : sp); raf = requestAnimationFrame(frame)
  }
  const wake = () => { if (!run && !(window as any).__shot) { run = true; last = performance.now(); raf = requestAnimationFrame(frame) } }
  size(); const ro = new ResizeObserver(() => { size(); draw(st.p) }); ro.observe(cv); draw(0); wake()
  addEventListener('scroll', wake, { passive: true }); document.addEventListener('visibilitychange', wake)
  ;(window as any).__draw = (p: number, t: number, s: number) => { time = t; cv.width = cv.clientWidth * s; cv.height = cv.clientHeight * s; gl.viewport(0, 0, cv.width, cv.height); draw(p); gl.finish() }
  return { st, cut(s: string) { tA = teeth(s, 0); tB = teeth(s, 99); wake() }, dispose() { dead = true; cancelAnimationFrame(raf); ro.disconnect(); removeEventListener('scroll', wake); document.removeEventListener('visibilitychange', wake); gl.deleteProgram(P) } }
}
