// One drop of chrome that morphs between shapes. Shares its look with the hero key.
const FS = `#version 300 es
precision highp float;
uniform vec2 R;uniform float T,Y,X,N,G;uniform int A,B;out vec4 o;
const vec3 c1=vec3(.888,.584,.552),c2=vec3(.806,.352,.392),c3=vec3(.533,.020,.026),c4=vec3(.147,.012,.050),c5=vec3(.069,.010,.054),c6=vec3(.023,.0044,.027);
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
float smin(float a,float b,float k){float h=max(k-abs(a-b),0.)/k;return min(a,b)-h*h*k*.25;}
float bx(vec2 p,vec2 b){vec2 d=abs(p)-b;return length(max(d,0.))+min(max(d.x,d.y),0.);}
float ex(float d,float z,float h,float r){vec2 w=vec2(d,abs(z)-h)+r;return min(max(w.x,w.y),0.)+length(max(w,0.))-r;}
float cp(vec3 p,vec3 a,vec3 b,float r){vec3 q=p-a,c=b-a;return length(q-c*clamp(dot(q,c)/dot(c,c),0.,1.))-r;}
float tr(vec3 p,float a,float r){return length(vec2(length(p.xy)-a,p.z))-r;}
float ky(vec3 p){vec2 q=p.xy;float d=abs(length(q-vec2(0.,.8))-.44)-.165;d=smin(d,bx(q-vec2(0.,-.48),vec2(.14,.86)),.1);
 d=smin(d,bx(q-vec2(.28,-1.14),vec2(.2,.075)),.03);d=smin(d,bx(q-vec2(.21,-.90),vec2(.13,.075)),.03);d=smin(d,bx(q-vec2(.26,-.66),vec2(.18,.075)),.03);return ex(d,p.z,.13,.05);}
float o0(vec3 p){p.xy=rot(-.75)*p.xy;p.y-=.42;float d=tr(p,.74,.15);d=smin(d,cp(p,vec3(0.,-.85,0.),vec3(0.,-1.10,0.),.10),.14);return smin(d,cp(p,vec3(0.,-1.20,0.),vec3(0.,-1.85,0.),.19),.08);}
float o1(vec3 p){p.y-=.05;vec3 a=vec3(0.,.78,0.),b=vec3(-1.02,-.35,.15),c=vec3(.08,-.98,-.15),e=vec3(1.0,-.28,.12);float d=length(p-a)-.46;d=min(d,length(p-b)-.34);d=min(d,length(p-c)-.38);d=min(d,length(p-e)-.30);
 float t=min(cp(p,a,b,.085),min(cp(p,a,c,.085),cp(p,a,e,.085)));return smin(d,t,.34);}
float o2(vec3 p){p.xy=rot(-.62)*p.xy;p*=.95;vec3 u=p-vec3(-.12,.13,0.),l=p-vec3(.14,-.16,0.);u.xy=rot(.16)*u.xy;l.xy=rot(-.14)*l.xy;float j=.09*abs(fract(p.x*4.6)-.5)*2.;
 return min(max(ky(u),-(u.y+.10-j)),max(ky(l),l.y+.14-j))/.95;}
float o3(vec3 p){p.y+=.18;float r=length(p.xy);float d=ex(r-1.0,p.z,.20,.09);d=max(d,-ex(r-.80,p.z-.24,.10,.03));
 float a=T*.9;vec2 q=rot(a)*p.xy;float h=ex(bx(q-vec2(0.,.27),vec2(.045,.33)),p.z-.16,.045,.02);vec2 q2=rot(-1.1)*p.xy;h=min(h,ex(bx(q2-vec2(0.,.18),vec2(.05,.22)),p.z-.16,.045,.02));h=min(h,length(p-vec3(0.,0.,.18))-.10);
 for(int i=0;i<4;i++){vec2 t=rot(float(i)*1.5708)*p.xy;h=min(h,ex(bx(t-vec2(0.,.66),vec2(.03,.075)),p.z-.15,.03,.01));}
 d=min(d,h);d=smin(d,ex(bx(p.xy-vec2(0.,1.10),vec2(.13,.13)),p.z,.13,.04),.05);d=min(d,ex(bx(p.xy-vec2(0.,1.30),vec2(.22,.09)),p.z,.18,.05));vec3 s=p;s.xy=rot(.72)*s.xy;return smin(d,ex(bx(s.xy-vec2(0.,1.10),vec2(.10,.12)),p.z,.10,.04),.05);}
float o4(vec3 p){p.x-=.12;p.y-=.05;float d=cp(p,vec3(.45,.95,0.),vec3(.45,-.45,0.),.13);vec3 q=p-vec3(-.15,-.45,0.);float ar=q.y<0.?tr(q,.6,.13):1e3;d=min(d,ar);d=min(d,cp(p,vec3(-.75,-.45,0.),vec3(-.75,-.30,0.),.13));
 float k=clamp((p.y+.30)/.62,0.,1.);d=smin(d,(length((p-vec3(-.75,clamp(p.y,-.30,.32),0.)))-mix(.15,.02,k))*.8,.03);d=smin(d,cp(p,vec3(-.72,.10,0.),vec3(-.36,-.16,0.),.062),.09);return smin(d,tr(p-vec3(.45,1.17,0.),.19,.085),.05);}
float low(vec2 p){float d=bx(p-vec2(-1.35,-1.71),vec2(1.35,1.5));d=min(d,bx(p-vec2(-.4055,-1.346),vec2(.2125,1.5)));d=min(d,bx(p-vec2(.05,-1.654),vec2(.55,1.5)));return min(d,bx(p-vec2(1.432,-1.191),vec2(1.2,1.5)));}
vec2 o5(vec3 p){vec3 u=p-vec3(-G*.55,G,0.),l=p+vec3(-G*.55,G,0.);float a=ex(max(length(u.xy)-1.12,-low(u.xy)+.085),u.z,.20,.05),b=ex(max(length(l.xy)-1.12,low(l.xy)+.085),l.z,.20,.05);return a<b?vec2(a,0.):vec2(b,1.);}
float ob(int i,vec3 p){if(i==0)return o0(p);if(i==1)return o1(p);if(i==2)return o2(p);if(i==3)return o3(p);if(i==4)return o4(p);return o5(p).x;}
float map(vec3 p){p.yz=rot(X)*p.yz;p.xz=rot(Y)*p.xz;float a=ob(A,p);if(N<.002)return a;float w=4.*N*(1.-N);
 float d=mix(a,ob(B,p),N);d=mix(d,length(p*vec3(1.,1.15,1.))-.92,w*.62);return d+sin(p.x*4.+T*2.)*sin(p.y*5.-T*1.6)*sin(p.z*4.+T)*.07*w;}
vec3 nor(vec3 p){vec2 e=vec2(.0016,-.0016);return normalize(e.xyy*map(p+e.xyy)+e.yyx*map(p+e.yyx)+e.yxy*map(p+e.yxy)+e.xxx*map(p+e.xxx));}
vec3 grad(float y){y=max(y,0.);vec3 c=mix(c1,c2,smoothstep(0.,.07,y));c=mix(c,c3,smoothstep(.05,.20,y));c=mix(c,c4,smoothstep(.17,.36,y));return mix(c,c5,smoothstep(.34,.62,y));}
vec3 env(vec3 r){vec3 c=r.y>0.?grad(r.y*.75):mix(c4,c2*.8,smoothstep(-.7,0.,r.y));vec3 st=mix(c6,c1*1.05,smoothstep(-.45,.75,r.y+r.x*.6));c=mix(c,st,smoothstep(.2,.8,r.z)*.9);
 c+=vec3(1.9,1.7,1.65)*smoothstep(.07,0.,abs(r.x-.55+r.y*.2)-.12)*smoothstep(-.35,0.,r.y);c+=vec3(1.2,.85,.8)*smoothstep(.05,0.,abs(r.x+.72)-.06)*smoothstep(-.5,0.,r.y);return c;}
void main(){vec2 uv=(gl_FragCoord.xy-.5*R)/min(R.x,R.y);vec3 ro=vec3(0.,0.,6.),rd=normalize(vec3(uv,-1.62));float t=3.6,m=1.,d;bool hit=false;vec3 p;
 for(int i=0;i<90;i++){p=ro+rd*t;d=map(p);if(d<.0014){hit=true;break;}m=min(m,d/t);t+=d*.82;if(t>8.4)break;}
 float px=1./(1.62*min(R.x,R.y)),a=hit?1.:1.-smoothstep(0.,px*1.6,m);if(a<=0.){o=vec4(0.);return;}
 vec3 c=c5;if(hit){vec3 n=nor(p),r=reflect(rd,n);float ao=clamp(map(p+n*.18)/.18,0.,1.),oc=smoothstep(0.,.25,map(p+r*.35));c=env(r);
  if(A==5){vec3 q=p;q.yz=rot(X)*q.yz;q.xz=rot(Y)*q.xz;if(o5(q).y>.5)c=dot(c,vec3(.4,.35,.25))*vec3(3.7,.17,.21)+c*.12;else c=c*1.25+vec3(.07,.045,.045);}
  c=mix(c6,c,.35+.65*oc)*mix(.5,1.,ao);}
 o=vec4(pow(clamp(c,0.,1.),vec3(1./2.2))*a,a);}`

export function createStudio(cv: HTMLCanvasElement, still: boolean) {
  const gl = cv.getContext('webgl2', { antialias: false, alpha: true, premultipliedAlpha: true, preserveDrawingBuffer: !!(window as any).__shot })
  if (!gl) return null
  const mk = (t: number, s: string) => { const h = gl.createShader(t)!; gl.shaderSource(h, s); gl.compileShader(h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(h)); return h }
  const P = gl.createProgram()!
  gl.attachShader(P, mk(gl.VERTEX_SHADER, '#version 300 es\nvoid main(){vec2 p=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);gl_Position=vec4(p,0,1);}'))
  gl.attachShader(P, mk(gl.FRAGMENT_SHADER, FS)); gl.linkProgram(P); if (!gl.getProgramParameter(P, gl.LINK_STATUS)) return null
  gl.useProgram(P)
  const U: Record<string, WebGLUniformLocation | null> = {}
  for (const n of 'R T Y X N G A B'.split(' ')) U[n] = gl.getUniformLocation(P, n)
  const st = { a: 0, b: 0, n: 0, gap: 0, vel: 0, mx: 0, my: 0, sway: .5 }
  let q = 1, vel = 0, mx = 0, my = 0, time = 1.2, last = 0, ema = 16, run = false, dead = false, seen = false, raf = 0
  const size = () => { const w = cv.clientWidth, h = cv.clientHeight, d = Math.min(devicePixelRatio || 1, 2), f = Math.min(1, Math.sqrt(8e5 / Math.max(1, w * h * d * d))) * q * d; cv.width = Math.max(2, w * f | 0); cv.height = Math.max(2, h * f | 0) }
  const draw = () => {
    gl.viewport(0, 0, cv.width, cv.height); gl.uniform2f(U.R, cv.width, cv.height); gl.uniform1f(U.T, time)
    gl.uniform1f(U.Y, (still ? -.45 : Math.sin(time * .6) * st.sway - .15) + mx * .7 + vel * 1.4); gl.uniform1f(U.X, .12 + (still ? 0 : Math.sin(time * .43) * .10) + my * .4)
    gl.uniform1f(U.N, st.n); gl.uniform1f(U.G, st.gap); gl.uniform1i(U.A, st.a); gl.uniform1i(U.B, st.b); gl.drawArrays(gl.TRIANGLES, 0, 3)
  }
  const frame = (now: number) => {
    if (dead) return; if (!seen || document.hidden) { run = false; return }
    const dt = Math.min(60, now - last || 16); last = now; ema += (dt - ema) * .06; if (ema > 30 && q > .4) { q -= .12; ema = 18; size() }
    mx += (st.mx - mx) * .06; my += (st.my - my) * .06; vel += (st.vel - vel) * .1; st.vel *= .92; if (!still) time += dt / 1000
    draw(); raf = requestAnimationFrame(frame)
  }
  const wake = () => { if (seen && !run && !dead && !(window as any).__shot) { run = true; last = performance.now(); raf = requestAnimationFrame(frame) } }
  const io = new IntersectionObserver(e => { seen = e[e.length - 1].isIntersecting; wake() }, { rootMargin: '10%' }); io.observe(cv)
  const ro = new ResizeObserver(() => { size(); draw() }); ro.observe(cv); size(); draw()
  document.addEventListener('visibilitychange', wake)
  ;((window as any).__studio ??= []).push(draw)
  return { st, dispose() { dead = true; cancelAnimationFrame(raf); io.disconnect(); ro.disconnect(); document.removeEventListener('visibilitychange', wake); gl.deleteProgram(P) } }
}
