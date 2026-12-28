// The leak: a corridor whose walls are set in type. Each place the key has been is a stretch of wall.
// The corridor changes shape, bends and rolls with depth, so each ray is stepped to the wall and then textured.
export const STOPS = ['Config file', 'Git history', 'Docker image', 'CI log', 'Test output']
const ROWS = ['ONE LEAK TRAVELS', ...STOPS.map(s => s.toUpperCase()), 'SAME KEY']
const END = 30
const FS = `#version 300 es
precision highp float;precision highp sampler2DArray;
uniform vec2 R,M;uniform float T,Z,V,KZ,KT,AX,FL;uniform sampler2DArray TX;out vec4 o;
const vec3 c1=vec3(.888,.584,.552),c2=vec3(.806,.352,.392),c3=vec3(.533,.020,.026),c4=vec3(.147,.012,.050),c5=vec3(.069,.010,.054),c6=vec3(.023,.0044,.027),red=vec3(.76,.022,.034);
const float END=${END.toFixed(1)},D=.62;
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
float h2(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float n2(vec2 x){vec2 i=floor(x),f=fract(x);f=f*f*(3.-2.*f);return mix(mix(h2(i),h2(i+vec2(1,0)),f.x),mix(h2(i+vec2(0,1)),h2(i+vec2(1,1)),f.x),f.y);}
float smin(float a,float b,float k){float h=max(k-abs(a-b),0.)/k;return min(a,b)-h*h*k*.25;}
float bx(vec2 p,vec2 b){vec2 d=abs(p)-b;return length(max(d,0.))+min(max(d.x,d.y),0.);}
// corridor shape by depth: square, square, round, round, diamond, square
float pw(float z){float a=mix(14.,2.,smoothstep(9.,12.5,z));a=mix(a,1.12,smoothstep(18.,21.,z));return mix(a,14.,smoothstep(24.,26.5,z));}
float rl(float z){return -.42*smoothstep(3.,8.,z)+.42*smoothstep(8.,13.,z)+.55*sin((z-13.)*.42)*smoothstep(13.,16.,z)*smoothstep(23.,19.,z);}
vec2 bend(float z){float a=smoothstep(1.5,6.,z)*smoothstep(END-3.,END-10.,z);return a*vec2(1.15*sin(z*.34),.62*sin(z*.27+1.1));}
float nrm(vec2 q,float z){q=rot(rl(z))*q;float p=pw(z);vec2 a=abs(q)+1e-5;float m=max(a.x,a.y);a/=m;return m*pow(pow(a.x,p)+pow(a.y,p),1./p)*mix(1.,.74,smoothstep(2.,1.12,p));}
float key(vec3 p){vec2 q=p.xy;float d=abs(length(q-vec2(0.,.8))-.44)-.165;d=smin(d,bx(q-vec2(0.,-.48),vec2(.14,.86)),.1);
 d=smin(d,bx(q-vec2(.28,-1.14),vec2(.2,.075)),.03);d=smin(d,bx(q-vec2(.21,-.90),vec2(.13,.075)),.03);d=smin(d,bx(q-vec2(.26,-.66),vec2(.18,.075)),.03);
 vec2 w=vec2(d,abs(p.z)-.13)+.05;return min(max(w.x,w.y),0.)+length(max(w,0.))-.05;}
vec3 kn(vec3 p){vec2 e=vec2(.002,-.002);return normalize(e.xyy*key(p+e.xyy)+e.yyx*key(p+e.yyx)+e.yxy*key(p+e.yxy)+e.xxx*key(p+e.xxx));}
vec3 env(vec3 r){vec3 c=r.y>0.?mix(c2,c4,smoothstep(0.,.45,r.y)):mix(c4,c2*.8,smoothstep(-.7,0.,r.y));vec3 st=mix(c6,c1*1.05,smoothstep(-.45,.75,r.y+r.x*.6));c=mix(c,st,smoothstep(.2,.8,r.z)*.92);
 c+=vec3(2.1,1.9,1.85)*smoothstep(.07,0.,abs(r.x-.55+r.y*.2)-.12)*smoothstep(-.35,0.,r.y);c+=vec3(1.3,.95,.9)*smoothstep(.05,0.,abs(r.x+.72)-.06)*smoothstep(-.5,0.,r.y);return c;}
float hole(vec2 q){float d=length(q-vec2(0.,.17))-.25;float w=.085+max(.17-q.y,0.)*.24;return min(d,max(abs(q.x)-w,max(q.y-.17,-q.y-.52)));}
void main(){
 vec2 uv=(gl_FragCoord.xy-.5*R)/R.y;vec2 ds=uv*FL;vec2 slope=(bend(Z+1.4)-bend(Z))*.62+M*.12;
 vec2 dir=(ds+slope)/vec2(AX,1.);
 // step down the corridor until the wall, so bends hide what is behind them
 float z=.03,pz=z,sp=1.2/(max(abs(dir.x),abs(dir.y))+.52);bool wall=false;
 for(int i=0;i<44;i++){vec2 of=bend(Z+z)-bend(Z);float d=1.-nrm(dir*z-of,Z+z);if(d<.004){wall=true;break;}pz=z;z+=max(d*sp*.72,.010+z*.006);if(Z+z>END+.5)break;}
 if(wall)for(int i=0;i<9;i++){float m=(pz+z)*.5;if(nrm(dir*m-bend(Z+m)+bend(Z),Z+m)>1.)z=m;else pz=m;}
 float ez=END-Z;vec3 c;float glow;
 vec2 ec=bend(END)-bend(Z);vec2 eq=(dir*ez-ec);
 bool cap=z>ez&&ez>0.;
 if(!cap){
  float W=Z+z;vec2 of=bend(W)-bend(Z);vec2 q=rot(rl(W))*(dir*z-of);vec2 a=abs(q);bool hz=a.x>a.y;
  float sg=hz?sign(q.x):sign(q.y),ot=hz?q.y:q.x,mx=max(a.x,a.y),rt=clamp(ot/mx,-1.,1.);
  float rd=smoothstep(5.,2.2,pw(W));float s=mix(rt,atan(rt)/.7853982,rd);
  // clockwise reading, except the floor, which stays upright
  float u=hz?(sg>0.?-s:s):s;u=u*.5+.5;float ring=W/D,id=floor(ring),f=fract(ring);
  float vv=(!hz&&sg<0.)?1.-f:f; // 0 is the near edge
  float zone=clamp(floor((W-5.)/4.4),-1.,4.);float lay=zone+1.;if(mod(id,4.)==3.&&zone>=0.)lay=6.;
  float px=FL/R.y,ta=px*z*1000.,de=px*z*z/AX*420.;
  float blur=max(0.,1.05-z)*3.2+abs(V)*smoothstep(3.2,.3,z)*3.4;float lod=log2(max(ta,1.))+blur;
  float tx=0.,pad=.10;for(int i=0;i<5;i++){float v=vv+(float(i)-2.)*.2*clamp(de/256.+abs(V)*.10,0.,.8);v=(v-pad)/(1.-2.*pad);tx+=v<0.||v>1.?0.:textureLod(TX,vec3((u-.025)/.95,v,lay),lod).r*step(.025,u)*step(u,.975);}tx/=5.;
  // first stop: one huge word running the length of each wall
  if(zone==0.){float l=(W-5.)/4.4;float lu=(hz&&sg<0.)||(!hz&&sg>0.)?l:1.-l;float lv=hz?.5-rt*.5:(sg>0.?.5-rt*.5:.5+rt*.5);lv=(lv-.05)/.9;float lw=px*z*z/AX*233.,lo=log2(max(max(px*z*150.,lw*.22),1.))+blur;tx=0.;
   for(int i=0;i<5;i++){float a2=(lu+(float(i)-2.)*.2*clamp(lw/1024.+abs(V)*.03,0.,.3)-.02)/.96;tx+=a2<0.||a2>1.||lv<0.||lv>1.?0.:textureLod(TX,vec3(a2,lv,1.),lo).r;}tx/=5.;}
  else tx=mix(tx,.5,smoothstep(110.,330.,de));
  float hit=Z+KZ-W; // >0 once the key has gone past this stretch
  float lit=smoothstep(-.35,.25,hit),fl=exp(-abs(hit)*2.1);
  float st=n2(vec2(atan(q.y,q.x)*7.,W*.55))*.6+n2(vec2(atan(q.y,q.x)*19.,W*1.3+4.))*.4;
  glow=exp(-max(ez-z,0.)*.62)*smoothstep(26.,8.,ez);
  float I=mix(.20,.86,lit)*mix(.66,1.10,st);
  vec3 ink=mix(red*I,c1*1.05,clamp(fl*fl*1.05+glow*.9,0.,1.)),bg=c6*mix(.35,.8,st)+c4*.12*lit+red*.09*fl+c3*glow*.30;
  // the round stretch is printed in halftone, like an iris
  float H=smoothstep(10.5,13.,W)*smoothstep(24.5,21.,W);
  if(H>0.){float g=R.y/88.;vec2 hp=rot(.785)*gl_FragCoord.xy/g;float dt=length(fract(hp)-.5);float lum=clamp((st-.20)*1.5+fl*.7+glow*.6,0.,1.);float ds2=smoothstep(.12,-.12,dt-lum*.80);
   vec3 hb=mix(c6*.7,mix(red*.62,c1,fl*.6),ds2);bg=mix(bg,hb,H*.62*(1.-tx));ink=mix(ink,ink*mix(.35,1.1,smoothstep(.10,-.14,dt-.36-lum*.5)),H*.8);}
  // key shadow on the floor, stretched toward us
  if(!hz&&sg<0.){float bk=Z+KZ-W;float sh=smoothstep(.34,.02,abs(ot*AX)/(1.+max(bk,0.)*.28))*smoothstep(-.12,.25,bk)*exp(-max(bk,0.)*.5);ink*=1.-.86*sh;bg*=1.-.7*sh;}
  c=mix(bg,ink,tx);
  c*=mix(1.,smoothstep(.985,.93,abs(rt)),mix(.75,.0,rd));
  c*=smoothstep(.10,.55,z);
  float ahead=exp(-max(-hit,0.)*.24);c*=mix(ahead,1.,glow);
 }else{
  vec2 q=vec2(eq.x*AX,eq.y);float h=hole(q),rg=length(q-vec2(0.,.02));
  // the eye: a red ring round a keyhole full of light
  c=c6*.9;float px=FL/R.y*ez;float ey=max(abs(q.x)*.52+abs(q.y)-.86,-(abs(q.x)*.52+abs(q.y)-.66));
  c=mix(c,red*.95,smoothstep(px,-px,rg-.70));c=mix(c,c6,smoothstep(px,-px,abs(rg-.76)-.03));
  c+=c1*exp(-max(h,0.)*9.)*.34;c=mix(c,c1,smoothstep(px,-px,h));
 }
 // light spilling out of the door
 vec2 gq=vec2(eq.x*AX,eq.y);float fa=smoothstep(22.,3.,ez);c+=mix(c3,c1,.26)*fa*.60*exp(-max(hole(gq),0.)*(2.2+ez*.10));
 // chrome key
 if(KZ>.05&&Z+KZ<END+.6){
  vec2 kc=(bend(Z+KZ)-bend(Z)-slope*KZ/1.*0.);float sc=mix(.52,.27,KT);
  vec3 ro=vec3(0.),rd=normalize(vec3((ds+slope),1.));vec3 ce=vec3(kc.x*AX,kc.y+.02*sin(T*1.3)*(1.-KT)+.07*KT,KZ);
  float b=dot(ce,rd),dd=dot(ce,ce)-b*b;if(dd<2.6*sc*sc){
   mat2 A=rot(mix(T*.9+V*2.,0.,KT)),B=rot(mix(.55*sin(T*.7)+V*1.2,0.,KT)),C=rot(mix(.30*sin(T*.5),0.,KT));
   float t=(b-1.75*sc)/sc,m=1.;vec3 p;bool hit=false;for(int i=0;i<46;i++){p=(rd*t*sc-ce)/sc;p.xy=B*p.xy;p.yz=C*p.yz;p.xz=A*p.xz;p.y+=.1;float d=key(p);if(d<.002){hit=true;break;}m=min(m,d);t+=d*.92;if(t*sc>b+1.8*sc)break;}
   if(hit){vec3 n=kn(p);n.xz=n.xz*A;n.yz=n.yz*C;n.xy=n.xy*B;vec3 r=reflect(rd,n);vec3 k=env(vec3(r.xy,-r.z))*1.15;float rim=pow(1.-max(dot(n,-rd),0.),2.5);
    k+=c1*rim*(.25+fa*.8);k=mix(k,c5*.6,fa*.45*(1.-rim));c=k;}
   else{float e=smoothstep(.10,0.,m);c+=c3*e*.25;}
  }}
 float g=h2(gl_FragCoord.xy+fract(T)*61.);
 float ln=n2(vec2(gl_FragCoord.x*.9,gl_FragCoord.y*.012+3.))*n2(gl_FragCoord.xy*.01+9.);
 c=pow(clamp(c,0.,1.),vec3(1./2.2));float open=smoothstep(.9,.25,ez);
 c+=((g-.5)*.055+step(.86,ln)*.05)*(1.-open);c=mix(c,vec3(.949,.788,.769),open);
 o=vec4(c,1.);
}`
const ss = (a: number, b: number, x: number) => { x = Math.min(1, Math.max(0, (x - a) / (b - a))); return x * x * (3 - 2 * x) }

// Each phrase is stretched to fill its wall, the way poster lettering is.
function typeset(gl: WebGL2RenderingContext) {
  const W = 1024, H = 256, tx = gl.createTexture()!
  gl.bindTexture(gl.TEXTURE_2D_ARRAY, tx); gl.texStorage3D(gl.TEXTURE_2D_ARRAY, 9, gl.R8, W, H, ROWS.length)
  const c = document.createElement('canvas'); c.width = W; c.height = H
  const x = c.getContext('2d', { willReadFrequently: true })!
  ROWS.forEach((t, i) => {
    x.setTransform(1, 0, 0, 1, 0, 0); x.fillStyle = '#000'; x.fillRect(0, 0, W, H); x.fillStyle = '#fff'
    x.font = '200px "Gasoek One", Impact, sans-serif'; const m = x.measureText(t), h = m.actualBoundingBoxAscent + m.actualBoundingBoxDescent, w = m.actualBoundingBoxLeft + m.actualBoundingBoxRight
    x.setTransform((W - 12) / w, 0, 0, (H - 8) / h, 6 + m.actualBoundingBoxLeft * (W - 12) / w, 4 + m.actualBoundingBoxAscent * (H - 8) / h); x.fillText(t, 0, 0)
    const d = x.getImageData(0, 0, W, H).data, a = new Uint8Array(W * H); for (let k = 0; k < a.length; k++) a[k] = d[k * 4]
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1); gl.texSubImage3D(gl.TEXTURE_2D_ARRAY, 0, 0, 0, i, W, H, 1, gl.RED, gl.UNSIGNED_BYTE, a)
  })
  gl.generateMipmap(gl.TEXTURE_2D_ARRAY)
  gl.texParameteri(gl.TEXTURE_2D_ARRAY, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); gl.texParameteri(gl.TEXTURE_2D_ARRAY, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D_ARRAY, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE)
}

export function createTunnel(cv: HTMLCanvasElement, still: boolean) {
  const gl = cv.getContext('webgl2', { antialias: false, alpha: false, powerPreference: 'high-performance', preserveDrawingBuffer: !!(window as any).__shot })
  if (!gl) return null
  const mk = (t: number, s: string) => { const h = gl.createShader(t)!; gl.shaderSource(h, s); gl.compileShader(h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(h)); return h }
  const P = gl.createProgram()!
  gl.attachShader(P, mk(gl.VERTEX_SHADER, '#version 300 es\nvoid main(){vec2 p=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);gl_Position=vec4(p,0,1);}'))
  gl.attachShader(P, mk(gl.FRAGMENT_SHADER, FS)); gl.linkProgram(P); if (!gl.getProgramParameter(P, gl.LINK_STATUS)) return null
  gl.useProgram(P)
  const U: Record<string, WebGLUniformLocation | null> = {}
  for (const n of 'R M T Z V KZ KT AX FL'.split(' ')) U[n] = gl.getUniformLocation(P, n)
  typeset(gl); document.fonts.load('200px "Gasoek One"').then(() => { if (!dead) { typeset(gl); draw() } })
  const st = { p: 0, vel: 0, mx: 0, my: 0 }
  let q = 1, sp = 0, vel = 0, mx = 0, my = 0, time = 1, last = 0, ema = 16, run = false, dead = false, seen = false, raf = 0
  const size = () => { const w = cv.clientWidth, h = cv.clientHeight, d = Math.min(devicePixelRatio || 1, 2), f = Math.min(1, Math.sqrt(1.1e6 / Math.max(1, w * h * d * d))) * q * d; cv.width = Math.max(2, w * f | 0); cv.height = Math.max(2, h * f | 0) }
  const draw = () => {
    const asp = cv.clientWidth / Math.max(1, cv.clientHeight), p = sp
    // fly, slow down in front of the door, then go through
    const z = p < .84 ? 25.6 * (p / .84) : 25.6 + (END - .16 - 25.6) * ss(.86, 1, p) ** 1.25
    const turn = ss(.80, .93, p), kz = Math.min(2.5 + ss(.70, .86, p) * 1.9, END - .02 - z)
    gl.viewport(0, 0, cv.width, cv.height); gl.uniform2f(U.R, cv.width, cv.height); gl.uniform2f(U.M, mx, -my)
    gl.uniform1f(U.T, time); gl.uniform1f(U.Z, z); gl.uniform1f(U.V, vel); gl.uniform1f(U.KZ, kz); gl.uniform1f(U.KT, turn)
    gl.uniform1f(U.AX, Math.min(1.55, Math.max(.56, asp * 1.02))); gl.uniform1f(U.FL, 1.9 + Math.abs(vel) * .7); gl.drawArrays(gl.TRIANGLES, 0, 3)
  }
  const frame = (now: number) => {
    if (dead) return; if (!seen || document.hidden) { run = false; return }
    const dt = Math.min(60, now - last || 16); last = now; ema += (dt - ema) * .06; if (ema > 30 && q > .4) { q -= .12; ema = 18; size() }
    sp += (st.p - sp) * (still ? 1 : Math.min(1, dt * .009)); mx += (st.mx - mx) * .06; my += (st.my - my) * .06; vel += (st.vel - vel) * .1; st.vel *= .92; if (!still) time += dt / 1000
    draw(); raf = requestAnimationFrame(frame)
  }
  const wake = () => { if (seen && !run && !dead && !(window as any).__shot) { run = true; last = performance.now(); raf = requestAnimationFrame(frame) } }
  const io = new IntersectionObserver(e => { seen = e[e.length - 1].isIntersecting; wake() }, { rootMargin: '10%' }); io.observe(cv)
  const ro = new ResizeObserver(() => { size(); draw() }); ro.observe(cv); size(); draw()
  document.addEventListener('visibilitychange', wake)
  ;(window as any).__tunnel = (p: number, v = 0, t = 1 + p * 9) => { sp = p; vel = v; time = t; draw(); gl.finish() }
  return { st, dispose() { dead = true; cancelAnimationFrame(raf); io.disconnect(); ro.disconnect(); document.removeEventListener('visibilitychange', wake); gl.deleteProgram(P) } }
}
