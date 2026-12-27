// The realistic Earth used by the sensor page and the last-24-hours page.
// Every part of a country with attacking servers is covered with small pegs. A peg is
// taller and redder the more sessions came from servers near it. Pegs show where
// servers are HOSTED, never where the attackers are.
'use strict';
const Earth=(()=>{
const CDN='https://cdn.jsdelivr.net/npm/',calm=matchMedia('(prefers-reduced-motion:reduce)').matches;
const RAMP=[[0,'#8e989f'],[.16,'#cfcac2'],[.36,'#e8c3a4'],[.56,'#df8a72'],[.76,'#c43f4b'],[1,'#8d1530']].map(([t,h])=>[t,[1,3,5].map(i=>parseInt(h.slice(i,i+2),16)/255)]);
const hue=t=>{for(let i=1;i<RAMP.length;i++)if(t<=RAMP[i][0]){const[a,c]=RAMP[i-1],[b,d]=RAMP[i],f=(t-a)/(b-a);return c.map((v,k)=>v+(d[k]-v)*f);}return RAMP[RAMP.length-1][1];};
const rad=Math.PI/180,xyz=(la,lo)=>[Math.cos(la*rad)*Math.sin(lo*rad),Math.sin(la*rad),Math.cos(la*rad)*Math.cos(lo*rad)],dot=(a,b)=>a[0]*b[0]+a[1]*b[1]+a[2]*b[2];
const SIDES=8,VERTS=SIDES*3+1,RIM=Array.from({length:SIDES},(_,i)=>[Math.cos((i+.5)/SIDES*2*Math.PI),Math.sin((i+.5)/SIDES*2*Math.PI)]);
const SPREAD=4.3,DECADES=3.7,MAX_PEGS=13500;      // SPREAD: how far a city's colour reaches, in degrees
let world=null,mesh=null,pegs=[],step=.6,sensor=null,near=new Map(),state={spots:[],max:1},showLines=true,tagKey='',tile=null,skyEl=null,insets=[0,0,0],custom=null;

// ---- space: a tile of stars that drifts a little when the Earth turns
function sky(){
  if(!skyEl)return;const d=Math.min(devicePixelRatio||1,2);skyEl.width=innerWidth*d;skyEl.height=innerHeight*d;
  if(!tile){let a=7;const R=()=>(a=(a*16807)%2147483647)/2147483647,W=2400;tile=document.createElement('canvas');tile.width=W;tile.height=1400;const x=tile.getContext('2d');
    const puff=(X,Y,q,col)=>[-W,0,W].forEach(o=>{const g=x.createRadialGradient(X+o,Y,0,X+o,Y,q);g.addColorStop(0,col);g.addColorStop(1,'rgba(0,0,0,0)');x.fillStyle=g;x.fillRect(X+o-q,Y-q,q*2,q*2);}),band=X=>520+Math.sin(X/W*2*Math.PI)*330;
    for(let i=0;i<110;i++){const X=R()*W;puff(X,band(X)+(R()-.5)*240,130+R()*230,['rgba(82,108,165,.085)','rgba(138,104,150,.07)','rgba(62,122,148,.075)'][i%3]);}
    for(let i=0;i<6500;i++){const close=R()<.55,X=R()*W,Y=close?band(X)+(R()+R()+R()-1.5)*300:R()*1400,m=Math.pow(R(),9);x.globalAlpha=.22+R()*.5+m*.28;x.fillStyle=['#fff','#fff','#cfe0ff','#ffe6c9'][R()*4|0];x.beginPath();x.arc(X,Y,.35+m*1.5,0,7);x.fill();if(m>.45){x.globalAlpha=.5*m;puff(X,Y,(.35+m*1.5)*7,'rgba(190,215,255,.55)');}}}
  stars();
}
function stars(){
  if(!tile)return;const x=skyEl.getContext('2d'),d=skyEl.width/innerWidth,p=world?world.pointOfView():{lat:30,lng:0},W=tile.width,o=((p.lng*3)%W+W)%W,s=Math.max(1,innerHeight/1400);
  x.setTransform(1,0,0,1,0,0);x.clearRect(0,0,skyEl.width,skyEl.height);x.setTransform(d*s,0,0,d*s,0,0);for(let X=-o;X<innerWidth/s;X+=W)x.drawImage(tile,X,Math.max(Math.min(-120+p.lat*1.6,0),innerHeight/s-1400));
}

// ---- the peg grid. Each part of the world has its own flat, equal-area grid, so rows stay straight
function flat([la0,lo0]){const s0=Math.sin(la0*rad),c0=Math.cos(la0*rad);return{to(la,lo){const s=Math.sin(la*rad),c=Math.cos(la*rad),d=(lo-lo0)*rad,k=Math.sqrt(2/Math.max(1e-6,1+s0*s+c0*c*Math.cos(d)));return[k*c*Math.sin(d)/rad,k*(c0*s-s0*c*Math.cos(d))/rad];},
  from(x,y){x*=rad;y*=rad;const q=Math.hypot(x,y);if(q<1e-9)return[la0,lo0];if(q>1.95)return null;const a=2*Math.asin(q/2),la=Math.asin(Math.cos(a)*s0+y*Math.sin(a)*c0/q)/rad;let lo=lo0+Math.atan2(x*Math.sin(a),q*c0*Math.cos(a)-y*s0*Math.sin(a))/rad;lo=((lo+540)%360)-180;return[la,lo];}};}
const place=(u,e)=>({u,e,n:[u[1]*e[2]-u[2]*e[1],u[2]*e[0]-u[0]*e[2],u[0]*e[1]-u[1]*e[0]]});
const single=(la,lo)=>{const u=xyz(la,lo),q=Math.hypot(u[0],u[2])||1;return place(u,[u[2]/q,0,-u[0]/q]);};
function inside(poly,x,y){let r=false;for(const ring of poly)for(let i=0,j=ring.length-1;i<ring.length;j=i++){const a=ring[i],b=ring[j];if((a[1]>y)!==(b[1]>y)&&x<(b[0]-a[0])*(y-a[1])/(b[1]-a[1])+a[0])r=!r;}return r;}
function shape(f){
  const polys=f.geometry.type==='Polygon'?[f.geometry.coordinates]:f.geometry.coordinates;
  // Countries that cross the edge of the map (Russia, Fiji) keep their outline in one piece
  polys.forEach(q=>q.forEach(l=>{for(let i=1;i<l.length;i++){const d=l[i][0]-l[i-1][0];if(Math.abs(d)>180)l[i][0]-=Math.sign(d)*360;}}));
  const boxes=polys.map(q=>{let a=1e9,b=-1e9,c=1e9,d=-1e9;for(const[lo,la]of q[0]){a=Math.min(a,lo);b=Math.max(b,lo);c=Math.min(c,la);d=Math.max(d,la);}return[a,b,c,d];});
  const area=q=>{let s=0;for(let i=0,j=q.length-1;i<q.length;j=i++)s+=(q[j][0]-q[i][0])*(q[j][1]+q[i][1])/2;return Math.abs(s);},areas=polys.map((q,i)=>area(q[0])*Math.cos((boxes[i][2]+boxes[i][3])/2*rad)),big=boxes[areas.indexOf(Math.max(...areas))],lo=(big[0]+big[1])/2,la=(big[2]+big[3])/2;
  const home=lo<-30?(la>12?[46,-98]:[-15,-58]):f.id==='643'?[45,92]:lo<42&&la>35?[50,15]:lo<52&&lo>-26&&la<35?[3,20]:lo>110&&la<-10?[-25,135]:[45,92];
  return{polys,boxes,home,size:areas.reduce((a,b)=>a+b,0),has(la,lo){return polys.some((q,n)=>la>=boxes[n][2]&&la<=boxes[n][3]&&[lo,lo+360,lo-360].some(z=>z>=boxes[n][0]&&z<=boxes[n][1]&&inside(q,z,la)));}};
}
function plant(s){const m=flat(s.home);let x0=1e9,x1=-1e9,y0=1e9,y1=-1e9;s.polys.forEach(q=>q[0].forEach(([lo,la])=>{const[x,y]=m.to(la,lo);x0=Math.min(x0,x);x1=Math.max(x1,x);y0=Math.min(y0,y);y1=Math.max(y1,y);}));const before=pegs.length;
  for(let i=Math.floor(y0/step);i<=y1/step;i++)for(let j=Math.floor(x0/step);j<=x1/step;j++){const p=m.from(j*step,i*step);if(!p||!s.has(p[0],p[1]))continue;const u=xyz(...p),r=m.from(j*step+.05,i*step);if(!r)continue;const v=xyz(...r);let e=v.map((z,k)=>z-u[k]);const d=dot(e,u);e=e.map((z,k)=>z-d*u[k]);const l=Math.hypot(...e);pegs.push(place(u,e.map(z=>z/l)));}
  return pegs.length>before;}

// ---- one mesh for all pegs, dark at the foot so that they sit in the ground
function build(ball){
  const Geo=Object.getPrototypeOf(ball.geometry.constructor),Att=ball.geometry.attributes.position.constructor,n=pegs.length,no=new Float32Array(n*VERTS*3),ix=new Uint32Array(n*SIDES*15);let o=0,x=0;
  pegs.forEach((p,i)=>{const put=(a,b,up)=>{const v=[0,1,2].map(k=>p.e[k]*a+p.n[k]*b+p.u[k]*up),l=Math.hypot(...v);v.forEach(z=>no[o++]=z/l);};RIM.forEach(([a,b])=>put(a,b,.05));RIM.forEach(([a,b])=>put(a,b,.35));RIM.forEach(([a,b])=>put(a*.6,b*.6,1));put(0,0,1);
    const s=i*VERTS;for(let r=0;r<2;r++)for(let k=0;k<SIDES;k++){const a=s+r*SIDES+k,b=s+r*SIDES+(k+1)%SIDES;ix.set([a,b,a+SIDES,b,b+SIDES,a+SIDES],x);x+=6;}for(let k=0;k<SIDES;k++){ix.set([s+2*SIDES+k,s+2*SIDES+(k+1)%SIDES,s+3*SIDES],x);x+=3;}});
  const g=new Geo();for(const k of['position','color'])g.setAttribute(k,new Att(new Float32Array(n*VERTS*3),3));g.setAttribute('normal',new Att(no,3));g.setIndex(new(Object.getPrototypeOf(Att))(ix,1));
  mesh=new ball.constructor(g,new ball.material.constructor({vertexColors:true,shininess:22,specular:0x2a2a2a}));mesh.frustumCulled=false;world.scene().add(mesh);
}
// Which pegs a city reaches, worked out once per city
function reach(s){const k=s.lat+','+s.lng;let r=near.get(k);if(!r){const v=xyz(s.lat,s.lng),i=[],w=[];pegs.forEach((p,n)=>{const d=dot(p.u,v);if(d>.972){const a=Math.acos(Math.min(1,d))/rad/SPREAD;i.push(n);w.push(Math.exp(-a*a));}});near.set(k,r=[Uint32Array.from(i),Float32Array.from(w)]);}return r;}
const scale=n=>{const top=Math.log10(Math.max(state.max,50)),k=(Math.log10(n+1)-(top-DECADES))/DECADES;return Math.max(0,Math.min(1,k));};
function paint(){
  if(!mesh)return;const heat=new Float32Array(pegs.length);for(const s of state.spots){const[i,w]=reach(s);for(let k=0;k<i.length;k++)heat[i[k]]+=s.n*w[k];}
  const R=world.getGlobeRadius(),P=mesh.geometry.attributes.position,Q=mesh.geometry.attributes.color,pa=P.array,qa=Q.array,w=step*rad*R*.455,lin=v=>Math.pow(Math.min(1,v),2.2);let o=0;
  pegs.forEach((p,n)=>{const k=heat[n]>=1?scale(heat[n]):0,h=R*(.0052+.0035*k+.017*k*k)*(step/.6),c=hue(k);
    for(const[y,s,m]of[[0,1,.16],[h*.82,1,.72],[h,.68,1.05]]){const cr=lin(c[0]*m),cg=lin(c[1]*m),cb=lin(c[2]*m),t=R+y;for(const[a,b]of RIM){const A=a*w*s,B=b*w*s;pa[o]=p.u[0]*t+p.e[0]*A+p.n[0]*B;pa[o+1]=p.u[1]*t+p.e[1]*A+p.n[1]*B;pa[o+2]=p.u[2]*t+p.e[2]*A+p.n[2]*B;qa[o]=cr;qa[o+1]=cg;qa[o+2]=cb;o+=3;}}
    const t=R+h*1.03;for(let i=0;i<3;i++){pa[o+i]=p.u[i]*t;qa[o+i]=lin(c[i]*1.08);}o+=3;});
  P.needsUpdate=Q.needsUpdate=true;
}
const away=(a,b)=>Math.acos(Math.max(-1,Math.min(1,dot(xyz(a.lat,a.lng),xyz(b.lat,b.lng)))))/rad;
function tags(){
  const out=[],top=[...state.spots].sort((a,b)=>b.n-a.n);for(const s of top.slice(0,80)){if(out.length>=16)break;if(s.name&&away(s,sensor)>3.6&&!out.some(x=>away(x,s)<4.2||x.name===s.name))out.push(s);}
  const k=out.map(s=>s.name).join('|');if(k===tagKey)return;tagKey=k;world.htmlElementsData([{lat:sensor.lat,lng:sensor.lng,me:1,t:'Your sensor'},...out.map(s=>({lat:s.lat,lng:s.lng,t:s.name}))]);
}
function lines(){
  if(!showLines)return world.arcsData([]);
  const top=[...state.spots].filter(s=>away(s,sensor)>.7).sort((a,b)=>b.n-a.n).slice(0,state.lines||14),m=top.length?top[0].n:1;
  world.arcsData(top.flatMap((s,i)=>{const c=hue(Math.max(scale(s.n),.3)).map(v=>Math.round(Math.min(1,v*1.18)*255)),w=.1+Math.sqrt(s.n/m)*.2,b={lat:s.lat,lng:s.lng,s};return[{...b,from:`rgba(${c},.8)`,w,g:0},...(calm||state.playing||i>39?[]:[{...b,move:1,w:w+.14,g:(i*.37)%1}])];}));
}
function draw(){if(!world)return;paint();tags();lines();if(custom)custom(world);else world.pointsData(state.spots.slice(0,200));}

const image=u=>new Promise((ok,no)=>{const i=new Image();i.crossOrigin='anonymous';i.onload=()=>ok(i);i.onerror=()=>no(new Error('image'));i.src=u;});
async function start(o){
  sensor=o.sensor;skyEl=o.sky;insets=o.insets||[0,0,0];custom=o.custom||null;addEventListener('resize',sky);sky();
  if(typeof Globe==='undefined'||typeof topojson==='undefined')throw new Error('offline');
  const[photo,atlas]=await Promise.all([image(CDN+'three-globe@2.45.7/example/img/earth-blue-marble.jpg'),fetch(CDN+'world-atlas@2.0.2/countries-50m.json').then(r=>r.json())]);
  // Only countries that hold at least one server get pegs
  const land=topojson.feature(atlas,atlas.objects.countries).features.filter(f=>f.id!=='010').map(shape),left=new Set(o.places),used=land.filter(s=>{let hit=false;for(const p of left)if(s.has(p.lat,p.lng)){hit=true;left.delete(p);}return hit;});
  step=Math.max(.6,Math.sqrt(used.reduce((a,s)=>a+s.size,0)/MAX_PEGS));used.forEach(s=>{if(!plant(s)){const b=s.boxes[0];pegs.push(single((b[2]+b[3])/2,(b[0]+b[1])/2));}});
  left.forEach(p=>pegs.push(single(p.lat,p.lng)));       // tiny islands and points just off a coast
  // The picture itself gets a soft shadow, a lit coast and dark ground under the pegs
  const c=document.createElement('canvas');c.width=4096;c.height=2048;const x=c.getContext('2d'),path=new Path2D(),coast=[];x.filter='saturate(.45) brightness(1.28) contrast(1.08)';x.drawImage(photo,0,0,4096,2048);x.filter='none';x.globalCompositeOperation='color';x.globalAlpha=.62;x.fillStyle='#456a80';x.fillRect(0,0,4096,2048);x.globalAlpha=1;x.globalCompositeOperation='source-over';
  used.forEach(s=>s.polys.forEach((q,n)=>{q.forEach(l=>[-360,0,360].forEach(d=>{if(!l.some(z=>Math.abs(z[0]+d)<=182))return;l.forEach(([lo,la],i)=>path[i?'lineTo':'moveTo']((lo+d+180)/360*4096,(90-la)/180*2048));path.closePath();}));const b=s.boxes[n];if((b[1]-b[0])*(b[3]-b[2])>3)coast.push(q[0]);}));
  x.lineJoin='round';x.strokeStyle='rgba(3,8,13,.75)';x.lineWidth=16;x.filter='blur(9px)';x.stroke(path);x.strokeStyle='rgba(165,235,243,.85)';x.lineWidth=7;x.filter='blur(4px)';x.stroke(path);x.filter='none';x.fillStyle='rgba(10,12,16,.86)';x.fill(path,'evenodd');
  world=Globe({animateIn:false,waitForGlobeReady:true})(o.el).backgroundColor('rgba(0,0,0,0)').globeImageUrl(c.toDataURL('image/jpeg',.93)).bumpImageUrl(CDN+'three-globe@2.45.7/example/img/earth-topology.png').atmosphereColor('#8fd6e6').atmosphereAltitude(.19)
    .pathsData(coast).pathPoints(d=>d).pathPointLat(z=>z[1]).pathPointLng(z=>z[0]).pathPointAlt(.0035).pathStroke(.24).pathColor(()=>'#dff7f8').pathResolution(4).pathTransitionDuration(0)
    .arcStartLat(d=>d.lat).arcStartLng(d=>d.lng).arcEndLat(()=>sensor.lat).arcEndLng(()=>sensor.lng).arcAltitudeAutoScale(.36).arcCurveResolution(80).arcCircularResolution(5).arcColor(d=>d.move?['rgba(255,214,190,0)','rgba(255,240,228,1)']:[d.from,'rgba(170,236,238,.62)']).arcStroke(d=>d.w).arcDashLength(d=>d.move?.16:1).arcDashGap(d=>d.move?.84:0).arcDashInitialGap(d=>d.g).arcDashAnimateTime(d=>d.move&&!calm?3200:0).arcsTransitionDuration(0).arcLabel(d=>o.tip(d.s))
    .pointLat('lat').pointLng('lng').pointColor(()=>'rgba(0,0,0,0)').pointAltitude(.03).pointRadius(1.1).pointsTransitionDuration(0).pointLabel(d=>o.tip(d))
    .ringsData([{lat:sensor.lat,lng:sensor.lng}]).ringAltitude(.03).ringColor(()=>t=>`rgba(124,198,196,${1-t})`).ringMaxRadius(3.2).ringPropagationSpeed(calm?0:.8).ringRepeatPeriod(2000)
    .htmlElement(d=>{const e=document.createElement('div'),s=document.createElement('span');e.className='pin'+(d.me?' me':'');s.textContent=d.t;e.append(s);return e;}).htmlAltitude(.035).htmlElementVisibilityModifier((e,v)=>e.style.opacity=v?1:0).htmlTransitionDuration(0);
  const fit=()=>{world.width(o.el.clientWidth).height(o.el.clientHeight);world.globeOffset([0,innerWidth>1240?-o.el.clientHeight*.02:0]);};new ResizeObserver(fit).observe(o.el);fit();
  const m=world.globeMaterial(),L=world.lights(),sun=L.find(l=>l.isDirectionalLight),amb=L.find(l=>l.isAmbientLight);m.bumpScale=7;m.shininess=6;if(amb)amb.intensity=1.5;if(sun)sun.intensity=2.3;
  const aim=()=>{if(!sun)return;const p=world.camera().position,r=Math.hypot(p.x,p.z)||1;sun.position.set(p.x-p.z/r*170,p.y+230,p.z+p.x/r*170);};world.controls().addEventListener('change',()=>{aim();stars();});world.controls().autoRotateSpeed=.35;
  document.addEventListener('visibilitychange',()=>document.hidden?world.pauseAnimation():world.resumeAnimation());
  // Names never sit on top of each other, the side panels or the timeline. The sensor's own name goes first
  setInterval(()=>{if(document.hidden)return;const wide=innerWidth>1240,taken=[];[...document.querySelectorAll('.pin')].filter(e=>e.firstChild&&e.style.opacity!=='0'&&e.style.display!=='none').sort((a,b)=>b.classList.contains('me')-a.classList.contains('me')).forEach(e=>{const b=e.firstChild.getBoundingClientRect(),out=wide&&!e.classList.contains('me')&&(b.left<insets[0]||b.right>innerWidth-insets[1]||b.bottom>innerHeight-insets[2])||wide&&b.top<72,hit=taken.some(t=>b.left<t.right+6&&b.right>t.left-6&&b.top<t.bottom+3&&b.bottom>t.top-3);e.firstChild.style.visibility=out||hit?'hidden':'';if(!out&&!hit)taken.push(b);});},150);
  await new Promise(ok=>world.onGlobeReady(ok));aim();
  let ball=null;world.scene().traverse(q=>{if(!ball&&q.isMesh&&q.material===m)ball=q;});build(ball);
  image(CDN+'globe.gl@2.46.2/example/clouds/clouds.png').then(im=>{const t=m.map.clone();t.image=im;t.source=new t.source.constructor(im);t.needsUpdate=true;const k=new ball.constructor(new ball.geometry.constructor(world.getGlobeRadius()*1.0035,75,75),new m.constructor({map:t,transparent:true,opacity:.7,depthWrite:false}));k.rotation.copy(ball.rotation);ball.parent.add(k);if(!calm)(function spin(){k.rotation.y+=.00005;requestAnimationFrame(spin);})();}).catch(()=>{});
  draw();return world;
}
return{start,hue,scale,
  // spots: [{lat,lng,n,name}], max: the number of sessions shown in darkest red
  show(spots,max,o={}){state={spots:spots.filter(s=>s.n>0),max,lines:o.lines,playing:o.playing};draw();},
  lines(on){showLines=on;if(world)lines();},turn(on){if(world)world.controls().autoRotate=on;},
  // Look between the busiest place and the sensor, so that both stay in view.
  // keep: leave the zoom as the mouse set it
  look(s,ms=1100,keep=false){if(!world||!s)return;const a=xyz(s.lat,s.lng),z=xyz(sensor.lat,sensor.lng),v=a.map((q,i)=>q*.55+z[i]*.45),l=Math.hypot(...v)||1;world.pointOfView({lat:Math.asin(v[1]/l)/rad*.9,lng:Math.atan2(v[0],v[2])/rad,altitude:keep?world.pointOfView().altitude:world.width()<world.height()*1.2?2.5:2},calm?0:ms);},
  go(v,ms=1100){if(world)world.pointOfView(v,calm?0:ms);},get world(){return world;}};
})();
