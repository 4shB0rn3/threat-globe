// Small dot-matrix charts for the boxed pages (APT groups and New to me).
'use strict';
const Dots=(()=>{
const HOT='#f0563a',ON='#f2f3f3',MID='#bfc1c2',OFF='#2a2c2d',SAGE='#8fb0a3',CLAY='#c59a86',SLATE='#8ea2bf',CDN='https://cdn.jsdelivr.net/npm/';
const cir=(x,y,r,f)=>`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r}" fill="${f}"/>`;
const safe=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// One column of dots for each value. The last `hot` columns are orange. names: the hover text of each column
function cols(v,{rows=8,hot=1,w=330,names=[],label=''}={}){
  const m=Math.max(...v,1),p=w/v.length,q=Math.min(p,11);let s='';
  v.forEach((n,i)=>{const k=n?Math.max(1,Math.round(n/m*rows)):0;s+='<g>'+(names[i]?`<title>${safe(names[i])}</title><rect x="${i*p}" y="0" width="${p}" height="${rows*q}" fill="transparent"/>`:'');for(let r=0;r<rows;r++)if(r<k||!r)s+=cir((i+.5)*p,(rows-r-.5)*q,q*.33,r<k?(i>=v.length-hot?HOT:i%2?MID:ON):OFF);s+='</g>';});
  return `<svg viewBox="0 0 ${w} ${rows*q}" width="100%" role="img" aria-label="${safe(label)}">${s}</svg>`;
}
// A dotted line with its highest point marked
function trace(v,{w=330,h=92,label=''}={}){
  const m=Math.max(...v,1),n=v.length,top=v.indexOf(Math.max(...v)),x=i=>i*(w-16)/Math.max(n-1,1)+8,y=q=>h-8-q/m*(h-26);let s='';
  for(let i=0;i<n-1;i++)for(let k=0;k<6;k++)s+=cir(x(i+k/6),y(v[i]+(v[i+1]-v[i])*k/6),1.7,ON);
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" role="img" aria-label="${safe(label)}">${s}<circle cx="${x(top)}" cy="${y(v[top])}" r="7" fill="none" stroke="${HOT}" stroke-width="1.5"/>${cir(x(top),y(v[top]),3,HOT)}</svg>`;
}
function ring(n,of,big,small,color=ON){
  let s='';const N=60,lit=of&&n?Math.max(1,Math.round(n/of*N)):0;
  for(let i=0;i<N;i++){const a=i/N*Math.PI*2-Math.PI/2,on=i<lit;s+=cir(70+Math.cos(a)*52,70+Math.sin(a)*52,2.2,on?color:OFF)+cir(70+Math.cos(a)*60,70+Math.sin(a)*60,1.7,on?color:'#1f2122');}
  return `<svg width="140" height="140" viewBox="0 0 140 140" style="flex:none" role="img" aria-label="${safe(big+' '+small)}">${s}<text x="70" y="74" text-anchor="middle" fill="${color}" class="dot" font-size="${big.length>5?21:28}">${safe(big)}</text><text x="70" y="92" text-anchor="middle" fill="#a3a6a8" font-size="12">${safe(small)}</text></svg>`;
}
const bar=(v,m,color=ON)=>`<svg viewBox="0 0 200 9" width="100%" aria-hidden="true">${Array.from({length:22},(_,i)=>cir(i*9+4.5,4.5,3,i<Math.max(1,Math.round(v/m*22))?color:OFF)).join('')}</svg>`;

// ---- a flat world of dots. marks: [{name,lat,lng,n,tip}], one for each country
const SAME={'united states':'united states of america','bosnia and herzegovina':'bosnia and herz.','democratic republic of the congo':'dem. rep. congo','dominican republic':'dominican rep.','czech republic':'czechia','north macedonia':'macedonia','türkiye':'turkey','turkiye':'turkey','the netherlands':'netherlands','ivory coast':"côte d'ivoire",'burma':'myanmar','russian federation':'russia','korea, republic of':'south korea','south sudan':'s. sudan','central african republic':'central african rep.','equatorial guinea':'eq. guinea','viet nam':'vietnam'};
const STEP=2.6,X=lo=>(lo+170)*2.12,Y=la=>(79-la)*2.5;let land=null;
function grid(){
  return land=land||fetch(CDN+'world-atlas@2.0.2/countries-110m.json').then(r=>r.json()).then(a=>{
    const out=[];
    for(const f of topojson.feature(a,a.objects.countries).features){
      const name=f.properties.name.toLowerCase();if(name.includes('antarctic'))continue;
      for(const poly of f.geometry.type==='Polygon'?[f.geometry.coordinates]:f.geometry.coordinates){
        poly.forEach(l=>{for(let i=1;i<l.length;i++){const d=l[i][0]-l[i-1][0];if(Math.abs(d)>180)l[i][0]-=Math.sign(d)*360;}});
        const xs=poly[0].map(p=>p[0]),ys=poly[0].map(p=>p[1]);
        for(let i=Math.ceil(Math.min(...ys)/STEP);i*STEP<=Math.max(...ys);i++)for(let j=Math.ceil(Math.min(...xs)/STEP);j*STEP<=Math.max(...xs);j++){
          const y=i*STEP,x=j*STEP;let hit=false;for(const l of poly)for(let a=0,b=l.length-1;a<l.length;b=a++)if((l[a][1]>y)!==(l[b][1]>y)&&x<(l[b][0]-l[a][0])*(y-l[a][1])/(l[b][1]-l[a][1])+l[a][0])hit=!hit;
          if(hit&&y>-56&&y<79)out.push([y,x<-170?x+360:x>190?x-360:x,name]);
        }
      }
    }
    return out;
  }).catch(e=>{land=null;throw e;});
}
async function world(el,marks){
  if(typeof topojson==='undefined')throw new Error('offline');
  const dots=await grid(),by={},alone=[],most=Math.max(...marks.map(m=>m.n),1),names=new Set(dots.map(d=>d[2]));
  for(const m of marks){const k=m.name.toLowerCase(),name=names.has(k)?k:SAME[k];if(name&&names.has(name))by[name]=m;else alone.push(m);}   // too small for the grid: a dot of its own
  const shade=n=>{const k=Math.log(n+1)/Math.log(most+1);return k>.8?HOT:k>.5?'#f28a72':'#f3b7a6';},groups={};
  dots.forEach(([y,x,c])=>(groups[c]=groups[c]||[]).push([X(x),Y(y)]));
  el.innerHTML=`<svg viewBox="0 0 764 340" width="100%" role="img" aria-label="World map of dots. Victim countries are orange.">${Object.entries(groups).map(([c,p])=>{const m=by[c];return `<g${m?` class="hit" data-tip="${safe(m.tip)}"`:''}>${p.map(([x,y])=>cir(x,y,m?2.35:1.75,m?shade(m.n):'#3a3c3d')).join('')}</g>`;}).join('')}${alone.map(m=>`<g class="hit" data-tip="${safe(m.tip)}">${cir(X(m.lng),Y(m.lat),2.6,shade(m.n))}</g>`).join('')}</svg><div class="maptip" hidden></div>`;
  const tip=el.querySelector('.maptip');
  el.onpointermove=e=>{const g=e.target.closest('.hit');tip.hidden=!g;if(!g)return;tip.innerHTML=g.dataset.tip;const b=el.getBoundingClientRect();tip.style.left=Math.min(e.clientX-b.left+12,b.width-190)+'px';tip.style.top=e.clientY-b.top+14+'px';};
  el.onpointerleave=()=>tip.hidden=true;
}
return{SAGE,CLAY,SLATE,cols,trace,ring,bar,world};
})();
