'use strict';
const sessions=new Map();
self.addEventListener('install',e=>e.waitUntil(self.skipWaiting()));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('message',e=>{
 const {type,seed,token}=e.data||{};
 if(type!=='stream'||!/^[0-9a-f]{32}$/i.test(seed)||!/^[0-9a-f]{32}$/i.test(token))return;
 if(sessions.size>15)sessions.delete(sessions.keys().next().value);
 const s={key:crypto.subtle.importKey('raw',Uint8Array.from(token.match(/../g),i=>parseInt(i,16)),'AES-GCM',false,['decrypt']),meta:{},chunks:new Map()};
 sessions.set(seed,s);e.ports[0].postMessage(true)
});
async function get(s,file){
 if(s.chunks.has(file))return s.chunks.get(file);
 let p=(async()=>{
  for(let n=0;n<4;n++){
   let ctl=new AbortController(),timeout=setTimeout(()=>ctl.abort(),18000);
   try{
    const r=await fetch(new URL(file+'.bin',self.registration.scope),{cache:n?'reload':'default',credentials:'omit',signal:ctl.signal});
    if(!r.ok)throw Error('fetch');
    const u=await r.arrayBuffer();
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:u.slice(0,12),additionalData:new TextEncoder().encode(file)},await s.key,u.slice(12)))
   }catch(e){if(n===3)throw e}finally{clearTimeout(timeout)}
  }
 })();
 s.chunks.set(file,p);p.catch(()=>s.chunks.delete(file));
 while(s.chunks.size>8)s.chunks.delete(s.chunks.keys().next().value);
 return p;
}
function index(bin){
 const d=new DataView(bin.buffer),total=d.getUint32(0,true),h=d.getUint32(4,true),header=bin.slice(8,h+8);
 const parts=[];let at=h;
 for(let i=h+8;i<bin.length;i+=12){
  let k=d.getUint32(i,true),z=d.getUint32(i+4,true),n=d.getUint32(i+8,true);
  if(parts.length===0||parts[parts.length-1].i!==k)parts.push({i:k,start:at,end:at,rows:[]});
  let a=parts[parts.length-1];a.rows.push([z,n]);a.end+=n;at+=n
 }
 if(at!==total)throw Error();
 return {total,h,header,parts};
}
async function respond(request,seed,id){
 const s=sessions.get(seed);
 if(!s)return new Response(null,{status:403});
 if(!s.meta[id])s.meta[id]=get(s,id+'/native').then(index);
 const {total,h,header,parts}=await s.meta[id];
 let lo=0,hi=total-1;const r=request.headers.get('Range');
 if(r){
  let match=/^bytes=(\d*)-(\d*)$/i.exec(r);
  if(!match)return new Response(null,{status:416});
  if(!match[1])lo=Math.max(0,total-Number(match[2]));
  else {lo=Number(match[1]);if(match[2])hi=Math.min(hi,Number(match[2]))}
 }
 if(hi<lo||lo>=total)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+total}});
 const headers={'Accept-Ranges':'bytes','Content-Length':String(hi-lo+1),'Cache-Control':'private, no-store','Content-Type':'video/mp4'};
 if(r)headers['Content-Range']='bytes '+lo+'-'+hi+'/'+total;
 let at=lo,seg=parts.findIndex(z=>z.end>lo),stop=false;
 const fname=k=>id+'/'+String(k-1).padStart(3,'0');
 const body=request.method==='HEAD'?null:new ReadableStream({
  cancel(){stop=true},
  async pull(ctrl){
   if(stop)return;
   if(at>=hi+1){ctrl.close();return}
   if(at<h){let n=Math.min(h,hi+1);ctrl.enqueue(header.slice(at,n));at=n;return}
   let part=parts[seg++];
   for(let i=seg;i<seg+3&&i<parts.length&&parts[i].start<=hi;i++)get(s,fname(parts[i].i)).catch(()=>{});
   const bytes=await get(s,fname(part.i));if(stop)return;
   const arranged=new Uint8Array(part.end-part.start);
   let pos=0;
   for(const [a,n]of part.rows){arranged.set(bytes.subarray(a,a+n),pos);pos+=n}
   const to=Math.min(part.end,hi+1);
   ctrl.enqueue(arranged.subarray(at-part.start,to-part.start));at=to
  }
 });
 return new Response(body,{status:r?206:200,headers});
}
self.addEventListener('fetch',e=>{
 const u=e.request.url;
 if(!u.startsWith(self.registration.scope))return;
 const m=/^stream\/([a-f0-9]{32})\/([ab])\.mp4$/.exec(u.slice(self.registration.scope.length));
 if(m)e.respondWith(respond(e.request,m[1],m[2]).catch(()=>new Response(null,{status:503})))
});
