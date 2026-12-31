const MAX_BYTES = 900000;
const MAX_AGE = 26 * 3600000;
const HEADERS = {"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"};
function reply(status, body, type="text/plain; charset=utf-8", extra={}) {
  return new Response(body,{status,headers:{...HEADERS,"Content-Type":type,...extra}});
}
function same(a,b) {
  if(typeof a!=="string"||typeof b!=="string"||b.length<32||a.length!==b.length)return false;
  let diff=0; for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function fresh(s, now=Date.now()) {
  const t=Date.parse(s);
  return Number.isFinite(t)&&t<=now+60000&&now-t<=MAX_AGE;
}
export async function handle(request, env, kv) {
  if(!kv || typeof env.SUB_READ_TOKEN!=="string" || env.SUB_READ_TOKEN.length<32 ||
     typeof env.SUB_WRITE_TOKEN!=="string" || env.SUB_WRITE_TOKEN.length<32 ||
     same(env.SUB_READ_TOKEN,env.SUB_WRITE_TOKEN)) return reply(503,"Not configured");
  const u=new URL(request.url);
  if(request.method==="POST") {
    if(!same(request.headers.get("authorization"),"Bearer "+env.SUB_WRITE_TOKEN))return reply(401,"Unauthorized");
    try {
      const reader=request.body?.getReader();
      if(!reader)return reply(400,"Missing body");
      let n=0; const chunks=[];
      for(;;) {
        const {value,done}=await reader.read(); if(done)break;
        n+=value.byteLength;
        if(n>MAX_BYTES){await reader.cancel();return reply(413,"Too large");}
        chunks.push(value);
      }
      const bytes=new Uint8Array(n);let off=0;for(const c of chunks){bytes.set(c,off);off+=c.length;}
      const raw=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
      const a=JSON.parse(raw);
      if(!fresh(a.generated_at)||!Number.isSafeInteger(a.count)||a.count<=0||
         typeof a.clash!=="string"||typeof a.provider!=="string"||
         !a.clash.includes("proxies:")||!a.provider.includes("proxies:")||
         !/^[a-f0-9]{64}$/.test(a.digest))return reply(400,"Invalid bundle");
      const previous=await kv.get("latest");
      if(previous && Date.parse(JSON.parse(previous).generated_at)>Date.parse(a.generated_at))
         return reply(409,"Older bundle");
      await kv.put("latest",raw);
      return reply(200,JSON.stringify({count:a.count,digest:a.digest}),"application/json");
    } catch {return reply(400,"Invalid bundle or storage error");}
  }
  if(request.method!=="GET"&&request.method!=="HEAD")return reply(405,"Method not allowed");
  if(!same(u.searchParams.get("token"),env.SUB_READ_TOKEN))return reply(401,"Unauthorized");
  try {
    const raw=await kv.get("latest");
    const a=raw && JSON.parse(raw);
    if(!a || !fresh(a.generated_at))return reply(503,"No fresh validated subscription");
    const format=u.searchParams.get("format")||"clash";
    if(!["clash","provider"].includes(format))return reply(400,"Invalid format");
    return reply(200,request.method==="HEAD"?null:a[format],"application/yaml; charset=utf-8",{"X-Subscription-Count":String(a.count),"X-Subscription-Digest":a.digest,"Content-Disposition":'inline; filename="'+format+'.yaml"'});
  } catch {return reply(503,"Subscription unavailable");}
}
export async function onRequest({request,env}) {
  const kv=env.SUBS_KV || (typeof SUBS_KV!=="undefined"?SUBS_KV:null);
  return handle(request,env,kv);
}
