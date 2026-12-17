const enc=new TextEncoder();
const json=(d,s=200,h={})=>new Response(JSON.stringify(d),{status:s,headers:{"Content-Type":"application/json","Cache-Control":"no-store",...h}});
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
const random=n=>{const b=new Uint8Array(n);crypto.getRandomValues(b);return b64(b)};
async function digest(s){return b64(await crypto.subtle.digest("SHA-256",enc.encode(s)))}
async function hash(p,s=random(16)){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);const v=await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64(s),iterations:210000,hash:"SHA-256"},k,256);return {salt:s,hash:b64(v)}}
async function verify(p,s,h){return (await hash(p,s)).hash===h}
const tokenFrom=r=>(r.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("veyro_session="))?.slice(14)||null;
const cookie=t=>`veyro_session=${t}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`;
async function parse(r){try{return await r.json()}catch{return {}}}
async function me(r,e){const t=tokenFrom(r);if(!t)return null;return e.DB.prepare("SELECT users.id,users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?").bind(await digest(t),Date.now()).first()}
async function api(r,e){
 const u=new URL(r.url),p=u.pathname,m=r.method;
 if(!e.DB)return json({error:"D1 binding DB is missing."},500);
 if(m==="GET"&&p==="/api/health")return json({ok:true});
 if(m==="POST"&&(p==="/api/signup"||p==="/api/login")){
  const b=await parse(r),name=(b.username||"").trim(),pass=b.password||"";
  if(!/^[a-zA-Z0-9_]{3,20}$/.test(name))return json({error:"Username must be 3–20 letters, numbers, or underscores."},400);
  if(typeof pass!=="string"||pass.length<10||pass.length>128)return json({error:"Password must be 10–128 characters."},400);
  let user;
  if(p.endsWith("signup")){const h=await hash(pass),id=random(18);try{await e.DB.prepare("INSERT INTO users(id,username,password_salt,password_hash,created_at) VALUES(?,?,?,?,?)").bind(id,name,h.salt,h.hash,Date.now()).run()}catch{return json({error:"That username may already be taken."},409)}user={id,username:name};}
  else{user=await e.DB.prepare("SELECT id,username,password_salt,password_hash FROM users WHERE username=? COLLATE NOCASE").bind(name).first();if(!user||!(await verify(pass,user.password_salt,user.password_hash)))return json({error:"Incorrect username or password."},401)}
  const t=random(32);await e.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(t),user.id,Date.now()+604800000).run();
  return json({ok:true},200,{"Set-Cookie":cookie(t)});
 }
 if(m==="POST"&&p==="/api/logout"){const t=tokenFrom(r);if(t)await e.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(t)).run();return json({ok:true},200,{"Set-Cookie":"veyro_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"})}
 const user=await me(r,e);
 if(p==="/api/me"&&m==="GET")return user?json({username:user.username}):json({error:"Not signed in."},401);
 if(!user)return json({error:"Please log in first."},401);
 if(p==="/api/rooms"&&m==="GET"){const x=await e.DB.prepare("SELECT id,name,is_private FROM rooms WHERE is_private=0 OR owner_id=? ORDER BY created_at").bind(user.id).all();return json({rooms:x.results})}
 if(p==="/api/rooms"&&m==="POST"){const b=await parse(r),name=(b.name||"").trim(),pass=b.password||"";if(!/^[a-zA-Z0-9 _-]{2,32}$/.test(name))return json({error:"Room name must be 2–32 letters, numbers, spaces, _ or -."},400);if(pass&&(typeof pass!=="string"||pass.length<8||pass.length>128))return json({error:"Room password must be 8–128 characters."},400);const id=random(12),h=pass?await hash(pass):{salt:null,hash:null};await e.DB.prepare("INSERT INTO rooms(id,name,owner_id,is_private,password_salt,password_hash,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,name,user.id,pass?1:0,h.salt,h.hash,Date.now()).run();return json({room:{id,name,is_private:!!pass}})}
 const mt=p.match(/^\/api\/rooms\/([A-Za-z0-9_-]+)\/(join|messages)$/);
 if(mt){const room=await e.DB.prepare("SELECT * FROM rooms WHERE id=?").bind(mt[1]).first();if(!room)return json({error:"Room not found."},404);
  if(mt[2]==="join"&&m==="POST"){if(room.is_private){const b=await parse(r);if(!(await verify(b.password||"",room.password_salt,room.password_hash)))return json({error:"Wrong room password."},403)}await e.DB.prepare("INSERT OR IGNORE INTO room_members(room_id,user_id,joined_at) VALUES(?,?,?)").bind(room.id,user.id,Date.now()).run();return json({ok:true})}
  const member=await e.DB.prepare("SELECT 1 FROM room_members WHERE room_id=? AND user_id=?").bind(room.id,user.id).first();if(!member)return json({error:"Join this room first."},403);
  if(mt[2]==="messages"&&m==="GET"){const x=await e.DB.prepare("SELECT messages.id,messages.body,messages.created_at,users.username FROM messages JOIN users ON users.id=messages.user_id WHERE messages.room_id=? ORDER BY messages.created_at DESC LIMIT 100").bind(room.id).all();return json({messages:x.results.reverse()})}
  if(mt[2]==="messages"&&m==="POST"){const b=await parse(r),text=(b.body||"").trim();if(!text||text.length>1000)return json({error:"Message must be 1–1000 characters."},400);const n=await e.DB.prepare("SELECT COUNT(*) n FROM messages WHERE user_id=? AND created_at>?").bind(user.id,Date.now()-5000).first();if(n.n>=5)return json({error:"Please slow down before sending more messages."},429);await e.DB.prepare("INSERT INTO messages(id,room_id,user_id,body,created_at) VALUES(?,?,?,?,?)").bind(random(12),room.id,user.id,text,Date.now()).run();return json({ok:true})}
 }
 return json({error:"Not found."},404);
}
export default {async fetch(r,e){try{const u=new URL(r.url);if(u.pathname.startsWith("/api/"))return await api(r,e);return e.ASSETS.fetch(r)}catch(err){return json({error:"Server error. Check Worker logs."},500)}}};