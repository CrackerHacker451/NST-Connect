import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const env=process.env, username=env.ADMIN_USERNAME;
const [salt,hash]=(env.ADMIN_PASSWORD_HASH||'').split(':');
if (!username||!/^[a-f0-9]{32}$/.test(salt||'')||!/^[a-f0-9]{128}$/.test(hash||'')) { console.error('Run npm run setup first (or supply ADMIN_USERNAME and ADMIN_PASSWORD_HASH).'); process.exit(1); }
const db=new DatabaseSync(env.DB_PATH||'./directory.sqlite');
db.exec("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS profiles (id INTEGER PRIMARY KEY, name TEXT NOT NULL, usn TEXT NOT NULL UNIQUE, program TEXT NOT NULL, batch TEXT NOT NULL, bio TEXT NOT NULL, socials TEXT NOT NULL, contact TEXT NOT NULL, show_usn INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed TEXT);");
if(!db.prepare('PRAGMA table_info(profiles)').all().some(c=>c.name==='photo'))db.exec("ALTER TABLE profiles ADD COLUMN photo TEXT NOT NULL DEFAULT ''");
const assets=new Map([['/','index.html'],['/admin','index.html'],['/admin/','index.html'],['/style.css','style.css'],['/app.js','app.js']]);
const mime={html:'text/html; charset=utf-8',css:'text/css; charset=utf-8',js:'text/javascript; charset=utf-8'};
const sessions=new Map(), limits=new Map(), secure=env.COOKIE_SECURE==='1', ttl=8*60*60*1000;
function clean(s,max){return typeof s==='string'?s.trim().slice(0,max+1):'';}
function fail(status,message){const e=new Error(message);e.status=status;throw e;}
function json(res,status,body){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(body));}
function session(req){const token=(req.headers.cookie||'').match(/(?:^|;\s*)nst_admin=([a-f0-9]{64})(?:;|$)/)?.[1];const s=sessions.get(token);if(s&&s.expires>Date.now())return {token,...s};if(token)sessions.delete(token);return null;}
function cookie(res,value,maxAge){res.setHeader('Set-Cookie','nst_admin='+value+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+maxAge+(secure?'; Secure':''));}
function rate(req,key,max,window){const ip=req.socket.remoteAddress||'unknown';const k=key+':'+ip;const now=Date.now();let v=limits.get(k);if(!v||v.until<=now)v={count:0,until:now+window};v.count++;limits.set(k,v);if(v.count>max)fail(429,'Too many requests. Please try again later.');}
setInterval(()=>{const now=Date.now();for(const [k,v] of limits)if(v.until<now)limits.delete(k);for(const [k,v] of sessions)if(v.expires<now)sessions.delete(k);},60000).unref();
async function body(req){if(!req.headers['content-type']?.startsWith('application/json'))fail(415,'JSON required.');let size=0;const chunks=[];for await(const c of req){size+=c.length;if(size>7100000)fail(413,'Request too large.');chunks.push(c);}try{const b=JSON.parse(Buffer.concat(chunks).toString());if(!b||typeof b!=='object'||Array.isArray(b))throw Error();return b;}catch{fail(400,'Invalid request.');}}
const domains={instagram:['instagram.com','www.instagram.com'],linkedin:['linkedin.com','www.linkedin.com','in.linkedin.com'],github:['github.com','www.github.com'],x:['x.com','www.x.com','twitter.com','www.twitter.com']};
function validate(b){
const name=clean(b.name,80),usn=clean(b.usn,24).toUpperCase(),program=clean(b.program,60),batch=clean(b.batch,20),bio=clean(b.bio,240),contact=clean(b.contact,100);
if(name.length<2||name.length>80||!/[\p{L}]/u.test(name))fail(400,'Enter a valid full name.');
if(!/^[A-Z0-9-]{5,24}$/.test(usn))fail(400,'Enter a valid USN (5–24 letters, numbers or hyphens).');
if(!program||!batch||program.length>60||batch.length>20||bio.length>240||contact.length>100)fail(400,'Enter a program and batch and check field lengths.');
if(contact&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact))fail(400,'Enter a valid email address.');
if(b.consent!==true)fail(400,'Your consent is required.');
const photo=b.photo;if(typeof photo!=='string'||photo.length>6990600||!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(photo))fail(400,'A valid profile photo is required.');
const bytes=Buffer.from(photo.split(',')[1],'base64');if(bytes.length>5242880||bytes.length<4||bytes[0]!==255||bytes[1]!==216||bytes[bytes.length-2]!==255||bytes[bytes.length-1]!==217)fail(400,'Invalid JPEG photo.');
const socials={};for(const [key,hosts] of Object.entries(domains)){const val=clean(b.socials?.[key],300);if(!val)continue;let u;try{u=new URL(val);}catch{fail(400,'Enter a complete HTTPS '+key+' profile URL.');}if(val.length>300||u.protocol!=='https:'||!hosts.includes(u.hostname)||u.username||u.password||u.port||u.pathname==='/'||u.search||u.hash)fail(400,'Enter a clean HTTPS '+key+' profile URL without tracking parameters.');socials[key]=u.href;}
return {photo,name,usn,program,batch,bio,contact,socials,show_usn:b.show_usn===true?1:0};}
function publicProfile(r){return {id:r.id,photo:r.photo?'/api/photo/'+r.id:null,name:r.name,usn:r.show_usn?r.usn:null,program:r.program,batch:r.batch,bio:r.bio,socials:JSON.parse(r.socials)};}
function adminProfile(r){return {...r,photo:r.photo?'/api/photo/'+r.id:null,socials:JSON.parse(r.socials)};}
const server=http.createServer(async(req,res)=>{
res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");if(secure)res.setHeader('Strict-Transport-Security','max-age=31536000');
try{const url=new URL(req.url,'http://localhost'),path=url.pathname,method=req.method;
if(method==='GET'&&assets.has(path)){const f=assets.get(path);res.writeHead(200,{'Content-Type':mime[f.split('.').pop()],'Cache-Control':'no-cache'});return res.end(readFileSync(fileURLToPath(new URL('./public/'+f,import.meta.url))));}
if(!path.startsWith('/api/'))return json(res,404,{error:'Not found.'});
if(method!=='GET'){const origin=req.headers.origin;if(origin){let o;try{o=new URL(origin);}catch{fail(403,'Invalid origin.');}if(o.host!==req.headers.host||o.protocol!==(secure?'https:':'http:'))fail(403,'Invalid origin.');}if(req.headers['sec-fetch-site']==='cross-site')fail(403,'Cross-site request denied.');}
const pm=path.match(/^\/api\/photo\/(\d+)$/);if(pm&&method==='GET'){rate(req,'photo',120,60000);const r=db.prepare('SELECT photo,status FROM profiles WHERE id=?').get(Number(pm[1]));if(!r?.photo||(r.status!=='approved'&&!session(req)))fail(404,'Photo not found.');res.writeHead(200,{'Content-Type':'image/jpeg','Cache-Control':'no-store'});return res.end(Buffer.from(r.photo.split(',')[1],'base64'));}
if(path==='/api/search'&&method==='GET'){rate(req,'search',60,60000);const q=clean(url.searchParams.get('q'),80);const page=Math.min(10000,Math.max(1,parseInt(url.searchParams.get('page')||'1',10)||1));const size=30;if((q.length>0&&q.length<2)||q.length>80)return json(res,200,{profiles:[],page,hasMore:false});const like='%'+q.replace(/[\\%_]/g,'\\$&')+'%';const rows=db.prepare("SELECT id,name,usn,program,batch,bio,socials,show_usn,CASE WHEN photo<>'' THEN 1 ELSE 0 END AS photo FROM profiles WHERE status='approved' AND (?='' OR usn=? OR name LIKE ? ESCAPE '\\' COLLATE NOCASE) ORDER BY name COLLATE NOCASE,id LIMIT ? OFFSET ?").all(q,q.toUpperCase(),like,size+1,(page-1)*size);return json(res,200,{profiles:rows.slice(0,size).map(publicProfile),page,hasMore:rows.length>size});}
if(path==='/api/submit'&&method==='POST'){rate(req,'submit',5,3600000);const p=validate(await body(req));try{db.prepare('INSERT INTO profiles(name,usn,program,batch,bio,socials,contact,show_usn,photo) VALUES(?,?,?,?,?,?,?,?,?)').run(p.name,p.usn,p.program,p.batch,p.bio,JSON.stringify(p.socials),p.contact,p.show_usn,p.photo);}catch(e){if(e.code==='ERR_SQLITE_ERROR'&&String(e.message).includes('UNIQUE constraint'))fail(409,'A submission for this USN already exists. Contact the directory administrator for changes.');throw e;}return json(res,201,{message:'Your profile has been submitted for review.'});}
if(path==='/api/admin/login'&&method==='POST'){rate(req,'login',6,15*60*1000);const b=await body(req),user=clean(b.username,64),pass=typeof b.password==='string'&&b.password.length<=128?b.password:'';const supplied=scryptSync(pass,salt,64);if(!timingSafeEqual(supplied,Buffer.from(hash,'hex'))||user!==username)fail(401,'Incorrect username or password.');limits.delete('login:'+(req.socket.remoteAddress||'unknown'));const old=session(req);if(old)sessions.delete(old.token);const token=randomBytes(32).toString('hex'),csrf=randomBytes(32).toString('hex');sessions.set(token,{csrf,expires:Date.now()+ttl});cookie(res,token,ttl/1000);return json(res,200,{authenticated:true,csrf});}
if(path==='/api/admin/session'&&method==='GET'){const s=session(req);return json(res,200,{authenticated:!!s,...(s?{csrf:s.csrf}:{})});}
if(path.startsWith('/api/admin/')){const s=session(req);if(!s)fail(401,'Admin sign-in required.');if(method!=='GET'&&req.headers['x-csrf-token']!==s.csrf)fail(403,'Invalid security token.');
if(path==='/api/admin/logout'&&method==='POST'){sessions.delete(s.token);cookie(res,'',0);return json(res,200,{ok:true});}
if(path==='/api/admin/profiles'&&method==='GET'){const rows=db.prepare("SELECT id,name,usn,program,batch,bio,socials,contact,show_usn,status,created,reviewed,CASE WHEN photo<>'' THEN 1 ELSE 0 END AS photo FROM profiles ORDER BY created DESC,id DESC").all();return json(res,200,{profiles:rows.map(adminProfile)});}
const m=path.match(/^\/api\/admin\/profiles\/(\d+)$/);if(m&&method==='POST'){const b=await body(req);if(!['approved','rejected','pending','delete'].includes(b.status))fail(400,'Invalid review decision.');const id=Number(m[1]);if(b.status==='approved'&&!db.prepare('SELECT photo FROM profiles WHERE id=?').get(id)?.photo)fail(400,'A profile photo is required before approval.');const result=b.status==='delete'?db.prepare('DELETE FROM profiles WHERE id=?').run(id):db.prepare('UPDATE profiles SET status=?, reviewed=CURRENT_TIMESTAMP WHERE id=?').run(b.status,id);if(!result.changes)fail(404,'Profile not found.');return json(res,200,{ok:true});}}
return json(res,404,{error:'Not found.'});
}catch(e){if(!e.status)console.error(e);if(!res.headersSent)return json(res,e.status||500,{error:e.status?e.message:'Something went wrong. Please try again.'});res.end();}});
server.listen(Number(env.PORT||3000),env.HOST||'127.0.0.1',()=>console.log('NST Directory listening on http://'+(env.HOST||'127.0.0.1')+':'+server.address().port));
