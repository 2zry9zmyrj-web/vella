// Сервер Vella: аккаунты и игры в Workers KV. Секрет Turnstile хранится только в Worker.
const enc=new TextEncoder(),MAX_GAME=18*1024*1024,SESSION_AGE=30*24*3600;
const response=(value,status=200,headers={})=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff',...headers}});
const fail=(message,status=400)=>response({error:message},status);
const clean=(value,max=120)=>String(value??'').trim().slice(0,max);
const nameOf=value=>clean(value,24).toLowerCase();
const hex=bytes=>[...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function digest(s){return hex(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function passwordHash(password,salt){const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:100000,hash:'SHA-256'},key,256))}
function cookie(request){return /(?:^|;\s*)vella_session=([a-f0-9]{64})(?:;|$)/.exec(request.headers.get('cookie')||'')?.[1]||null}
async function currentUser(request,env){const token=cookie(request);if(!token)return null;const session=await env.VELLA_DATA.get('session:'+await digest(token),'json');if(!session)return null;return session}
async function sessionFor(user,env){const token=hex(crypto.getRandomValues(new Uint8Array(32)));await env.VELLA_DATA.put('session:'+await digest(token),JSON.stringify({id:user.id,username:user.username}),{expirationTtl:SESSION_AGE});return `vella_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_AGE}`}
async function turnstile(token,request,env){if(!env.TURNSTILE_SECRET||!env.TURNSTILE_SITE_KEY)return false;const body=new URLSearchParams({secret:env.TURNSTILE_SECRET,response:token,remoteip:request.headers.get('CF-Connecting-IP')||''});try{const result=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',body});return !!(await result.json()).success}catch{return false}}
const limits=new Map();async function limited(binding,key,env,max=8){if(binding)return (await binding.limit({key})).success;const now=Date.now(),old=limits.get(key),item=old&&old.until>now?old:{until:now+60000,count:0};if(item.count>=max)return false;item.count++;limits.set(key,item);if(limits.size>5000){for(const [k,v] of limits)if(v.until<=now)limits.delete(k);while(limits.size>5000)limits.delete(limits.keys().next().value)}return true}

// Проверяем каждый элемент ZIP до записи в KV: формат, пути и общий размер.
function readGameManifest(bytes){
 const v=new DataView(bytes),u=new Uint8Array(bytes),decoder=new TextDecoder('utf-8',{fatal:true}),files=new Map();
 let pos=0,count=0,total=0;
 while(pos+30<=u.length&&v.getUint32(pos,true)===0x04034b50){
  const flags=v.getUint16(pos+6,true),method=v.getUint16(pos+8,true),size=v.getUint32(pos+18,true),plain=v.getUint32(pos+22,true),length=v.getUint16(pos+26,true),extra=v.getUint16(pos+28,true);
  if(method||flags&8||size!==plain||length<1||length>200||++count>2000)throw Error('Неподдерживаемый архив игры');
  const begin=pos+30+length+extra,end=begin+size;
  if(begin>u.length||end>u.length||total+size>MAX_GAME)throw Error('Повреждённый архив игры');
  let path;try{path=decoder.decode(u.slice(pos+30,pos+30+length))}catch{throw Error('Неверное имя файла')}
  if(files.has(path)||!/^game\.json$|^media\/[a-z0-9_-]{8,120}$/i.test(path))throw Error('Недопустимый путь в архиве');
  files.set(path,{begin,size});total+=size;pos=end;
 }
 if(!files.has('game.json')||pos+22>u.length||v.getUint32(pos,true)!==0x02014b50&&v.getUint32(pos,true)!==0x06054b50)throw Error('Неполный архив игры');
 const meta=files.get('game.json');if(meta.size>2*1024*1024)throw Error('Манифест слишком большой');
 let data;try{data=JSON.parse(decoder.decode(u.slice(meta.begin,meta.begin+meta.size)))}catch{throw Error('Повреждённый JSON игры')}
 if(data?.format!=='vella-game'||data.formatVersion!==1||!data.game||data.game.gameId!==data.gameId||!Array.isArray(data.game.nodes)||data.game.nodes.length>2000||!Number.isInteger(data.release)||data.release<1||!/^[a-z0-9_-]{8,120}$/i.test(data.gameId))throw Error('Неверная структура игры');
 const required=new Set();for(const n of data.game.nodes){if(n.mediaId)required.add(n.mediaId);if(n.imageId)required.add(n.imageId);for(const t of n.audio||[])if(t.mediaId)required.add(t.mediaId)}for(const key of ['imageId','videoId','audioId','logoId'])if(data.game.menu?.[key])required.add(data.game.menu[key]);
 for(const id of required)if(typeof id!=='string'||!files.has('media/'+id))throw Error('В игре отсутствует медиафайл');
 return data;
}
async function owned(env,user){const list=await env.VELLA_DATA.list({prefix:'own:'+user.id+':',limit:100});const records=await Promise.all(list.keys.map(x=>env.VELLA_DATA.get('game:'+x.name.split(':').pop(),'json')));return records.filter(Boolean)}
async function catalog(env,query){const list=await env.VELLA_DATA.list({prefix:'public:',limit:60,cursor:query.get('cursor')||undefined}),q=clean(query.get('q'),80).toLowerCase(),author=nameOf(query.get('user'));const records=await Promise.all(list.keys.map(x=>env.VELLA_DATA.get('game:'+x.name.slice(7),'json')));return{games:records.filter(x=>x&&x.visibility==='public'&&(!q||[x.title,x.description,x.genre,x.author].some(y=>String(y).toLowerCase().includes(q)))&&(!author||x.author===author)).map(gameInfo),cursor:list.list_complete?null:list.cursor}}
function gameInfo(x){return{id:x.id,title:x.title,description:x.description,genre:x.genre,author:x.author,visibility:x.visibility,release:x.release,size:x.size,updated:x.updated}}

const oauthCookie='__Host-vella_oauth';
const oauthClear=oauthCookie+'=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0';
function oauthRedirect(location,cookies=[]){const headers=new Headers({'location':location,'cache-control':'no-store','referrer-policy':'no-referrer'});for(const value of cookies)headers.append('set-cookie',value);return new Response(null,{status:303,headers})}
const randomHex=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
async function googleAuth(request,env,url){
 if(!env.GOOGLE_CLIENT_ID||!env.GOOGLE_CLIENT_SECRET)return fail('Вход через Google ещё не настроен',503);
 if(request.method!=='GET')return fail('Метод не поддерживается',405);
 const redirectUri=url.origin+'/api/auth/google/callback';
 if(url.pathname==='/api/auth/google'){
  const state=randomHex(),verifier=randomHex();
  const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(verifier)));
  const challenge=btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  const target=new URL('https://accounts.google.com/o/oauth2/v2/auth');
  target.search=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,redirect_uri:redirectUri,response_type:'code',scope:'openid email profile',state,code_challenge:challenge,code_challenge_method:'S256',prompt:'select_account'}).toString();
  return oauthRedirect(target.toString(),[`${oauthCookie}=${state}.${verifier}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`]);
 }
 const bad=()=>oauthRedirect('/?auth=google_error',[oauthClear]);
 const match=/(?:^|;\s*)__Host-vella_oauth=([a-f0-9]{64})\.([a-f0-9]{64})(?:;|$)/.exec(request.headers.get('cookie')||'');
 const code=url.searchParams.get('code');if(!match||url.searchParams.get('state')!==match[1]||!code||url.searchParams.has('error'))return bad();
 try{
  const tokenRes=await fetch('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,code,redirect_uri:redirectUri,grant_type:'authorization_code',code_verifier:match[2]})});
  if(!tokenRes.ok)return bad();const tokens=await tokenRes.json();if(typeof tokens.access_token!=='string')return bad();
  const profileRes=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers:{authorization:'Bearer '+tokens.access_token}});
  if(!profileRes.ok)return bad();const profile=await profileRes.json();if(typeof profile.sub!=='string'||!profile.sub||profile.email_verified!==true)return bad();
  // Use Google's stable subject, not a mutable email, and never auto-link local accounts.
  const username='g_'+(await digest(profile.sub)).slice(0,22),key='user:'+username;
  let account=await env.VELLA_DATA.get(key,'json');
  if(account&&account.googleSub!==profile.sub)return bad();
  if(!account){account={id:'google-'+await digest(profile.sub),username,googleSub:profile.sub,created:Date.now()};await env.VELLA_DATA.put(key,JSON.stringify(account));}
  return oauthRedirect('/?auth=google_ok',[oauthClear,await sessionFor(account,env)]);
 }catch(e){console.error('Google sign-in failed',e?.name||'Error');return bad()}
}

async function router(request,env){if(!env.VELLA_DATA)return fail('Серверное хранилище не подключено',503);const url=new URL(request.url),path=url.pathname,method=request.method;if(method!=='GET'&&method!=='HEAD'){if(request.headers.get('x-vella-client')!=='1')return fail('Недопустимый запрос',403);const origin=request.headers.get('origin');if(origin&&origin!==url.origin)return fail('Недопустимый источник',403)}
if(path==='/api/status'&&method==='GET')return response({ready:true,registration:!!(env.TURNSTILE_SECRET&&env.TURNSTILE_SITE_KEY),siteKey:env.TURNSTILE_SITE_KEY||'',maxGameBytes:MAX_GAME,google:!!(env.GOOGLE_CLIENT_ID&&env.GOOGLE_CLIENT_SECRET)});
if(path==='/api/auth/google'||path==='/api/auth/google/callback')return googleAuth(request,env,url);
const user=await currentUser(request,env);
if(path==='/api/register'&&method==='POST'){if(!env.TURNSTILE_SECRET||!env.TURNSTILE_SITE_KEY)return fail('Регистрация ещё не настроена',503);const ip=request.headers.get('CF-Connecting-IP')||'local';if(!await limited(env.AUTH_LIMIT,'register:'+ip,env,8))return fail('Слишком много попыток. Попробуй позже',429);const body=await request.json().catch(()=>({})),username=nameOf(body.username),password=String(body.password||'');if(username.startsWith('g_')||!/^[a-z0-9_]{3,24}$/.test(username)||password.length<6||password.length>128)return fail('Логин: 3–24 латинских символа; пароль: от 6 символов');if(!await turnstile(body.turnstile||'',request,env))return fail('Подтверди, что ты человек',403);if(await env.VELLA_DATA.get('user:'+username))return fail('Этот логин уже занят',409);const salt=hex(crypto.getRandomValues(new Uint8Array(16))),account={id:crypto.randomUUID(),username,salt,password:await passwordHash(password,salt),created:Date.now()};await env.VELLA_DATA.put('user:'+username,JSON.stringify(account));return response({user:{username}},201,{'set-cookie':await sessionFor(account,env)})}
if(path==='/api/login'&&method==='POST'){const ip=request.headers.get('CF-Connecting-IP')||'local';if(!await limited(env.AUTH_LIMIT,'login:'+ip,env,8))return fail('Слишком много попыток. Попробуй позже',429);const body=await request.json().catch(()=>({}));if(!await turnstile(body.turnstile||'',request,env))return fail('Подтверди, что ты человек',403);const username=nameOf(body.username),account=await env.VELLA_DATA.get('user:'+username,'json');if(!account||!account.password||String(body.password||'').length>128||await passwordHash(String(body.password||''),account.salt)!==account.password)return fail('Неверный логин или пароль',401);return response({user:{username}},200,{'set-cookie':await sessionFor(account,env)})}
if(path==='/api/logout'&&method==='POST'){const token=cookie(request);if(token)await env.VELLA_DATA.delete('session:'+await digest(token));return response({ok:true},200,{'set-cookie':'vella_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'})}
if(path==='/api/me'&&method==='GET')return response({user:user?{username:user.username}:null});
if(path==='/api/games'&&method==='GET'){if(url.searchParams.get('scope')==='mine'){if(!user)return fail('Войди в аккаунт',401);return response({games:(await owned(env,user)).map(gameInfo)})}return response(await catalog(env,url.searchParams))}
if(path.startsWith('/api/users/')&&method==='GET'){const username=nameOf(decodeURIComponent(path.slice(11))),account=await env.VELLA_DATA.get('user:'+username,'json');if(!account)return fail('Пользователь не найден',404);return response({username,games:(await catalog(env,new URLSearchParams({user:username}))).games})}
if(path==='/api/games'&&method==='POST'){if(!user)return fail('Войди в аккаунт',401);if(!request.headers.get('content-type')?.startsWith('multipart/form-data'))return fail('Неверный формат загрузки',415);if(!await limited(env.UPLOAD_LIMIT,'upload:'+user.id,env,3))return fail('Лимит загрузок. Попробуй позже',429);if(Number(request.headers.get('content-length'))>MAX_GAME+100000)return fail('Игра больше 18 МБ',413);const form=await request.formData(),file=form.get('file');if(!(file instanceof Blob)||file.size<50||file.size>MAX_GAME)return fail('Нужен файл .vella до 18 МБ',413);const bytes=await file.arrayBuffer();let manifest;try{manifest=readGameManifest(bytes)}catch(e){return fail(e.message,400)}const id=manifest.gameId,existing=await env.VELLA_DATA.get('game:'+id,'json');if(existing&&existing.owner!==user.id)return fail('Игра принадлежит другому пользователю',403);if(existing&&manifest.release<existing.release)return fail('Номер версии меньше опубликованного',409);const visibility=String(form.get('visibility')||'private');if(!['public','private','unlisted'].includes(visibility))return fail('Неверная видимость');const mine=await owned(env,user),count=mine.filter(x=>x.id!==id).length,publicCount=mine.filter(x=>x.id!==id&&x.visibility==='public').length,total=mine.filter(x=>x.id!==id).reduce((a,x)=>a+x.size,0);if(count>=5||visibility==='public'&&publicCount>=2||total+file.size>50*1024*1024)return fail('Достигнут лимит аккаунта: 5 игр, 2 публичные, 50 МБ',413);const day=new Date().toISOString().slice(0,10),dailyKey='upload-day:'+user.id+':'+day,daily=Number(await env.VELLA_DATA.get(dailyKey)||0);if(daily>=10)return fail('Не больше 10 загрузок за день',429);await env.VELLA_DATA.put(dailyKey,String(daily+1),{expirationTtl:172800});const blobKey='blob:'+id+':'+crypto.randomUUID(),meta={id,owner:user.id,author:user.username,title:clean(manifest.game.title,120),description:clean(form.get('description'),500),genre:clean(form.get('genre'),40),visibility,release:manifest.release,size:file.size,updated:Date.now(),blobKey};let committed=false;try{await env.VELLA_DATA.put(blobKey,bytes);await env.VELLA_DATA.put('game:'+id,JSON.stringify(meta));committed=true;await env.VELLA_DATA.put('own:'+user.id+':'+id,'1');if(visibility==='public')await env.VELLA_DATA.put('public:'+id,JSON.stringify(gameInfo(meta)));else await env.VELLA_DATA.delete('public:'+id);if(existing?.blobKey)await env.VELLA_DATA.delete(existing.blobKey).catch(()=>{});return response({game:gameInfo(meta)},201)}catch(e){if(!committed)await env.VELLA_DATA.delete(blobKey).catch(()=>{});throw e}}
const gameRoute=/^\/api\/games\/([a-z0-9_-]{8,120})(?:\/(download))?$/.exec(path);if(gameRoute){const id=gameRoute[1],meta=await env.VELLA_DATA.get('game:'+id,'json');if(!meta||meta.visibility==='private'&&meta.owner!==user?.id)return fail('Игра недоступна',404);if(method==='GET'&&gameRoute[2]==='download'){const bytes=await env.VELLA_DATA.get(meta.blobKey,'arrayBuffer');if(!bytes)return fail('Файл игры отсутствует',404);return new Response(bytes,{headers:{'content-type':'application/vnd.vella+zip','content-disposition':`attachment; filename="vella-${id}.vella"`,'cache-control':'no-store','x-content-type-options':'nosniff'}})}if(method==='GET'&&!gameRoute[2])return response({game:gameInfo(meta)});if(meta.owner!==user?.id)return fail('Нет доступа',403);if(method==='PATCH'&&!gameRoute[2]){const body=await request.json().catch(()=>({}));if(!['public','private','unlisted'].includes(body.visibility))return fail('Неверная видимость');if(body.visibility==='public'&&meta.visibility!=='public'&&(await owned(env,user)).filter(x=>x.visibility==='public').length>=2)return fail('Не больше двух публичных игр',413);meta.visibility=body.visibility;meta.description=clean(body.description,500);meta.genre=clean(body.genre,40);meta.updated=Date.now();await env.VELLA_DATA.put('game:'+id,JSON.stringify(meta));if(meta.visibility==='public')await env.VELLA_DATA.put('public:'+id,JSON.stringify(gameInfo(meta)));else await env.VELLA_DATA.delete('public:'+id);return response({game:gameInfo(meta)})}if(method==='DELETE'&&!gameRoute[2]){await env.VELLA_DATA.delete('public:'+id);await env.VELLA_DATA.delete('own:'+user.id+':'+id);await env.VELLA_DATA.delete('game:'+id);await env.VELLA_DATA.delete(meta.blobKey);return response({ok:true})}}
return fail('Адрес не найден',404)}
export default{async fetch(request,env){try{const url=new URL(request.url);if(url.pathname.startsWith('/api/'))return await router(request,env);return env.ASSETS.fetch(request)}catch(e){console.error('Vella server error',new URL(request.url).pathname,e?.name,e?.message);return fail('Ошибка сервера. Попробуй позже',500)}}};
