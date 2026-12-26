from cryptography.fernet import Fernet, InvalidToken
import base64
import os, re, json, ssl, time, hmac, hashlib, imaplib, threading, secrets
from urllib.parse import parse_qsl,urlsplit
from email import policy
from email.parser import BytesParser
from flask import Flask, request, jsonify, Response
from bs4 import BeautifulSoup
app=Flask(__name__)
app.config["MAX_CONTENT_LENGTH"]=24576
TOKEN=os.environ["BOT_TOKEN"].strip()
if not TOKEN: raise RuntimeError("BOT_TOKEN required")
DOMAIN="flafy.aclclouds.online"
def vault(user):
    label=("wetterexx-mail/session/v1/"+str(user)).encode()
    return Fernet(base64.urlsafe_b64encode(hmac.digest(TOKEN.encode(),label,"sha256")))

lock=threading.Lock()
hits={}

def verify(raw):
    try:
        p=dict(parse_qsl(raw,strict_parsing=True))
        sig=p.pop("hash")
        check="\n".join(k+"="+p[k] for k in sorted(p))
        secret=hmac.digest(b"WebAppData",TOKEN.encode(),"sha256")
        if not hmac.compare_digest(sig,hmac.new(secret,check.encode(),"sha256").hexdigest()): return
        if not -30<=time.time()-int(p["auth_date"])<=3600: return
        uid=int(json.loads(p["user"])["id"])
        if uid>0: return uid
    except Exception: return

def allowed(key,n,seconds):
    now=time.monotonic()
    with lock:
        if len(hits)>3000:
            for k in list(hits):
                if not hits[k] or hits[k][-1]<now-600: del hits[k]
        row=hits[key]=[t for t in hits.get(key,[]) if t>now-seconds]
        if len(row)>=n:return False
        row.append(now)
        return True

def err(msg,status=400): return jsonify(error=msg),status

@app.after_request
def secure(resp):
    resp.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
    return resp

def fetch(c,uid,full=False):
    section="<0.1500000>" if full else ""
    key="" if full else "HEADER.FIELDS (FROM SUBJECT DATE)"
    status,rows=c.uid("fetch",str(uid),"(FLAGS BODY.PEEK["+key+"]"+section+")")
    if status!="OK":return
    for row in rows:
        if isinstance(row,tuple):
            m=BytesParser(policy=policy.default).parsebytes(row[1])
            data=dict(id=uid,subject=str(m.get("Subject") or "Без темы")[:250],sender=str(m.get("From") or "Без имени")[:180],date=str(m.get("Date") or "")[:55],unread=b"\\Seen" not in row[0],star=b"\\Flagged" in row[0])
            if full:
                plain=m.get_body(preferencelist=("plain",))
                html=m.get_body(preferencelist=("html",))
                urls=[]
                body=plain.get_content() if plain else ""
                if html:
                    tree=BeautifulSoup(html.get_content(),"html.parser")
                    if not body:body=tree.get_text("\n",strip=True)
                    urls=[a.get("href","") for a in tree.select("a[href]")]
                urls+=re.findall(r'https?://[^\s<>"\']+',body)
                links=[]
                for url in urls:
                    try:
                        u=urlsplit(url)
                        if u.scheme in ("http","https") and u.hostname and not u.username and len(url)<2048 and url not in links: links.append(url)
                    except ValueError: pass
                    if len(links)>=25: break
                data.update(body=body[:40000],links=links,cut=len(row[1])>=1500000 or len(body)>40000)
            return data

@app.post("/api")
def api():
    data=request.get_json(silent=True)
    if not isinstance(data,dict):return err("Ошибка запроса")
    user=verify(data.get("auth",""))
    if not user:return err("Открой почту заново из Telegram.",401)
    address=str(data.get("address","")).strip().lower()
    password=data.get("password")
    ticket=data.get("ticket")
    if ticket:
        try:
            address,password=json.loads(vault(user).decrypt(ticket.encode("ascii"),ttl=30*86400))
        except (InvalidToken,ValueError,TypeError,AttributeError):
            return err("Войди заново. Сохранённый вход недействителен.",410)
    if not re.fullmatch(r"[a-z0-9._+-]{1,64}@"+re.escape(DOMAIN),address) or not isinstance(password,str) or not re.fullmatch(r"[^\r\n\x00]{1,256}",password):
        return err("Проверь адрес и пароль.")
    action=data.get("action")
    if action not in ("list","open","star","unstar","unread"):return err("Неизвестное действие")
    if not allowed(("user",user),35,60) or not allowed(("box",address),60,60):return err("Слишком часто. Подожди минуту.",429)
    if not allowed(("login",user),6,300):return err("Слишком много попыток. Подожди 5 минут.",429)
    try:
        with imaplib.IMAP4_SSL("imap.foundermail.mx",993,ssl_context=ssl.create_default_context(),timeout=10) as c:
            try: c.login(address,password)
            except imaplib.IMAP4.abort:raise
            except imaplib.IMAP4.error:return err("Не удалось войти. Проверь адрес и пароль.",403)
            with lock:hits.pop(("login",user),None)
            if c.select("INBOX")[0]!="OK":return err("Входящие недоступны.")
            version=c.response("UIDVALIDITY")[1][0].decode()
            if action=="list":
                flag={"star":"FLAGGED","new":"UNSEEN"}.get(data.get("filter"),"ALL")
                status,rows=c.uid("search",None,flag)
                if status!="OK":return err("Не удалось загрузить список.")
                ids=[int(x) for x in rows[0].split()][::-1]
                before=int(data.get("before") or 0)
                page=[i for i in ids if not before or i<before]
                items=[fetch(c,i) for i in page[:12]]
                if not ticket:
                    ticket=vault(user).encrypt(json.dumps([address,password]).encode()).decode()
                return jsonify(ticket=ticket,address=address,items=[x for x in items if x],more=page[11] if len(page)>12 else 0,total=len(ids),version=version)
            mid=str(data.get("id",""))
            if not re.fullmatch("[1-9][0-9]{0,9}",mid) or version!=data.get("version"):return err("Обнови список писем.")
            item=fetch(c,int(mid),True) if action=="open" else {}
            if item is None:return err("Письмо недоступно.")
            flag="\\Seen" if action in ("unread","open") else "\\Flagged"
            op="+" if action in ("star","open") else "-"
            if c.uid("store",mid,op+"FLAGS.SILENT","("+flag+")")[0]!="OK":return err("Не удалось изменить отметку.")
            return jsonify(item)
    except Exception:return err("Почтовый сервер не ответил или письмо не удалось прочитать. Попробуй ещё раз.",502)

@app.get("/")
def index():
    nonce=secrets.token_hex(16)
    r=Response(PAGE.replace("NONCE",nonce),mimetype="text/html")
    r.headers["Content-Security-Policy"]="default-src 'none'; script-src 'nonce-"+nonce+"' https://telegram.org; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors https://web.telegram.org https://*.telegram.org"
    return r

PAGE=r'''<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Wetterexx Mail</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;color:#fafafa;background:#0a0a0a;font:16px/1.45 -apple-system,BlinkMacSystemFont,"Helvetica Neue",Arial,sans-serif;color-scheme:dark}
main{max-width:640px;margin:auto;padding:0 22px calc(28px + env(safe-area-inset-bottom))}
header,.row,.tabs,.bar,button,.check{display:flex;align-items:center}
header,.row,.bar{justify-content:space-between;gap:12px}
header{height:74px;border-bottom:1px solid #252525}
.brand{font-size:17px;font-weight:650;letter-spacing:-.7px;display:flex;align-items:center;gap:11px}
svg{width:21px;height:21px;flex-shrink:0;vertical-align:middle}
.brand svg{height:26px;width:33px}
button,input{font:inherit;color:inherit;border:none;background:none;min-width:0}
button{min-height:44px;cursor:pointer;padding:0;justify-content:center;gap:9px}
button:active{opacity:.55}button:disabled{opacity:.55}
.icon{width:44px;margin-right:-10px}
h1,h2,p{margin:0}h1{font-size:34px;letter-spacing:-1.55px;line-height:1.13;font-weight:600}
h2{font-size:23px;letter-spacing:-.75px;line-height:1.26;overflow-wrap:anywhere}
small,p,.muted{color:#aaa;font-size:14px;overflow-wrap:anywhere}
form{padding-top:clamp(34px,8vh,72px)}
form h1{margin-bottom:38px}
label{display:block;font-size:14px;margin:20px 0 8px;color:#ddd}
input:not([type=checkbox]){background:#151515;display:block;width:100%;border:1px solid #323232;border-radius:11px;padding:15px;outline:none}
input::placeholder{color:#868686}input:focus{border-color:#aaa!important}
.check{margin:20px 0 28px;gap:10px;width:fit-content}
.check input{width:18px;height:18px;accent-color:#fff;margin:0}
.secret{position:relative}.secret input{padding-right:52px!important}.secret button{position:absolute;top:3px;right:5px;width:44px;color:#bbb}
.primary{border-radius:11px;width:100%;background:#fafafa;color:#0a0a0a;min-height:53px;font-weight:600}
.note{font-size:13px;margin:18px 0;max-width:42ch}
.bar{margin:29px 0 4px}.bar h1{font-size:31px}
.tabs{gap:22px;border-bottom:1px solid #303030;margin-top:18px}
.tabs button{font-size:15px;color:#999;border-bottom:2px solid transparent;min-height:46px}
.tabs .on{color:white;border-color:white;font-weight:600}
.msg{display:block;width:100%;text-align:left;padding:17px 0 18px;border-bottom:1px solid #252525;line-height:1.35}
.clip{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.msg .clip{flex:1;min-width:0}.msg .subject{margin-top:5px;font-size:15px;color:#aaa}
.msg .fresh{font-weight:650}.msg .fresh:before{content:'';display:inline-block;background:white;width:7px;height:7px;border-radius:50%;margin:0 8px 2px 0}
.msg small{font-size:13px}.msg .fresh+.clip{color:#fff}
.link,.line{width:100%;justify-content:space-between;border-bottom:1px solid #282828;min-height:56px;overflow-wrap:anywhere;text-align:left}
.link{font-size:14px;padding:12px 0;text-decoration:underline}
.empty{padding:80px 0;text-align:center;color:#aaa}
article{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.62;padding:22px 0;border-top:1px solid #292929;margin-top:20px}
#note{font-size:14px;padding:14px 0;color:#ddd;overflow-wrap:anywhere}
#note:empty{display:none}
#view p{margin:10px 0 16px}
#view .detail{padding:22px 0}
body.loading:before{content:'';position:fixed;top:0;left:0;right:0;height:2px;background:#fff;animation:wait 1s infinite alternate}
@keyframes wait{from{opacity:.1}to{opacity:1}}
</style></head>
<body><main>
<header><div class="brand"><svg viewBox="0 0 38 26" fill="currentColor"><path d="M0 2h6l6 15L18 2h3l6 15 5-15h6l-9 22h-5l-5-13-5 13H9Z"/></svg>Wetterexx Mail</div><div id="actions"></div></header>
<div id="note" role="status"></div><div id="view"></div></main>
<script nonce="NONCE">
const tg=window.Telegram?.WebApp, el=id=>document.getElementById(id), v=el('view'), note=el('note'), actions=el('actions')
const shapes={eye:'M2 12Q12 -3 22 12Q12 27 2 12ZM15 12A3 3 0 1 1 9 12A3 3 0 1 1 15 12',hide:'M3 3L21 21M3 9L2 12Q9 21 16 17M8 6Q16 3 22 12L20 15',back:'M19 12H4M11 5L4 12L11 19',star:'M12 2L15 9L22 9.5L16.5 14.5L18 22L12 18L6 22L7.5 14.5L2 9.5L9 9Z',user:'M16 8A4 4 0 1 1 8 8A4 4 0 1 1 16 8M4 21Q4 14 12 14T20 21',refresh:'M20 5V11H14M20 11A8 8 0 1 0 19 16',link:'M5 19L19 5M7 5H19V17'}
function icon(k,fill=false){return '<svg aria-hidden="true" viewBox="0 0 24 24" fill="'+(fill?'currentColor':'none')+'" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+shapes[k]+'"/></svg>'}
function button(title,fn,cls='',glyph=''){let b=document.createElement('button');b.type='button';b.className=cls;b.onclick=()=>{if(!busy)fn()};b.setAttribute('aria-label',title);if(glyph)b.innerHTML=icon(glyph);else b.textContent=title;return b}
let ticket='',address='',busy=false,items=[],version='',more=0,filter='all',page='',saved=false,epoch=0
const key='wm_session_'+String(tg?.initDataUnsafe?.user?.id||'local')
function secure(method,value){
 return new Promise((resolve,reject)=>{
  const api=tg?.SecureStorage
  if(!api||!tg.isVersionAtLeast('9.0'))return reject()
  let timer=setTimeout(()=>reject(),2500)
  const cb=(err,res)=>{clearTimeout(timer);if(err||res===false)reject();else resolve(res)}
  if(method==='setItem')api.setItem(key,value,cb);else api[method](key,cb)
 })
}
function local(k){try{return localStorage.getItem(k)}catch{return null}}
function mark(k,x){try{if(x)localStorage.setItem(k,x);else localStorage.removeItem(k);return true}catch{return false}}
async function readTicket(){
 const mode=local(key+'_mode')
 if(mode==='out')return ''
 if(mode==='local')return local(key)||''
 try{return await secure('getItem')||''}catch{return local(key)||''}
}
async function remember(){
 try{await secure('setItem',ticket);mark(key,null);mark(key+'_mode','native');return true}
 catch{return mark(key,ticket)&&mark(key+'_mode','local')}
}
async function forget(){
 const prev=local(key+'_mode')
 mark(key+'_mode','out');mark(key,null)
 if(prev!=='local'){try{await secure('removeItem')}catch{return false}}
 return true
}
function show(where,html){
 page=where;note.textContent='';actions.replaceChildren();v.innerHTML=html;scrollTo(0,0)
 if(ticket&&where!=='settings')actions.append(button('Аккаунт',account,'icon','user'))
 if(tg?.BackButton){if(['letter','settings'].includes(where))tg.BackButton.show();else tg.BackButton.hide()}
}
function back(){if(!busy&&ticket)inbox()}
async function logout(){
 busy=true;epoch++;ticket='';address='';items=[];more=0;version='';filter='all';saved=false
 show('exit','<p>Выходим…</p>');const ok=await forget();busy=false;login()
 if(!ok)note.textContent='Не удалось подтвердить очистку хранилища Telegram. Проверь вход после закрытия.'
}
function login(){
 show('login',`<form><h1>Вход в почту</h1><label for="addr">Адрес почты</label><input id="addr" placeholder="name@flafy.aclclouds.online" type="email" autocomplete="username" autocapitalize="none" spellcheck="false" required><label for="pw">Пароль</label><div class="secret"><input id="pw" autocomplete="current-password" type="password" placeholder="Введите пароль" required><button type="button" aria-label="Показать пароль">${icon('eye')}</button></div><label class="check"><input id="keep" type="checkbox" checked>Запомнить на 30 дней</label><button class="primary">Войти</button><p class="note">На чужом устройстве отключи сохранение входа.</p></form>`)
 const field=el('pw'),eye=v.querySelector('.secret button')
 eye.onclick=()=>{const hide=field.type==='text';field.type=hide?'password':'text';eye.innerHTML=icon(hide?'eye':'hide');eye.setAttribute('aria-label',hide?'Показать пароль':'Скрыть пароль')}
 v.querySelector('form').onsubmit=e=>{e.preventDefault();if(!busy)load(false,{address:el('addr').value.trim(),password:field.value},el('keep').checked)}
}
async function request(action,data,done){
 if(busy)return
 busy=true;document.body.classList.add('loading');note.textContent=''
 const n=epoch,ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),35000)
 try{
 const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth:tg.initData,ticket,action,version,...data}),signal:ctl.signal})
 const result=await r.json()
 if(n!==epoch)return
 if(!r.ok){
  if(r.status===410||r.status===403){if(ticket)await logout()}
  throw Error(result.error||'Ошибка сервера')
 }
 await done(result)
 }catch(e){if(n===epoch||page==='login')note.textContent=e.name==='AbortError'?'Сервер долго отвечает. Попробуй ещё раз.':e.message}
 finally{busy=false;clearTimeout(timer);document.body.classList.remove('loading')}
}
function load(append=false,credentials=null,keep=false,tab=filter){
 request('list',{filter:tab,before:append?more:0,...credentials},async r=>{
  if(append&&version!==r.version){note.textContent='Обнови список';return}
  ticket=r.ticket;address=r.address;filter=tab
  items=append?items.concat(r.items):r.items;more=r.more;version=r.version
  if(credentials){el('pw').value='';saved=keep?await remember():false;if(!keep)await forget()}
  inbox()
  if(credentials&&keep&&!saved)note.textContent='Хранилище недоступно. Вход сохранён только до закрытия.'
 })
}
function shortDate(t){
 let d=new Date(t)
 if(isNaN(d))return ''
 return d.toLocaleString('ru-RU',d.toDateString()===new Date().toDateString()?{hour:'2-digit',minute:'2-digit'}:{day:'numeric',month:'short'})
}
function inbox(){
 show('inbox','<div class="bar"><h1>Входящие</h1></div><small class="clip" id="address"></small><div class="tabs"></div><div id="letters"></div>')
 el('address').textContent=address;v.querySelector('.bar').append(button('Обновить',()=>load(),'icon','refresh'))
 for(let [k,label] of [['all','Все'],['new','Новые'],['star','Избранное']])v.querySelector('.tabs').append(button(label,()=>load(false,null,false,k),filter===k?'on':''))
 if(!items.length)el('letters').innerHTML='<div class="empty">'+({all:'Пока нет писем',new:'Всё прочитано',star:'Нет избранных писем'}[filter])+'</div>'
 for(const item of items){
  const b=button(item.subject,()=>openMail(item),'msg')
  b.innerHTML='<div class="row"><span class="clip"></span><small></small></div><span class="clip subject"></span>'
  const name=b.querySelector('span');name.textContent=item.sender.replace(/\s*<[^>]+>$/,'').replace(/^"|"$/g,'')||item.sender
  if(item.unread)name.classList.add('fresh')
  b.querySelector('small').textContent=(item.star?'★  ':'')+shortDate(item.date);b.lastChild.textContent=item.subject
  el('letters').append(b)
 }
 if(more)v.append(button('Показать ещё',()=>load(true),'line'))
}
function openMail(m){
 request('open',{id:m.id},r=>{
  m.unread=false;m.star=r.star
  show('letter','<div class="row"></div><div class="detail"><h2></h2><p></p><small></small></div><article></article>')
  let star=button('Избранное',()=>request(m.star?'unstar':'star',{id:m.id},()=>{m.star=!m.star;star.innerHTML=icon('star',m.star)}),'icon','star')
  star.innerHTML=icon('star',m.star)
  v.querySelector('.row').append(button('‹  Входящие',back),star)
  v.querySelector('h2').textContent=r.subject;v.querySelector('p').textContent=r.sender;v.querySelector('small').textContent=r.date
  v.querySelector('article').textContent=r.body+(r.cut?'\nПоказана часть письма.':'')
  for(let url of r.links){let b=button(url,()=>{if(confirm('Открыть ссылку из письма?\n'+url))tg.openLink(url)},'link');b.insertAdjacentHTML('beforeend',icon('link'));v.append(b)}
  v.append(button('Отметить непрочитанным',()=>request('unread',{id:m.id},()=>{m.unread=true;inbox()}),'line'))
 })
}
function account(){
 show('settings','<div class="detail"><h2>Аккаунт</h2><p></p></div><div id="controls"></div><p class="note">Сброс пароля доступен владельцу в разделе Mailboxes на сайте FounderMail.</p>')
 actions.append(button('Назад',back));v.querySelector('p').textContent=address
 const toggle=button('',async()=>{busy=true;try{if(saved){await forget();saved=false}else saved=await remember();account();if(!saved)note.textContent='После закрытия понадобится пароль.'}finally{busy=false}},'line')
 toggle.textContent=saved?'Не запоминать вход':'Запомнить вход'
 el('controls').append(toggle,button('Выйти и забыть ящик',logout,'line'))
}
async function start(){
 if(!tg?.initData){show('blocked','<h2 class="detail">Открой Wetterexx Mail в Telegram</h2>');return}
 tg.ready();tg.expand();tg.BackButton?.onClick(back)
 if(tg.isVersionAtLeast?.('6.9')){tg.setHeaderColor('#0a0a0a');tg.setBackgroundColor('#0a0a0a')}
 show('restore','<p class="detail">Открываем почту…</p>')
 ticket=await readTicket()
 if(!ticket){login();return}
 saved=true;v.innerHTML='<p class="detail">Сохранённый вход</p>';v.append(button('Повторить загрузку',()=>load(),'line'),button('Войти в другой ящик',logout,'line'));load()
}
start()
</script></body></html>'''
