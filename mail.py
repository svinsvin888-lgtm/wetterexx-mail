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
    if not re.fullmatch(r"[a-z0-9._+-]{1,64}@"+re.escape(DOMAIN),address) or not isinstance(password,str) or not re.fullmatch(r"[^\r\n\x00]{1,256}",password):
        return err("Проверь адрес и пароль.")
    action=data.get("action")
    if action not in ("list","open","star","unstar","unread"):return err("Неизвестное действие")
    if not allowed(("user",user),35,60) or not allowed(("box",address),60,60):return err("Слишком часто. Подожди минуту.",429)
    if not allowed(("login",user),6,300):return err("Слишком много попыток. Подожди 5 минут.",429)
    try:
        with imaplib.IMAP4_SSL("imap.foundermail.mx",993,ssl_context=ssl.create_default_context(),timeout=10) as c:
            try: c.login(address,password)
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
                return jsonify(items=[x for x in items if x],more=page[11] if len(page)>12 else 0,total=len(ids),version=version)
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

PAGE=r'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Wetterexx Mail</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b0b0b;color:white;font:15px -apple-system,BlinkMacSystemFont,Arial,sans-serif}main{max-width:620px;margin:auto;padding:20px 21px 50px}header,.row{display:flex;align-items:center;justify-content:space-between;gap:8px}header{font-weight:850;letter-spacing:2px;font-size:13px;border-bottom:1px solid #292929;padding-bottom:18px}button,input{font:inherit;color:inherit;border:0;border-radius:14px;padding:14px;background:#1d1d1d;min-height:45px}button{cursor:pointer;font-weight:600}button:active{transform:scale(.97)}button:disabled{opacity:.5}.light{background:#fff;color:#111}.wide,input{width:100%}input{outline:none;border:1px solid #343434;background:#161616;padding:17px}input:focus{border-color:white}label{display:block;color:#b5b5b5;font-size:13px;margin:17px 0 8px}h1{font-size:35px;letter-spacing:-1.6px;margin:28px 0 8px}p,small{color:#aaa;line-height:1.55;overflow-wrap:anywhere}small{font-size:12px}#hero{display:block;width:100%;height:145px;margin:24px 0 0;background:radial-gradient(ellipse,#292929,transparent 70%)}.plain{background:none;color:#ccc;padding:10px;font-size:13px}.tabs{display:flex;gap:5px;margin:18px 0}.tabs button{flex:1;font-size:13px;padding:8px 4px}.msg{display:block;text-align:left;background:none;border-radius:0;border-bottom:1px solid #282828;padding:17px 0;width:100%}.clip{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}.msg span{margin-top:7px;font-size:15px}.msg small{font-weight:400}.msg .row{margin:0}.dot{display:inline-block;width:7px;height:7px;background:white;border-radius:50%;margin-right:7px}article{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.65;padding:20px 0}h2{overflow-wrap:anywhere;letter-spacing:-.6px}#notice{position:sticky;top:8px;background:#eee;color:#111;border-radius:12px;padding:12px;z-index:5}#notice:empty{display:none}.box{padding:16px;border:1px solid #333;border-radius:18px;margin:18px 0}.link{width:100%;text-align:left;overflow-wrap:anywhere;font-size:13px;margin:4px 0}#secret{display:flex;position:relative}#secret button{position:absolute;right:4px;top:4px}#pw{padding-right:95px}a{color:inherit}button:focus-visible{outline:2px solid white}
</style>
<main><header><span>◩　Wetterexx Mail</span><button class="plain" id="settings">Настройки</button></header><div id="notice" role="status"></div><div id="view"></div></main>
<script nonce="NONCE">
const tg=window.Telegram?.WebApp, v=document.querySelector('#view'), notice=document.querySelector('#notice'),settings=document.querySelector('#settings');
tg?.ready();tg?.expand();
let address='',pw='',items=[],filter='all',version='',more=0,total=0,busy=false,page='',epoch=0;
const text=(el,t)=>{el.textContent=t;return el};
function btn(t,fn,cl=''){let b=text(document.createElement('button'),t);b.className=cl;b.onclick=fn;return b}
function screen(name,markup){page=name;notice.textContent='';v.innerHTML=markup;scrollTo(0,0);settings.textContent=name==='settings'?'Назад':'Настройки'}
function logout(){epoch++;address='';pw='';items=[];more=0;filter='all';version='';login()}
function login(){
screen('login',`<svg id="hero" viewBox="0 0 340 150" aria-hidden="true"><g fill="none" stroke="#424242"><ellipse cx="170" cy="75" rx="157" ry="43" transform="rotate(-13 170 75)"/><ellipse cx="170" cy="75" rx="145" ry="56" transform="rotate(-13 170 75)"/></g><g transform="rotate(-12 170 75)"><rect x="114" y="46" width="130" height="82" rx="17" stroke="white" fill="#111"/><rect x="105" y="34" width="130" height="82" rx="17" fill="white"/><path d="M110 42L170 86L230 42M110 109L151 73M230 109L189 73" fill="none" stroke="#111" stroke-width="5"/></g></svg><h1>Вход в почту</h1><p>Открой свой ящик Wetterexx Mail в Telegram.</p><form><label for="addr">Электронная почта</label><input id="addr" type="email" placeholder="name@flafy.aclclouds.online" autocomplete="username" required><label for="pw">Пароль ящика</label><div id="secret"><input id="pw" type="password" autocomplete="current-password" required><button type="button" class="plain">Показать</button></div><button class="wide light" style="margin-top:20px">Войти　→</button></form><p><small>Данные для входа передаются серверу Wetterexx Mail для подключения к FounderMail. Не отправляй пароль в чат.</small></p>`);
const field=v.querySelector('#pw');v.querySelector('#secret button').onclick=e=>{field.type=field.type==='password'?'text':'password';e.target.textContent=field.type==='password'?'Показать':'Скрыть'};
v.querySelector('form').onsubmit=e=>{e.preventDefault();if(busy)return;address=v.querySelector('#addr').value.trim();pw=field.value;load(false,true)}
}
async function request(action,data,done){
 if(busy)return;busy=true;const id=epoch;notice.textContent='Загрузка…';
 try{const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth:tg.initData,address,password:pw,action,version,...data}),signal:AbortSignal.timeout(30000)});
 const result=await r.json();if(id!==epoch)return;if(!r.ok)throw Error(result.error||'Ошибка сервера');notice.textContent='';done(result)}
 catch(e){if(id===epoch)notice.textContent=e.message||'Нет соединения'}finally{busy=false}
}
function load(append=false,first=false){request('list',{filter,before:append?more:0},r=>{if(append&&version!==r.version){notice.textContent='Обнови список';return}items=append?items.concat(r.items):r.items;total=r.total;more=r.more;version=r.version;inbox()}).then(()=>{if(first&&page==='login'){pw='';address=''}})}
function inbox(){
 screen('inbox','<div class="row"><h1>Входящие</h1><div id="refresh"></div></div><small></small><div class="tabs"></div><div id="letters"></div>');
 text(v.querySelector('small'),address+' · '+total);v.querySelector('#refresh').append(btn('↻',()=>load()));
 for(const [k,t] of [['all','Все'],['new','Новые'],['star','Избранное']])v.querySelector('.tabs').append(btn(t,()=>{if(!busy){filter=k;load()}},filter===k?'light':''));
 if(!items.length)v.querySelector('#letters').innerHTML='<p class="box">Здесь пока нет писем</p>';
 for(const m of items){
 const b=btn('',()=>openMail(m),'msg');b.innerHTML='<div class="row"><small class="clip"></small><small></small></div><span class="clip"></span>';text(b.querySelector('small'),m.sender);text(b.querySelector('small:last-child'),m.star?'★':'');const title=text(b.querySelector('span'),m.subject);if(m.unread){let dot=document.createElement('i');dot.className='dot';title.prepend(dot)}else title.style.color='#aaa';v.querySelector('#letters').append(b)}
 if(more)v.append(btn('Ещё письма',()=>load(true),'wide'))
}
function openMail(m){request('open',{id:m.id},r=>{m.unread=false;screen('letter','<div class="row"></div><h2></h2><p></p><article></article>');let row=v.querySelector('.row');const star=btn(r.star?'★ Убрать':'☆ В избранное',()=>request(m.star?'unstar':'star',{id:m.id},()=>{m.star=!m.star;text(star,m.star?'★ Убрать':'☆ В избранное')}));
 row.append(btn('‹ Назад',()=>load(),'plain'),star);text(v.querySelector('h2'),r.subject);text(v.querySelector('p'),r.sender+' · '+r.date);text(v.querySelector('article'),r.body+(r.cut?'\n[Показана часть письма]':''));
 for(const link of r.links)v.append(btn('↗ '+link,()=>{if(confirm('Открыть ссылку из письма?\n'+link))tg.openLink(link)},'link'));
 v.append(btn('Отметить непрочитанным',()=>request('unread',{id:m.id},()=>{m.unread=true;inbox()}),'wide'))})}
settings.onclick=()=>{if(busy)return;if(page==='settings'){pw?inbox():login();return}screen('settings','<h1>Настройки</h1><div class="box"><b>Пароль ящика</b><p>Владелец ящика с доступом к панели FounderMail может сбросить пароль в Mailboxes. Выбери адрес и сброс пароля. Затем войди здесь заново.</p><p>Если доступа к панели нет, обратись к администратору почты. Старый пароль ему не нужен.</p></div>');if(pw)v.append(btn('Выйти из почты',logout,'light wide'))};
if(tg?.initData){login()}else{settings.hidden=true;screen('blocked','<h1>Wetterexx Mail</h1><p>Открой приложение кнопкой в Telegram.</p>')}
</script></html>'''
