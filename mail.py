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

def headers(c, ids):
    if not ids: return {}
    status,rows=c.uid("fetch",",".join(map(str,sorted(ids))),
                      "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
    if status!="OK": raise imaplib.IMAP4.error("header fetch failed")
    out={}
    for i,row in enumerate(rows):
        if not isinstance(row,tuple): continue
        meta,raw=row
        # Some IMAP servers return UID and FLAGS after the literal.
        if i+1<len(rows) and isinstance(rows[i+1],bytes) and not re.match(rb"^\d+ \(",rows[i+1]):
            meta+=b" "+rows[i+1]
        match=re.search(rb"\bUID +(\d+)\b",meta,re.I)
        if not match: raise imaplib.IMAP4.error("missing UID")
        uid=int(match[1])
        if uid not in ids: continue
        m=BytesParser(policy=policy.default).parsebytes(raw,headersonly=True)
        out[uid]=dict(id=uid,subject=str(m.get("Subject") or "Без темы")[:250],
            sender=str(m.get("From") or "Без имени")[:180],date=str(m.get("Date") or "")[:55],
            unread=b"\\seen" not in meta.lower(),star=b"\\flagged" in meta.lower())
    return out

def lists(c,tab,before):
    flags={"all":"ALL","new":"UNSEEN","star":"FLAGGED"}
    def search(k):
        status,rows=c.uid("search",None,flags[k])
        if status!="OK": raise imaplib.IMAP4.error("search failed")
        return sorted((int(x) for x in rows[0].split() if not before or int(x)<before),reverse=True)
    pages={tab:search(tab)} if before else {"all":search("all")}
    if not before and len(pages["all"])>12:
        for k in ("new","star"): pages[k]=search(k)
    found=headers(c,{uid for ids in pages.values() for uid in ids[:12]})
    if not before and len(pages)==1:
        for k,field in (("new","unread"),("star","star")):
            pages[k]=[uid for uid in pages["all"] if uid in found and found[uid][field]]
    return {k:dict(items=[found[uid] for uid in ids[:12] if uid in found],
                   more=ids[11] if len(ids)>12 else 0) for k,ids in pages.items()}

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

from urllib.request import Request, urlopen

def subscription(uid):
    body=json.dumps({"chat_id":"@wetterexx","user_id":uid}).encode()
    try:
        req=Request("https://api.telegram.org/bot"+TOKEN+"/getChatMember",
                    data=body,headers={"Content-Type":"application/json"})
        with urlopen(req,timeout=5) as response:
            result=json.load(response)
        if result.get("ok") is not True: return None
        member=result["result"]
        if member["user"]["id"]!=uid: return None
        status=member["status"]
        if status=="restricted":return member.get("is_member") is True
        if status in ("creator","administrator","member"):return True
        if status in ("left","kicked"):return False
    except Exception:
        return None

@app.post("/api")
def api():
    data=request.get_json(silent=True)
    if not isinstance(data,dict):return err("Ошибка запроса")
    user=verify(data.get("auth",""))
    if not user:return err("Открой почту заново из Telegram.",401)
    if not allowed(("check",user),60,60):return err("Слишком часто. Подожди минуту.",429)
    member=subscription(user)
    if member is None:
        return jsonify(gate=True,error="Не удалось проверить подписку. Попробуй ещё раз через минуту."),503
    if not member:
        return jsonify(gate=True,error="Чтобы открыть почту, подпишись на @wetterexx."),403
    if data.get("action")=="membership":return jsonify(ok=True)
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
                tab=data.get("filter","all")
                if tab not in ("all","new","star"):return err("Неизвестный раздел.")
                pages=lists(c,tab,int(data.get("before") or 0))
                if not ticket:
                    ticket=vault(user).encrypt(json.dumps([address,password]).encode()).decode()
                return jsonify(ticket=ticket,address=address,pages=pages,version=version)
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
:root{--ease:cubic-bezier(.2,.8,.2,1)}
main{position:relative;z-index:1}
header{height:92px;border:0;position:relative}
.brand{font-size:18px}
#ridge{position:absolute;bottom:0;left:-22px;width:calc(100% + 44px);height:83px;z-index:1;pointer-events:none}
#snow{position:fixed;inset:0;overflow:hidden;pointer-events:none;mask-image:linear-gradient(black,transparent 58%);-webkit-mask-image:linear-gradient(black,transparent 58%)}
#snow i{position:absolute;top:-6px;background:white;border-radius:100%;animation:fall linear infinite}
@keyframes fall{to{transform:translate(32px,62vh)}}
@keyframes enter{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
@keyframes reveal{from{opacity:0;transform:scale(.92)}to{opacity:1;transform:none}}
@keyframes drain{to{transform:scaleX(0)}}
@keyframes spin{to{transform:rotate(360deg)}}
button,input{transition:background .22s,color .22s,transform .28s var(--ease),opacity .22s,border-color .22s}
button:active{transform:scale(.965)}
.msg,.box{animation:enter .42s var(--ease) backwards}
.primary{border-radius:16px;margin:20px 0}
form{padding-top:32px}form h1{margin-bottom:26px}
.tabs .on{position:relative;border-color:transparent}
.tabs .on:after{content:'';position:absolute;bottom:-2px;inset-inline:0;height:2px;background:white;animation:reveal .32s var(--ease)}
#address{color:#bbb;max-width:100%;min-height:36px;font-size:14px}
#address:after{content:'⌄';padding-left:7px}
.box{justify-content:flex-start;gap:12px;font-size:14px;min-height:72px}
.box .clip{flex:1}
.avatar{display:grid;place-items:center;background:#242424;color:#fff;border-radius:50%;width:36px;height:36px;font-weight:bold;flex:none}
.current .avatar{background:white;color:black}
#actions .icon{border:1px solid #444;border-radius:50%;background:#111;width:40px;min-height:40px;margin:0}
.loading .bar svg{animation:spin 1s linear infinite}
#promo{position:fixed;inset:0;background:#1b1918;z-index:9;display:grid;place-items:center;transition:opacity .24s}
#promo div{text-align:center;animation:reveal .65s var(--ease)}
#promo .mascot{display:grid;place-items:center;font:normal min(43vw,29vh,180px)/1 "Apple Color Emoji",sans-serif;width:1em;height:1em;margin:0 auto 10px;animation:koalaIn .55s var(--ease) both}
#promo .mascot img{width:100%;display:block}
#promo .mascot span{display:none}
@supports (-webkit-touch-callout:none){#promo .mascot span{display:block}#promo .mascot img{display:none}}
@keyframes koalaIn{from{transform:translateY(12px);opacity:0}to{transform:none;opacity:1}}
#promo strong{display:block;line-height:1.1;color:#fff1dc}
#skip{z-index:1}
#promo strong{font-size:clamp(34px,10vw,50px);letter-spacing:-.06em}
#promo small{position:absolute;top:24px;left:22px}
#skip{position:absolute;top:12px;right:22px;font-size:14px}
#promo:after{content:'';position:absolute;bottom:calc(30px + env(safe-area-inset-bottom));background:#fff;width:132px;height:2px;animation:drain 2s linear forwards;transform-origin:left}
#promo.done{opacity:0;pointer-events:none}
@media(prefers-reduced-motion:reduce){*,:before,:after{animation:none!important;transition:none!important}#snow{display:none}}
:root{--bg:#0b1019;--ink:#f7f9ff;--dim:#aab7ca;--rule:#273040;--panel:#171f2d;--sky:#111c33;--low:#526581;--far:#354865;--fir:#172d39;--roof:#233049;--wall:#694449;--ice:#adc1de;--gold:#ffda8b;--moon:#fff3d4;--wire:#8190a4}
:root.day{--bg:#f8fafc;--ink:#142238;--dim:#536176;--rule:#d8e0ea;--panel:#edf2f8;--sky:#c3e3fb;--low:#ffedd5;--far:#aec9df;--fir:#24515a;--roof:#354e6b;--wall:#bd5147;--ice:#fff;--gold:#ffb74e;--moon:#fff9cb;--wire:#627a94}
body{background:var(--bg);color:var(--ink);overflow-x:hidden}
.day body{color-scheme:light}
header{height:clamp(150px,45vw,205px);align-items:flex-start;padding-top:12px;gap:6px;isolation:isolate}
.brand{height:44px;font-size:clamp(15px,4.6vw,19px);gap:8px;white-space:nowrap;margin-right:auto}
.brand svg{width:28px}
#ridge{height:100%;width:100%;left:0;overflow:visible}
#scene{position:absolute;inset:0 -22px;z-index:-1;background:linear-gradient(var(--sky) 32%,var(--low));overflow:hidden;border-radius:0 0 24px 24px}
#scene:after{content:'';position:absolute;inset:0;pointer-events:none;background:radial-gradient(ellipse at 68% 63%,#ffddb233,transparent 24%)}
#snow{position:absolute;z-index:3;mask-image:none;-webkit-mask-image:none}
#snow i{animation-name:drift}
@keyframes drift{to{transform:translate(24px,230px)}}
#actions .icon,#theme{border:1px solid #ffffff36;background:#ffffff12;width:40px;min-height:40px;border-radius:50%;margin:2px 0}
.day #actions .icon,.day #theme{background:#ffffff70}
#theme svg{width:20px;height:20px}
#theme .sun,.day #theme .moon{display:block}
#theme .moon,.day #theme .sun{display:none}
.day .stars{opacity:.12}
.bulb{animation:glow 2.4s ease-in-out infinite alternate}
@keyframes glow{from{opacity:.55}to{opacity:1}}
@keyframes float{50%{transform:translate(3px,-6px);opacity:.2}}
.smoke{animation:float 3s ease-in-out infinite}
body,header,#scene,#ridge *,#view *,#actions *,#theme,#note{transition:background-color .42s,color .38s,border-color .38s,fill .55s,opacity .28s,transform .33s var(--ease)}
#promo{color:white}#promo small{color:#bbb}
small,p,.muted,label,#note,.secret button,.empty,.msg .subject,#address,.tabs button{color:var(--dim)}
input:not([type=checkbox]),.avatar{background:var(--panel);color:var(--ink);border-color:var(--rule)}
input::placeholder{color:var(--dim)}
.check input{accent-color:var(--ink)}
.primary,.current .avatar,.msg .fresh:before{color:var(--bg);background:var(--ink)}
.tabs,.msg,.link,.line,article{border-color:var(--rule)}
.tabs .on,.msg .fresh+.clip{color:var(--ink)}
.tabs .on:after{background:var(--ink)}
.bar{margin-top:22px}
form{padding-top:23px}
#view{overflow-wrap:anywhere}
#view .msg{animation-duration:.22s}
#view .box{animation-duration:.45s}
#view .box:nth-child(2){animation-delay:55ms}
#view .box:nth-child(3){animation-delay:110ms}
#view button:active,#theme:active{transform:scale(.96)}
@media(max-width:355px){main{padding-inline:15px}#scene{inset-inline:-15px}.brand svg{width:23px}.tabs{gap:15px}}
@media(max-height:550px){header{height:114px}#ridge{height:80%}}
#scene{background:linear-gradient(#111c33 32%,#526581);border-radius:0}
#scene:before{z-index:0;content:'';position:absolute;inset:0;background:linear-gradient(#c3e3fb 32%,#ffedd5);opacity:0;transition:opacity .55s}
.day #scene:before{opacity:1}
#ridge{bottom:-1px;height:calc(100% + 1px)}
#scene:after{z-index:2;bottom:1px}
@media(max-height:550px){#ridge{height:80%}}
</style></head>
<body><div id="promo"><small>Реклама</small><button id="skip">Пропустить ›</button><div><span class="mascot" role="img" aria-label="Коала"><span aria-hidden="true">🐨</span><img alt="" src="data:image/webp;base64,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"></span><strong>FLAFYVPN</strong></div></div>
<main><header><div id="scene"><div id="snow" aria-hidden="true"></div>
<svg id="ridge" aria-hidden="true" viewBox="0 0 400 180" preserveAspectRatio="none">
<defs>
<g id="tree"><path fill="var(--fir)" d="M0 0L-10 21L-6 20L-15 33L-10 32L-20 48Q0 53 20 48L10 32L15 33L6 20L10 21Z"/><path fill="var(--ice)" d="M0 0L-8 16L-2 13L2 16L4 13L8 16ZM-7 22L-14 32L-4 28L1 31L8 28L14 32L8 22L6 25L0 22L-4 25ZM-12 36L-19 47L-10 43L-4 45L0 42L7 46L12 43L19 47L13 37L10 40L3 37L-4 40Z"/></g>
<g id="house"><path fill="var(--wall)" d="M0 20L22 1L44 20V43H0Z"/><path fill="var(--roof)" d="M30 12V3H37V18ZM-5 21L22 -3L49 21H41L22 5L3 21Z"/><path stroke="var(--ice)" stroke-width="5" stroke-linecap="round" fill="none" d="M-5 18L22 -5L49 18"/><path fill="var(--gold)" d="M6 24H14V34H6ZM30 24H38V34H30ZM19 13H25V19H19Z"/><path fill="var(--roof)" d="M18 42V26H26V42Z"/></g>
<path id="spark" d="M0 -6L1 -1L5 0L1 1L0 6L-1 1L-5 0L-1 -1Z"/>
</defs><g class="stars" fill="#fff"><use href="#spark" transform="translate(15 93) scale(.65)"/><use href="#spark" transform="translate(90 110) scale(.65)"/><use href="#spark" transform="translate(128 84) scale(.65)"/><use href="#spark" transform="translate(201 110) scale(.65)"/><use href="#spark" transform="translate(238 76) scale(.65)"/><use href="#spark" transform="translate(306 90) scale(.65)"/><use href="#spark" transform="translate(364 82) scale(.65)"/></g><circle cx="276" cy="102" r="25" fill="var(--moon)" opacity=".15"/><circle cx="276" cy="102" r="18" fill="var(--moon)"/>
<path fill="var(--far)" d="M0 124L62 99L99 126L150 105L171 121L220 98L268 126L327 101L400 128V180H0Z"/>
<path fill="var(--ice)" opacity=".6" d="M190 112L220 98L248 114L223 106L226 112L214 105ZM305 110L327 101L359 113L327 107L323 111L320 107Z"/><use href="#tree" transform="translate(0 134.28) scale(0.28)"/><use href="#tree" transform="translate(15 123.5) scale(0.5)"/><use href="#tree" transform="translate(30 112.72) scale(0.72)"/><use href="#tree" transform="translate(45 126.195) scale(0.44500000000000006)"/><use href="#tree" transform="translate(60 115.41499999999999) scale(0.665)"/><use href="#tree" transform="translate(75 128.89) scale(0.39)"/><use href="#tree" transform="translate(90 118.11) scale(0.6100000000000001)"/><use href="#tree" transform="translate(105 131.585) scale(0.335)"/><use href="#tree" transform="translate(120 120.80499999999999) scale(0.555)"/><use href="#tree" transform="translate(135 134.28) scale(0.28)"/><use href="#tree" transform="translate(150 123.5) scale(0.5)"/><use href="#tree" transform="translate(165 112.72) scale(0.72)"/><use href="#tree" transform="translate(180 126.195) scale(0.44500000000000006)"/><use href="#tree" transform="translate(195 115.41499999999999) scale(0.665)"/><use href="#tree" transform="translate(210 128.89) scale(0.39)"/><use href="#tree" transform="translate(225 118.11) scale(0.6100000000000001)"/><use href="#tree" transform="translate(240 131.585) scale(0.335)"/><use href="#tree" transform="translate(255 120.80499999999999) scale(0.555)"/><use href="#tree" transform="translate(270 134.28) scale(0.28)"/><use href="#tree" transform="translate(285 123.5) scale(0.5)"/><use href="#tree" transform="translate(300 112.72) scale(0.72)"/><use href="#tree" transform="translate(315 126.195) scale(0.44500000000000006)"/><use href="#tree" transform="translate(330 115.41499999999999) scale(0.665)"/><use href="#tree" transform="translate(345 128.89) scale(0.39)"/><use href="#tree" transform="translate(360 118.11) scale(0.6100000000000001)"/><use href="#tree" transform="translate(375 131.585) scale(0.335)"/><use href="#tree" transform="translate(390 120.80499999999999) scale(0.555)"/><use href="#tree" transform="translate(405 134.28) scale(0.28)"/><path fill="var(--ice)" d="M0 143Q80 127 180 145T400 135V180H0Z"/>
<path class="smoke" d="M196 113Q184 107 191 101T185 90" fill="none" stroke="white" opacity=".55" stroke-linecap="round" stroke-width="3"/><use href="#house" transform="translate(107 123) scale(0.75)"/><use href="#house" transform="translate(158 111) scale(1.1)"/><use href="#house" transform="translate(218 125) scale(0.78)"/><use href="#house" transform="translate(300 127) scale(0.65)"/><use href="#tree" transform="translate(4 83) scale(1.6)"/><use href="#tree" transform="translate(32 103) scale(1.25)"/><use href="#tree" transform="translate(59 79) scale(1.75)"/><use href="#tree" transform="translate(88 124) scale(0.8)"/><use href="#tree" transform="translate(145 126) scale(0.64)"/><use href="#tree" transform="translate(275 110) scale(1)"/><use href="#tree" transform="translate(342 101) scale(1.3)"/><use href="#tree" transform="translate(382 78) scale(1.7)"/><use href="#tree" transform="translate(404 110) scale(1.2)"/><path d="M36 135Q57 145 79 133M45 115Q60 123 72 114" fill="none" stroke="#f8d78a"/><path fill="#ffdd86" d="M59 69L61 75L68 75L63 79L65 86L59 82L53 86L55 79L50 75L57 75Z"/><circle cx="59" cy="100" r="2.6" fill="#ff5955"/><circle cx="48" cy="118" r="2.6" fill="#ffda75"/><circle cx="68" cy="116" r="2.6" fill="#ff5955"/><circle cx="55" cy="128" r="2.6" fill="#ffda75"/><circle cx="40" cy="136" r="2.6" fill="#ff5955"/><circle cx="65" cy="140" r="2.6" fill="#ffda75"/><circle cx="74" cy="136" r="2.6" fill="#ff5955"/><circle cx="53" cy="149" r="2.6" fill="#ffda75"/><path fill="var(--bg)" d="M0 150Q50 173 119 158T248 159T400 144V180H0Z"/>
<path d="M0 53Q100 88 200 53Q300 88 400 53" fill="none" stroke="var(--wire)" stroke-width="1.2"/><g transform="translate(10 56.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ff7770" style="animation-delay:-0.0s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(30 61.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffe393" style="animation-delay:-0.6s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(50 66.12)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#78d8c0" style="animation-delay:-1.2s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(70 68.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffbe65" style="animation-delay:-1.7999999999999998s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(90 70.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ff7770" style="animation-delay:-2.4s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(110 70.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffe393" style="animation-delay:-0.0s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(130 68.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#78d8c0" style="animation-delay:-0.6s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(150 66.12)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffbe65" style="animation-delay:-1.2s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(170 61.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ff7770" style="animation-delay:-1.7999999999999998s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(190 56.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffe393" style="animation-delay:-2.4s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(210 56.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#78d8c0" style="animation-delay:-0.0s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(230 61.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffbe65" style="animation-delay:-0.6s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(250 66.12)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ff7770" style="animation-delay:-1.2s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(270 68.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffe393" style="animation-delay:-1.7999999999999998s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(290 70.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#78d8c0" style="animation-delay:-2.4s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(310 70.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffbe65" style="animation-delay:-0.0s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(330 68.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ff7770" style="animation-delay:-0.6s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(350 66.12)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffe393" style="animation-delay:-1.2s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(370 61.92)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#78d8c0" style="animation-delay:-1.7999999999999998s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g><g transform="translate(390 56.33)"><path d="M0 0V5" stroke="var(--wire)" stroke-width="2"/><g class="bulb" fill="#ffbe65" style="animation-delay:-2.4s"><circle cy="7" r="7" opacity=".13"/><ellipse cy="7" rx="2.4" ry="3.6"/></g></g></svg></div><div class="brand"><svg viewBox="0 0 38 26" fill="currentColor"><path d="M0 2h6l6 15L18 2h3l6 15 5-15h6l-9 22h-5l-5-13-5 13H9Z"/></svg>Wetterexx Mail</div><button type="button" id="theme" aria-label="Сменить тему"><svg class="sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="4.3"/><path d="M12 2V4M12 20V22M2 12H4M20 12H22M5 5L6.5 6.5M17.5 17.5L19 19M5 19L6.5 17.5M17.5 6.5L19 5"/></svg><svg class="moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 14A9 9 0 0 1 10 4A8.8 8.8 0 1 0 20 14Z"/></svg></button><div id="actions"></div></header>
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
async function forget(){
 const prev=local(key+'_mode')
 mark(key+'_mode','out');mark(key,null)
 if(prev!=='local'){try{await secure('removeItem')}catch{return false}}
 return true
}
function show(where,html){
 const prior=page,oldTab=v.querySelector('.tabs .on')?.offsetLeft
 page=where;note.textContent='';actions.replaceChildren();v.innerHTML=html;scrollTo(0,0)
 if(!reduced.matches&&v.animate){
  const leaving=where==='inbox'&&['letter','settings'].includes(prior)
  const dx=leaving?-24:where==='settings'||where==='letter'?24:0
  const opts={duration:440,easing:'cubic-bezier(.17,.8,.2,1)'}
  v.getAnimations().forEach(a=>a.cancel())
  if(where!==prior)v.animate([{opacity:0,transform:'translate('+dx+'px,'+(dx?0:12)+'px)'},{opacity:1,transform:'none'}],opts)
  else if(where==='inbox')requestAnimationFrame(()=>{
    const current=v.querySelector('.tabs .on')
    if(current&&oldTab!=null&&'pseudoElement' in KeyframeEffect.prototype)current.animate([{transform:'translateX('+(oldTab-current.offsetLeft)+'px)'},{transform:'none'}],{...opts,pseudoElement:'::after'})
  })
 }
 if(where==='login'&&ticket)actions.append(button('Назад',account))
 else if(ticket&&where!=='settings'&&where!=='exit')actions.append(button('Аккаунт',account,'icon','user'))
 if(tg?.BackButton){if(['letter','settings'].includes(where)||(where==='login'&&ticket))tg.BackButton.show();else tg.BackButton.hide()}
}
function back(){if(!busy&&ticket){if(page==='login')account();else if(version)inbox();else switchTo(boxes.find(b=>b.ticket===ticket))}}
const promo=el('promo'),main=document.querySelector('main')
main.inert=true
function dismiss(){
 if(promo.classList.contains('done'))return
 promo.classList.add('done');main.inert=false;setTimeout(()=>promo.remove(),250)
}
el('skip').onclick=dismiss;setTimeout(dismiss,2000)
const reduced=matchMedia('(prefers-reduced-motion: reduce)')
const themeButton=el('theme'),themeKey='wetterexx_theme'
function syncColors(){
 const day=document.documentElement.classList.contains('day')
 themeButton.setAttribute('aria-label',day?'Тёмная тема':'Светлая тема')
 try{if(tg?.isVersionAtLeast?.('6.9')){tg.setHeaderColor(day?'#c3e3fb':'#111c33');tg.setBackgroundColor(day?'#f8fafc':'#0b1019')}}catch{}
}
document.documentElement.classList.toggle('day',local(themeKey)==='day')
syncColors()
themeButton.onclick=()=>{
 const light=document.documentElement.classList.toggle('day')
 mark(themeKey,light?'day':'night');syncColors()
 if(!reduced.matches&&themeButton.animate)themeButton.animate([{transform:'rotate(-65deg) scale(.8)'},{transform:'rotate(0) scale(1)'}],{duration:480,easing:'cubic-bezier(.15,.82,.25,1)'})
}
let snowy=local('winter')!=='off',boxes=[]
function snow(){
 const sky=el('snow');sky.replaceChildren()
 if(!snowy||reduced.matches)return
 for(let i=0;i<62;i++){
  const dot=document.createElement('i'),size=1+Math.random()*2.4
  dot.style.cssText='width:'+size+'px;height:'+size+'px;left:'+(Math.random()*108-8)+'%;opacity:'+size*.23+';animation-duration:'+(17/size)+'s;animation-delay:-'+Math.random()*30+'s'
  sky.append(dot)
 }
}
snow();reduced.addEventListener?.('change',snow)
async function persist(){
 const rows=boxes.filter(b=>b.keep)
 if(!rows.length)return local(key+'_mode')==='out'||await forget()
 const payload=JSON.stringify(rows.map(b=>[b.address,b.ticket]))
 if(local(key+'_mode')!=='local'){
  try{await secure('setItem',payload);mark(key,null);mark(key+'_mode','native');return true}catch{}
 }
 return mark(key,payload)&&mark(key+'_mode','local')
}
function restore(raw){
 if(!raw)return
 if(raw[0]!=='['){boxes=[{address:'',ticket:raw,keep:true}];return}
 try{
  boxes=JSON.parse(raw).filter(x=>Array.isArray(x)&&typeof x[0]==='string'&&typeof x[1]==='string'&&x[1]).map(([address,ticket])=>({address,ticket,keep:true}))
 }catch{boxes=[]}
}
function selectBox(box){
 pages={};stopSync()
 epoch++;ticket=box?.ticket||'';address=box?.address||'';saved=!!box?.keep
 items=[];more=0;version='';filter='all'
}
function switchTo(box){
 selectBox(box)
 show('restore','<div class="detail"><h2>Открываем почту…</h2><p></p></div>')
 v.querySelector('p').textContent=address
 const retry=document.createElement('div')
 retry.hidden=true;retry.id='retry'
 retry.append(button('Обновить',()=>load(),'line'),button('Мои ящики',account,'line'));v.append(retry)
 load()
}
async function logout(expired=false){
 busy=true
 boxes=boxes.filter(b=>b.ticket!==ticket)
 selectBox(boxes[0])
 show('exit','<p>Обновляем список…</p>')
 const ok=await persist();busy=false
 if(ticket)account();else login()
 if(expired)note.textContent='Вход в этот ящик истёк. Добавь его заново.'
 if(!ok)note.textContent='Не удалось обновить сохранённые ящики. Проверь хранилище Telegram.'
}
function account(){
 show('settings','<div class="detail"><h2>Мои ящики</h2></div><div id="boxes"></div><div id="controls"></div>')
 actions.append(button('Назад',back))
 for(const box of boxes){
  const active=box.ticket===ticket
  const b=button(box.address||'Сохранённая почта',()=>switchTo(box),'line box'+(active?' current':''))
  b.innerHTML='<span class="avatar"></span><span class="clip"></span><span></span>'
  b.firstChild.textContent=box.address.charAt(0).toUpperCase()||'W'
  b.children[1].textContent=box.address||'Сохранённая почта'
  b.lastChild.textContent=active?'✓':'›'
  el('boxes').append(b)
 }
 const toggle=button(saved?'Не запоминать этот ящик':'Запомнить на 30 дней',async()=>{
  busy=true
  const box=boxes.find(b=>b.ticket===ticket)
  box.keep=!saved
  if(await persist()){saved=box.keep;account()}else{box.keep=saved;note.textContent='Не удалось изменить настройку.'}
  busy=false
 },'line')
 el('controls').append(button('＋ Добавить ящик',login,'primary'),
 button(snowy?'Выключить снег':'Включить снег',()=>{snowy=!snowy;mark('winter',snowy?'on':'off');snow();account()},'line'),
 toggle,button('Выйти из выбранного ящика',()=>{if(confirm('Забыть '+address+' на этом устройстве?'))logout()},'line'))
}
function login(){
 show('login',`<form><h1>Вход в почту</h1><label for="addr">Адрес почты</label><input id="addr" placeholder="name@flafy.aclclouds.online" type="email" autocomplete="username" autocapitalize="none" spellcheck="false" required><label for="pw">Пароль</label><div class="secret"><input id="pw" autocomplete="current-password" type="password" placeholder="Введите пароль" required><button type="button" aria-label="Показать пароль">${icon('eye')}</button></div><label class="check"><input id="keep" type="checkbox" checked>Запомнить на 30 дней</label><button class="primary">Войти</button><p class="note">На чужом устройстве отключи сохранение входа.</p></form>`)
 if(ticket)v.querySelector("h1").textContent="Добавить ящик"
 const field=el('pw'),eye=v.querySelector('.secret button')
 eye.onclick=()=>{const hide=field.type==='text';field.type=hide?'password':'text';eye.innerHTML=icon(hide?'eye':'hide');eye.setAttribute('aria-label',hide?'Показать пароль':'Скрыть пароль')}
 v.querySelector('form').onsubmit=e=>{e.preventDefault();if(!busy)load(false,{address:el('addr').value.trim(),password:field.value},el('keep').checked,'all')}
}
let pages={},updated=0,pending=null
function stopSync(){
 pending?.abort();pending=null
}
function activate(tab){
 filter=tab;items=pages[tab].items;more=pages[tab].more
}
function switchTab(tab){
 if(!pages[tab])return load(false,null,false,tab)
 if(tab!==filter){activate(tab);inbox()}
 if(Date.now()-updated>30000&&!pending)syncLists()
}
async function syncLists(){
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),16000)
 pending=ctl
 try{
  const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({auth:tg.initData,ticket,action:'list',filter,version}),signal:ctl.signal})
  const r=await res.json()
  if(pending!==ctl||busy||page!=='inbox')return
  if(r.gate){gate(r.error);return}
  if(!res.ok){
   if(res.status===403||res.status===410){await logout(true);return}
   throw Error()
  }
  if(r.address!==address||r.ticket!==ticket)return
  const redraw=r.version!==version||JSON.stringify(pages[filter])!==JSON.stringify(r.pages[filter])
  version=r.version;pages=r.pages;updated=Date.now();activate(filter)
  if(redraw)inbox()
 }catch{
  if(pending===ctl&&page==='inbox')note.textContent='Не удалось обновить письма. Показан предыдущий список.'
 }finally{clearTimeout(timer);if(pending===ctl)pending=null}
}
function updateFlags(m){
 for(const [tab,list] of Object.entries(pages)){
  const match=tab==='all'||(tab==='new'?m.unread:m.star)
  const index=list.items.findIndex(x=>x.id===m.id)
  if(index>=0){
   if(match)Object.assign(list.items[index],m)
   else list.items.splice(index,1)
  }else if(match&&(!list.more||m.id>list.more)){
   list.items.push({...m});list.items.sort((a,b)=>b.id-a.id)
  }
 }
}
async function request(action,data,done){
 if(busy)return
 stopSync();busy=true;document.body.classList.add('loading');note.textContent=''
 const n=epoch,ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),35000)
 try{
 const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth:tg.initData,ticket,action,version,...data}),signal:ctl.signal})
 const result=await r.json()
 if(n!==epoch)return
 if(result.gate){gate(result.error);return}
 if(!r.ok){
  if(r.status===410||r.status===403){if(ticket&&!data.address){await logout(true);return}}
  throw Error(result.error||'Ошибка сервера')
 }
 await done(result)
 }catch(e){if(n===epoch||page==='login')note.textContent=e.name==='AbortError'?'Сервер долго отвечает. Попробуй ещё раз.':e.message}
 finally{busy=false;if(el('retry'))el('retry').hidden=false;clearTimeout(timer);document.body.classList.remove('loading')}
}
function load(append=false,credentials=null,keep=false,tab=filter){
 request('list',{filter:tab,before:append?more:0,...(credentials?{...credentials,ticket:'',version:''}:{})},async r=>{
  if(append&&version!==r.version){note.textContent='Обнови список';return}
  const previous=ticket
  ticket=r.ticket;address=r.address;filter=tab
  if(append){
   const next=r.pages[tab],seen=new Set(items.map(x=>x.id))
   pages[tab]={items:items.concat(next.items.filter(x=>!seen.has(x.id))),more:next.more}
  }else{pages=r.pages;updated=Date.now()}
  version=r.version;activate(tab)
  if(credentials){el('pw').value='';saved=keep}
  const changed=credentials||boxes[0]?.ticket!==ticket||boxes[0]?.address!==address
  boxes=boxes.filter(b=>b.address!==address&&(credentials||b.ticket!==previous))
  boxes.unshift({address,ticket,keep:saved})
  inbox()
  if(changed&&!await persist())note.textContent='Не удалось обновить сохранённые ящики на устройстве.'
 })
}
function shortDate(t){
 let d=new Date(t)
 if(isNaN(d))return ''
 return d.toLocaleString('ru-RU',d.toDateString()===new Date().toDateString()?{hour:'2-digit',minute:'2-digit'}:{day:'numeric',month:'short'})
}
function inbox(){
 show('inbox','<div class="bar"><h1>Входящие</h1></div><button class="clip" id="address"></button><div class="tabs"></div><div id="letters"></div>')
 el('address').textContent=address;el('address').onclick=()=>{if(!busy)account()};v.querySelector('.bar').append(button('Обновить',()=>load(),'icon','refresh'))
 for(let [k,label] of [['all','Все'],['new','Новые'],['star','Избранное']])v.querySelector('.tabs').append(button(label,()=>switchTab(k),filter===k?'on':''))
 if(!items.length)el('letters').innerHTML='<div class="empty">'+({all:'Пока нет писем',new:'Всё прочитано',star:'Нет избранных писем'}[filter])+'</div>'
 for(const item of items){
  const b=button(item.subject,()=>openMail(item),'msg')
  b.innerHTML='<div class="row"><span class="clip"></span><small></small></div><span class="clip subject"></span>'
  const name=b.querySelector('span');name.textContent=item.sender.replace(/\s*<[^>]+>$/,'').replace(/^"|"$/g,'')||item.sender
  if(item.unread)name.classList.add('fresh')
  b.querySelector('small').textContent=(item.star?'★  ':'')+shortDate(item.date);b.lastChild.textContent=item.subject
  b.style.animationDelay=Math.min(4,el('letters').childElementCount)*14+'ms';el('letters').append(b)
 }
 if(more)v.append(button('Показать ещё',()=>load(true),'line'))
}
function openMail(m){
 request('open',{id:m.id},r=>{
  m.unread=false;m.star=r.star;updateFlags(m)
  show('letter','<div class="row"></div><div class="detail"><h2></h2><p></p><small></small></div><article></article>')
  let star=button('Избранное',()=>request(m.star?'unstar':'star',{id:m.id},()=>{m.star=!m.star;updateFlags(m);star.innerHTML=icon('star',m.star)}),'icon','star')
  star.innerHTML=icon('star',m.star)
  v.querySelector('.row').append(button('‹  Входящие',back),star)
  v.querySelector('h2').textContent=r.subject;v.querySelector('p').textContent=r.sender;v.querySelector('small').textContent=r.date
  v.querySelector('article').textContent=r.body+(r.cut?'\nПоказана часть письма.':'')
  for(let url of r.links){let b=button(url,()=>{if(confirm('Открыть ссылку из письма?\n'+url))tg.openLink(url)},'link');b.insertAdjacentHTML('beforeend',icon('link'));v.append(b)}
  v.append(button('Отметить непрочитанным',()=>request('unread',{id:m.id},()=>{m.unread=true;updateFlags(m);inbox()}),'line'))
 })
}
function gate(reason){
 selectBox(null)
 boxes=[]
 show('blocked','<div class="detail"><h2>Подписка на канал</h2><p></p></div>')
 v.querySelector('p').textContent=reason
 v.append(button('Подписаться  ↗',()=>tg.openTelegramLink('https://t.me/wetterexx'),'primary'),button('Проверить подписку',verifyAccess,'line'))
}
async function verifyAccess(){
 if(busy)return
 busy=true
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),16000)
 try{
  show('blocked','<p class="detail">Проверяем подписку…</p>')
  const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'membership',auth:tg.initData}),signal:ctl.signal})
  const result=await res.json()
  if(!res.ok||result.ok!==true){gate(result.error||'Повтори проверку.');return}
  restore(await readTicket())
 }catch{gate('Сервер не ответил. Повтори проверку.');return}
 finally{busy=false;clearTimeout(timer)}
 if(boxes.length)switchTo(boxes[0]);else login()
}
async function start(){
 if(!tg?.initData){show('blocked','<h2 class="detail">Открой Wetterexx Mail в Telegram</h2>');return}
 tg.ready();tg.expand();tg.BackButton?.onClick(back)
 syncColors()
 await verifyAccess()
}
start()
</script></body></html>'''
