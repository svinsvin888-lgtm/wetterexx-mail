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
#promo{position:fixed;inset:0;background:radial-gradient(ellipse at center,#202020,#060606 72%);z-index:9;display:grid;place-items:center;transition:opacity .24s}
#promo div{text-align:center;animation:reveal .65s var(--ease)}
#promo svg{display:block;width:76px;height:86px;margin:0 auto 18px}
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
<body><div id="promo"><small>Реклама</small><button id="skip">Пропустить ›</button><div><svg viewBox="0 0 80 90" fill="none"><path d="M40 4L74 17V40Q74 67 40 85Q6 67 6 40V17Z" stroke="white" stroke-width="3"/><path fill="white" d="M26 27H60L54 36H36V42H51L45 51H36V60L26 66Z"/></svg><strong>FLAFYVPN</strong></div></div>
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
async function start(){
 if(!tg?.initData){show('blocked','<h2 class="detail">Открой Wetterexx Mail в Telegram</h2>');return}
 tg.ready();tg.expand();tg.BackButton?.onClick(back)
 syncColors()
 show('restore','<div class="detail"><h2>Открываем почту…</h2><p></p></div>')
 v.querySelector('p').textContent=address
 restore(await readTicket())
 if(boxes.length)switchTo(boxes[0]);else login()
}
start()
</script></body></html>'''
