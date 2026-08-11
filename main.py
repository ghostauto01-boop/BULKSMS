import os, csv, io, base64, re, secrets, hashlib, binascii, json, sys
from datetime import datetime, timedelta

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, Column, String, Integer, DateTime, Boolean, JSON, Text, ForeignKey, desc, func
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker
from jose import jwt, JWTError
import httpx

# -- CONFIG --
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = "/tmp/bulksms.db"
JWT_KEY  = os.getenv("JWT_SECRET", "bulksms-default-secret-key-2026")
GW_API   = "https://api.sms-gate.app/3rdparty/v1/messages"
GW_DEV   = "https://api.sms-gate.app/3rdparty/v1/device"
COOKIE   = "bs"
MAX_AGE  = 2592000
ENV_GW_U = os.getenv("SMSGATEWAY_USERNAME","")
ENV_GW_P = os.getenv("SMSGATEWAY_PASSWORD","")

# -- DB --
engine = create_engine(f"sqlite:///{DB_PATH}",connect_args={"check_same_thread":False})
_SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
def Session(engine_arg=None):
    return _SessionLocal()
class Base(DeclarativeBase):pass

class User(Base):
    __tablename__="users"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    email=Column(String,unique=True,nullable=False); pw=Column(String,nullable=False)
    name=Column(String,nullable=True); sim=Column(Integer,default=1)
    onesignal_id=Column(String,default=""); onesignal_app=Column(String,default="")
    onesignal_key=Column(String,default="")

class Setting(Base):
    __tablename__="settings"
    key=Column(String,primary_key=True); value=Column(Text,nullable=False)
    updated_at=Column(DateTime,default=datetime.utcnow)

class Contact(Base):
    __tablename__="contacts"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    phone=Column(String,nullable=False); name=Column(String,nullable=True)
    email=Column(String,nullable=True); data=Column(JSON,default=dict)
    tags=Column(JSON,default=list)
    list_id=Column(String,ForeignKey("lists.id",ondelete="SET NULL"),nullable=True)
    opted_out=Column(Boolean,default=False); created_at=Column(DateTime,default=datetime.utcnow)

class ContactList(Base):
    __tablename__="lists"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    name=Column(String,nullable=False); count=Column(Integer,default=0)
    created_at=Column(DateTime,default=datetime.utcnow)

class Template(Base):
    __tablename__="templates"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    name=Column(String,nullable=False); body=Column(Text,nullable=False)
    vars=Column(JSON,default=list)
    created_at=Column(DateTime,default=datetime.utcnow)

class Campaign(Base):
    __tablename__="campaigns"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    name=Column(String,nullable=False); body=Column(Text,nullable=True)
    list_id=Column(String,ForeignKey("lists.id"),nullable=True); parent_id=Column(String,nullable=True)
    status=Column(String,default="draft"); schedule_type=Column(String,default="now")
    schedule_at=Column(DateTime,nullable=True); sim_slot=Column(Integer,default=1)
    sent=Column(Integer,default=0); delivered=Column(Integer,default=0)
    failed=Column(Integer,default=0); total=Column(Integer,default=0)
    created_at=Column(DateTime,default=datetime.utcnow)

class MsgLog(Base):
    __tablename__="msglog"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    campaign_id=Column(String,default="",nullable=True); contact_id=Column(String,nullable=True)
    phone=Column(String,nullable=True); body=Column(Text,nullable=False)
    direction=Column(String,default="outbound"); status=Column(String,default="queued")
    msgid=Column(String,nullable=True); error=Column(String,nullable=True)
    sim_slot=Column(Integer,default=1); sent_at=Column(DateTime,nullable=True)
    delivered_at=Column(DateTime,nullable=True)

class Rule(Base):
    __tablename__="rules"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    keyword=Column(String,nullable=False); reply=Column(Text,nullable=False)
    active=Column(Boolean,default=True); match=Column(String,default="exact")
    use_ai=Column(Boolean,default=False)

class ChatMsg(Base):
    __tablename__="chatmsgs"
    id=Column(String,primary_key=True,default=lambda:secrets.token_hex(12))
    role=Column(String,nullable=False); content=Column(Text,nullable=False)
    at=Column(DateTime,default=datetime.utcnow)

Base.metadata.create_all(bind=engine)

# -- ENCRYPTION --
FK = base64.urlsafe_b64encode(hashlib.sha256((JWT_KEY+"enc").encode()).digest())
fernet = Fernet(FK)
def enc(t): return fernet.encrypt(t.encode()).decode() if t else ""
def dec(t):
    try: return fernet.decrypt(t.encode()).decode() if t else ""
    except: return t
def gs(k,d=""):
    db=Session(engine)
    try:
        s=db.query(Setting).filter_by(key=k).first()
        return dec(s.value) if s else d
    finally:db.close()
def ss(k,v):
    db=Session(engine)
    try:
        e=db.query(Setting).filter_by(key=k).first()
        if e: e.value=enc(v); e.updated_at=datetime.utcnow()
        else: db.add(Setting(key=k,value=enc(v)))
        db.commit()
    finally:db.close()

def gw_u(): return gs("gw_user",ENV_GW_U)
def gw_p(): return gs("gw_pass",ENV_GW_P)
def ai_prov(): return gs("ai_provider","grok")
def ai_key():
    p=ai_prov()
    if p=="gemini": return gs("gemini_key","")
    if p=="openai": return gs("openai_key","")
    return gs("xai_key","")

# -- HELPERS --
def hash_pw(pw):
    s=secrets.token_hex(16)
    return s+":"+binascii.hexlify(hashlib.pbkdf2_hmac("sha256",pw.encode(),s.encode(),100000)).decode()
def verify_pw(pw,s):
    try:
        a,b=s.split(":",1)
        return b==binascii.hexlify(hashlib.pbkdf2_hmac("sha256",pw.encode(),a.encode(),100000)).decode()
    except:return False
def get_user(req):
    tok=req.cookies.get(COOKIE)
    if not tok:return None
    try:p=jwt.decode(tok,JWT_KEY,algorithms=["HS256"])
    except JWTError:return None
    db=Session(engine)
    try:
        u=db.query(User).filter_by(id=p.get("sub")).first()
        if not u:return None
        return {"id":u.id,"email":u.email,"name":u.name,"sim":u.sim or 1,
                "onesignal_id":u.onesignal_id or "","onesignal_app":u.onesignal_app or "",
                "onesignal_key":u.onesignal_key or ""}
    finally:db.close()
def make_jwt(uid):
    return jwt.encode({"sub":uid,"exp":datetime.utcnow()+timedelta(seconds=MAX_AGE)},JWT_KEY,algorithm="HS256")
def norm_phone(raw,dc="+234"):
    d=re.sub(r"[\s\-().+/]","",raw);d=re.sub(r"\D","",d)
    if not d or len(d)<7:return raw
    if d.startswith("0"):d="234"+d[1:]
    if not d.startswith("+"):d=dc+d
    return d if re.match(r"^\+[1-9]\d{6,14}$",d)else raw
def htesc(t):
    if not t:return""
    return str(t).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")

def send_sms(phone,body,sim=1):
    u=gw_u();p=gw_p()
    if not u or not p:return False,"SMS Gateway not configured - go to Settings"
    try:
        auth=base64.b64encode(f"{u}:{p}".encode()).decode()
        r=httpx.post(f"{GW_API}?skipPhoneValidation=true",
            headers={"Content-Type":"application/json","Authorization":f"Basic {auth}"},
            json={"textMessage":{"text":body},"phoneNumbers":[phone],"simNumber":sim,"ttl":3600},timeout=30)
        d=r.json() if r.text else{}
        if r.status_code>=400:return False,d.get("message",d.get("error",f"HTTP {r.status_code}"))
        return True,d.get("id")or d.get("messageId","")
    except Exception as e:return False,str(e)[:100]

def test_gw(u=None,p=None):
    u=u or gw_u();p=p or gw_p()
    if not u or not p:return False,"Username and password required"
    try:
        auth=base64.b64encode(f"{u}:{p}".encode()).decode()
        r=httpx.get(GW_DEV,headers={"Authorization":f"Basic {auth}"},timeout=10)
        if r.status_code<400:
            d=r.json() if r.text else{}
            return True,f"Connected. SIM slots: {d.get('simSlots',d.get('simCount',1))}"
        r2=httpx.post(f"{GW_API}?skipPhoneValidation=true",
            headers={"Content-Type":"application/json","Authorization":f"Basic {auth}"},
            json={"textMessage":{"text":"test"},"phoneNumbers":["+2348000000000"],"simNumber":1,"ttl":60},timeout=10)
        if r2.status_code<500:return True,f"API reachable (HTTP {r2.status_code})"
        return False,f"HTTP {r.status_code}: {r.text[:80]}"
    except Exception as e:return False,str(e)[:80]

def call_ai(messages,max_tokens=500,temp=0.7):
    prov=ai_prov();key=ai_key()
    if not key:return None
    if prov=="openai":
        try:
            r=httpx.post("https://api.openai.com/v1/chat/completions",
                headers={"Content-Type":"application/json","Authorization":f"Bearer {key}"},
                json={"model":"gpt-4o-mini","messages":messages,"temperature":temp,"max_tokens":max_tokens},timeout=60)
            if r.status_code==200:return r.json().get("choices",[{}])[0].get("message",{}).get("content","")
        except:pass
    elif prov=="gemini":
        try:
            contents=[]
            for m in messages:
                role="user" if m["role"]!="assistant" else "model"
                contents.append({"role":role,"parts":[{"text":m["content"]}]})
            r=httpx.post(f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={key}",
                headers={"Content-Type":"application/json"},
                json={"contents":contents,"generationConfig":{"temperature":temp,"maxOutputTokens":max_tokens}},timeout=60)
            if r.status_code==200:return r.json().get("candidates",[{}])[0].get("content",{}).get("parts",[{}])[0].get("text","")
        except:pass
    else:
        try:
            r=httpx.post("https://api.x.ai/v1/chat/completions",
                headers={"Content-Type":"application/json","Authorization":f"Bearer {key}"},
                json={"model":"grok-2-latest","messages":messages,"temperature":temp,"max_tokens":max_tokens},timeout=60)
            if r.status_code==200:return r.json().get("choices",[{}])[0].get("message",{}).get("content","")
        except:pass
    return None

def test_ai(prov=None,key=None):
    prov=prov or ai_prov();key=key or ai_key()
    if not key:return False,"API key required"
    result=call_ai([{"role":"user","content":"Reply with just the word OK"}],max_tokens=10,temp=0)
    if result and "OK" in result.upper():return True,f"{prov.title()} connected successfully"
    if result: return True,f"{prov.title()} responded (but not OK: {result[:30]})"
    return False,f"Could not get response from {prov}. Check your API key."

def send_onesignal(player_id,title,body,app=None,key=None):
    app=app or gs("onesignal_app","");key=key or gs("onesignal_key","")
    if not app or not key or not player_id:return False
    try:
        r=httpx.post("https://onesignal.com/api/v1/notifications",
            headers={"Authorization":f"Basic {key}","Content-Type":"application/json"},
            json={"app_id":app,"include_player_ids":[player_id],"headings":{"en":title},"contents":{"en":body[:200]}},timeout=10)
        return r.status_code==200
    except:return False

# -- APP --
app=FastAPI(docs_url=None,redoc_url=None)
app.mount("/static",StaticFiles(directory=os.path.join(BASE_DIR,"static")),name="static")
tpl=Jinja2Templates(directory=os.path.join(BASE_DIR,"templates"))


# ═══════════════════ ROUTES ═══════════════════
@app.get("/")
async def home(request: Request):
    u = get_user(request)
    if u: return RedirectResponse("/dashboard",303)
    return tpl.TemplateResponse("login.html",{"request":request,"msg":""})

@app.post("/api/login")
async def login(request: Request):
    f = await request.form(); db = Session(engine)
    try:
        u = db.query(User).filter_by(email=f.get("email","")).first()
        if not u or not verify_pw(f.get("password",""),u.pw):
            return tpl.TemplateResponse("login.html",{"request":request,"msg":"Invalid email or password"})
        r = RedirectResponse("/dashboard",303)
        r.set_cookie(COOKIE,make_jwt(u.id),max_age=MAX_AGE,httponly=True,samesite="lax")
        return r
    finally:db.close()

@app.post("/api/register")
async def register(request: Request):
    f = await request.form(); db = Session(engine)
    try:
        if db.query(User).filter_by(email=f.get("email","")).first():
            return tpl.TemplateResponse("login.html",{"request":request,"msg":"Email already registered"})
        pid = secrets.token_hex(16)
        db.add(User(email=f.get("email",""),pw=hash_pw(f.get("password","")),
                    name=f.get("name","") or None,onesignal_id=pid))
        db.commit()
        u = db.query(User).filter_by(email=f.get("email","")).first()
        r = RedirectResponse("/dashboard",303)
        r.set_cookie(COOKIE,make_jwt(u.id),max_age=MAX_AGE,httponly=True,samesite="lax")
        return r
    finally:db.close()

@app.get("/logout")
async def logout():
    r = RedirectResponse("/",303); r.delete_cookie(COOKIE); return r

# ══ DASHBOARD ══
@app.get("/dashboard")
async def dashboard(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    sent = db.query(func.count(MsgLog.id)).filter(MsgLog.status.in_(["sent","delivered"]),MsgLog.direction=="outbound").scalar() or 0
    fld = db.query(func.count(MsgLog.id)).filter_by(status="failed",direction="outbound").scalar() or 0
    dlvd = db.query(func.count(MsgLog.id)).filter_by(status="delivered").scalar() or 0
    cc = db.query(func.count(Campaign.id)).scalar() or 0
    ct = db.query(func.count(Contact.id)).filter_by(opted_out=False).scalar() or 0
    inbox = db.query(func.count(MsgLog.id)).filter_by(direction="inbound").scalar() or 0
    db.close()
    return tpl.TemplateResponse("dashboard.html",{
        "request":request,"user":u,"sent":sent,"fail":fld,"delivered":dlvd,
        "campaigns":cc,"contacts":ct,"inbox":inbox,"lists":0
    })

# ══ ANALYTICS ══
@app.get("/analytics")
async def analytics(request: Request, period: str = "month"):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    now = datetime.utcnow()
    start = now-timedelta(days=7) if period=="week" else datetime(now.year,now.month,1)
    total = db.query(func.count(MsgLog.id)).filter(MsgLog.sent_at>=start,MsgLog.direction=="outbound").scalar() or 0
    dlvd = db.query(func.count(MsgLog.id)).filter_by(status="delivered").filter(MsgLog.sent_at>=start).scalar() or 0
    fld = db.query(func.count(MsgLog.id)).filter_by(status="failed").filter(MsgLog.sent_at>=start).scalar() or 0
    rate = round(dlvd/(total or 1)*100)
    db.close()
    return tpl.TemplateResponse("analytics.html",{"request":request,"user":u,"period":period,"sent":total,"del":dlvd,"fail":fld,"replied":0,"rate":rate,"days":[],"max_bar":1})

# ══ CONTACTS ══
@app.get("/contacts")
async def contacts(request: Request, q: str = "", lid: str = ""):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    qq = db.query(Contact).filter_by(opted_out=False)
    if lid: qq = qq.filter_by(list_id=lid)
    if q: qq = qq.filter((Contact.phone.contains(q))|(Contact.name.contains(q)))
    cs = qq.order_by(desc(Contact.created_at)).limit(300).all()
    ls = db.query(ContactList).order_by(desc(ContactList.created_at)).all()
    db.close()
    return tpl.TemplateResponse("contacts.html",{"request":request,"user":u,"contacts":cs,"lists":ls,"q":q,"lid":lid})

@app.post("/api/contacts/add")
async def contacts_add(request: Request):
    f = await request.form(); db = Session(engine)
    ph = norm_phone(f.get("phone","")); lid = f.get("list_id","")
    nm = f.get("name",""); em = f.get("email","")
    tags = [t.strip() for t in f.get("tags","").split(",") if t.strip()]
    db.add(Contact(phone=ph,name=nm or None,email=em or None,list_id=lid or None,tags=tags))
    if lid:
        l = db.query(ContactList).filter_by(id=lid).first()
        if l: l.count = db.query(func.count(Contact.id)).filter_by(list_id=lid,opted_out=False).scalar() or 0
    db.commit(); db.close()
    return RedirectResponse(f"/contacts?lid={lid}",303)

@app.post("/api/contacts/delete")
async def contact_delete(request: Request):
    f = await request.form(); db = Session(engine)
    ct = db.query(Contact).filter_by(id=f.get("id","")).first()
    if ct:
        lid = ct.list_id; db.delete(ct)
        if lid:
            l = db.query(ContactList).filter_by(id=lid).first()
            if l: l.count = db.query(func.count(Contact.id)).filter_by(list_id=lid,opted_out=False).scalar() or 0
        db.commit()
    db.close(); return RedirectResponse("/contacts",303)

@app.post("/api/lists/create")
async def list_create(request: Request):
    f = await request.form(); db = Session(engine)
    db.add(ContactList(name=f.get("name",""))); db.commit(); db.close()
    return RedirectResponse("/contacts",303)

@app.post("/api/lists/delete")
async def list_delete(request: Request):
    f = await request.form(); db = Session(engine)
    lst = db.query(ContactList).filter_by(id=f.get("id","")).first()
    if lst:
        db.query(Contact).filter_by(list_id=lst.id).update({"list_id":None})
        db.delete(lst); db.commit()
    db.close(); return RedirectResponse("/contacts",303)

# ══ CSV ══
@app.get("/contacts/upload")
async def contacts_upload(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    return tpl.TemplateResponse("contacts_upload.html",{"request":request,"user":u})

@app.post("/api/csv/preview")
async def csv_preview(request: Request):
    f = await request.form(); file = f.get("file")
    if not file or not hasattr(file,"filename"): return JSONResponse({"error":"No file"},400)
    content = (await file.read()).decode("utf-8",errors="replace")
    reader = csv.DictReader(io.StringIO(content)); rows = list(reader); cols = reader.fieldnames or []
    preview = [{c:(r.get(c,"")or"")[:60] for c in cols[:8]} for r in rows[:5]]
    mapping = {"phone":cols[0]if cols else"","name":"","email":"","custom":[]}
    for c in cols:
        cl = c.lower()
        if any(k in cl for k in["phone","mobile","tel","number","contact"]): mapping["phone"]=c
        elif any(k in cl for k in["name","first","full","customer"]):
            if not mapping["name"]: mapping["name"]=c
        elif any(k in cl for k in["email","mail"]): mapping["email"]=c
        elif c!=mapping["phone"]and c!=mapping["name"]and c!=mapping["email"]: mapping["custom"].append(c)
    return JSONResponse({"columns":cols,"preview":preview,"mapping":mapping,"total_rows":len(rows)})

@app.post("/api/csv/upload")
async def csv_upload(request: Request):
    f = await request.form()
    file = f.get("file"); pc=f.get("phone_col",""); nc=f.get("name_col","")
    ec=f.get("email_col",""); ln=f.get("list_name","")
    cc=f.get("custom_cols",""); da=f.get("dup_action","skip"); split=int(f.get("split_into","1")or 1)
    if not file or not hasattr(file,"filename"): return RedirectResponse("/contacts/upload",303)
    db = Session(engine)
    try:
        content = (await file.read()).decode("utf-8",errors="replace")
        rows = list(csv.DictReader(io.StringIO(content)))
        cfs = [x.strip()for x in cc.split(",")if x.strip()]
        lists_created = []
        if split>1 and len(rows)>=split:
            for i in range(split):
                lst = ContactList(name=f"{ln} - Part {i+1}"if ln else f"Import Part {i+1}")
                db.add(lst);db.flush();lists_created.append(lst)
        else:
            lst = ContactList(name=ln or f"Import {datetime.utcnow().strftime('%d/%m %H:%M')}")
            db.add(lst);db.flush();lists_created=[lst]
        imp,skp,mrg = 0,0,0
        for idx,row in enumerate(rows):
            rp = row.get(pc,"").strip()
            if not rp: skp+=1;continue
            pn = norm_phone(rp)
            if not re.match(r"^\+[1-9]\d{6,14}$",pn): skp+=1;continue
            nm = row.get(nc,"").strip()if nc else None
            em = row.get(ec,"").strip()if ec else None
            cf = {c:row.get(c,"")or""for c in cfs}
            target = lists_created[min(idx*len(lists_created)//len(rows),len(lists_created)-1)]
            ex = db.query(Contact).filter_by(phone=pn,list_id=target.id).first()
            if ex:
                if da=="merge":
                    if nm:ex.name=nm
                    if em:ex.email=em
                    ex.data={**(ex.data or{}),**cf};mrg+=1
                else:skp+=1
            else:
                db.add(Contact(phone=pn,name=nm,email=em,data=cf,list_id=target.id));imp+=1
        for lst in lists_created:
            lst.count = db.query(func.count(Contact.id)).filter_by(list_id=lst.id,opted_out=False).scalar() or 0
        db.commit(); db.close()
        return tpl.TemplateResponse("contacts_upload_result.html",{"request":request,"imported":imp,"skipped":skp,"merged":mrg,"lists_created":lists_created})
    except Exception as e:
        db.rollback();db.close()
        return HTMLResponse(f"Error: {e}",500)

# ══ CAMPAIGNS ══
@app.get("/campaigns")
async def campaigns(request: Request, status: str = ""):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    q = db.query(Campaign); 
    if status: q = q.filter_by(status=status)
    cs = q.order_by(desc(Campaign.created_at)).limit(50).all(); db.close()
    return tpl.TemplateResponse("campaigns.html",{"request":request,"user":u,"campaigns":cs,"status":status})

@app.get("/campaigns/new")
async def campaign_new(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    ls = db.query(ContactList).all(); ts = db.query(Template).all(); db.close()
    return tpl.TemplateResponse("campaign_new.html",{"request":request,"user":u,"lists":ls,"templates":ts,"ai_ok":bool(ai_key())})

@app.get("/campaigns/{cid}")
async def campaign_view(request: Request, cid: str):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    c = db.query(Campaign).filter_by(id=cid).first()
    if not c: db.close(); return HTMLResponse("Not found",404)
    logs = db.query(MsgLog).filter_by(campaign_id=cid).order_by(desc(MsgLog.sent_at)).limit(300).all()
    outbound_logs = [l for l in logs if l.direction=="outbound"]
    unreplied = []
    if c.list_id:
        sent_ids = list(set(l.contact_id for l in outbound_logs if l.contact_id))
        if sent_ids:
            replied_ids = set()
            for sid in sent_ids:
                has_reply = db.query(MsgLog).filter(MsgLog.contact_id==sid,MsgLog.direction=="inbound").first()
                if has_reply: replied_ids.add(sid)
            urep = [x for x in sent_ids if x not in replied_ids]
            if urep: unreplied = db.query(Contact).filter(Contact.id.in_(urep)).limit(100).all()
    db.close()
    return tpl.TemplateResponse("campaign_detail.html",{"request":request,"user":u,"campaign":c,"logs":outbound_logs,"unreplied":unreplied})

@app.post("/api/campaigns/create")
async def campaign_create(request: Request):
    u = get_user(request); f = await request.form()
    name = f.get("name",""); body = f.get("body",""); lid = f.get("list_id","")
    sim = int(f.get("sim_slot","1")or 1)
    stype = f.get("schedule_type","now"); sdate = f.get("schedule_date",""); stime = f.get("schedule_time","")

    db = Session(engine)
    lst = db.query(ContactList).filter_by(id=lid).first()
    if not lst: db.close(); return HTMLResponse("List not found",400)

    sched_at = None
    if stype in ("later","cron") and sdate:
        try: sched_at = datetime.fromisoformat(f"{sdate}T{stime or '09:00'}:00")
        except: pass

    c = Campaign(name=name,body=body,list_id=lid,schedule_type=stype,
                 schedule_at=sched_at,sim_slot=sim,
                 status="scheduled" if stype!="now" else "sending",total=lst.count)
    db.add(c); db.flush()

    send_results = []
    if stype == "now":
        contacts = db.query(Contact).filter_by(list_id=lid,opted_out=False).all()
        for ct in contacts:
            v = ct.data or {}
            if ct.name: v["name"] = ct.name
            rb = body
            for k,val in v.items(): rb = rb.replace(f"{{{k}}}",str(val))
            log = MsgLog(campaign_id=c.id,contact_id=ct.id,phone=ct.phone,
                         body=rb,direction="outbound",status="queued",sim_slot=sim)
            db.add(log); db.flush()
            ok, result = send_sms(ct.phone,rb,sim)
            if ok: log.status="sent"; log.msgid=result; log.sent_at=datetime.utcnow()
            else: log.status="failed"; log.error=result
            send_results.append((ct.phone,ok,result))
        c.sent = db.query(func.count(MsgLog.id)).filter_by(campaign_id=c.id,status="sent").scalar() or 0
        c.failed = db.query(func.count(MsgLog.id)).filter_by(campaign_id=c.id,status="failed").scalar() or 0
        c.status = "completed"

    cid = c.id  # capture before session closes
    db.commit(); db.close()

    if stype != "now":
        return tpl.TemplateResponse("campaign_scheduled.html",{"request":request,"user":u,"campaign":c})

    # Build results HTML directly
    cname = htesc(name)
    sent_ok = [r for r in send_results if r[1]]
    sent_fail = [r for r in send_results if not r[1]]
    rows = ""
    for phone, ok, result in send_results[:50]:
        icon = "&#10003;" if ok else "&#10007;"
        clr = "#16a34a" if ok else "#dc2626"
        detail = htesc(result[:40]) if ok else htesc(result[:60])
        rows += '<div style="display:flex;gap:8px;padding:4px 0;font-size:13px;border-bottom:1px solid #f5f5f5"><span style="color:'+clr+'">'+icon+'</span><span>'+htesc(phone)+'</span><span style="color:#666;font-size:11px">'+detail+'</span></div>'
    if len(send_results)>50:
        rows += '<p style="color:#666;font-size:13px;text-align:center;margin-top:8px">+'+str(len(send_results)-50)+' more</p>'

    html = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"><meta name="theme-color" content="#3D0F73"><link rel="manifest" href="/manifest.json"><link rel="icon" href="/static/icons/icon-192.png"><title>Campaign Result</title><link rel="stylesheet" href="/static/style.css"><style>body{padding-bottom:80px}</style></head><body>'
    html += '<div class="p16"><div class="card tc" style="padding:24px"><p style="font-size:64px;margin:0">🚀</p><h2 class="fw7 mt8 mb16">'+cname+'</h2>'
    html += '<div style="display:flex;justify-content:center;gap:32px;margin-bottom:16px">'
    html += '<div><p style="font-size:32px;font-weight:800;color:#16a34a;margin:0">'+str(len(sent_ok))+'</p><p class="txt-sm txt-gy">Sent</p></div>'
    html += '<div><p style="font-size:32px;font-weight:800;color:#dc2626;margin:0">'+str(len(sent_fail))+'</p><p class="txt-sm txt-gy">Failed</p></div>'
    html += '<div><p style="font-size:32px;font-weight:800;margin:0">'+str(len(send_results))+'</p><p class="txt-sm txt-gy">Total</p></div>'
    html += '</div><div style="max-height:200px;overflow-y:auto;text-align:left;margin-bottom:16px">'+rows+'</div>'
    html += '<div class="row"><a href="/campaigns/'+cid+'" class="btn btn-out w-full">View Details</a><a href="/campaigns" class="btn w-full">All Campaigns</a></div>'
    html += '</div></div><nav class="nav"><a href="/dashboard">🏠<span>Home</span></a><a href="/analytics">📊<span>Analytics</span></a><a href="/inbox">📥<span>Inbox</span></a><a href="/campaigns/new">📨<span>Send</span></a><a href="/settings">⚙️<span>Settings</span></a></nav></body></html>'
    return HTMLResponse(html)

@app.post("/api/campaigns/follow-up")
async def campaign_followup(request: Request):
    u = get_user(request); f = await request.form()
    cid = f.get("campaign_id",""); body = f.get("body","")
    sim = int(f.get("sim_slot","1")or 1)
    contact_ids = f.get("contact_ids","")
    
    db = Session(engine)
    c = db.query(Campaign).filter_by(id=cid).first()
    if not c: db.close(); return HTMLResponse("Campaign not found",404)
    
    contacts = []
    if contact_ids:
        id_list = [x.strip() for x in contact_ids.split(",") if x.strip()]
        contacts = db.query(Contact).filter(Contact.id.in_(id_list),Contact.opted_out==False).all()
    else:
        logs = db.query(MsgLog).filter_by(campaign_id=cid,direction="outbound").all()
        sent_ids = list(set(l.contact_id for l in logs if l.contact_id))
        if sent_ids:
            replied_ids = set()
            for sid in sent_ids:
                has_reply = db.query(MsgLog).filter(MsgLog.contact_id==sid,MsgLog.direction=="inbound").first()
                if has_reply: replied_ids.add(sid)
            contacts = db.query(Contact).filter(Contact.id.in_([x for x in sent_ids if x not in replied_ids]),Contact.opted_out==False).all()
    
    fc = Campaign(name=f"FU: {c.name}",body=body,list_id=c.list_id,
                  parent_id=cid,status="sending",total=len(contacts),sim_slot=sim)
    db.add(fc); db.flush()
    for ct in contacts:
        v = ct.data or {}
        if ct.name: v["name"] = ct.name
        rb = body
        for k,val in v.items(): rb = rb.replace(f"{{{k}}}",str(val))
        log = MsgLog(campaign_id=fc.id,contact_id=ct.id,phone=ct.phone,body=rb,
                     direction="outbound",status="queued",sim_slot=sim)
        db.add(log); db.flush()
        ok,result = send_sms(ct.phone,rb,sim)
        if ok: log.status="sent"; log.msgid=result; log.sent_at=datetime.utcnow()
        else: log.status="failed"; log.error=result
    fc.sent = db.query(func.count(MsgLog.id)).filter_by(campaign_id=fc.id,status="sent").scalar() or 0
    fc.failed = db.query(func.count(MsgLog.id)).filter_by(campaign_id=fc.id,status="failed").scalar() or 0
    fc.status="completed"
    fc_id = fc.id
    db.commit(); db.close()
    return RedirectResponse(f"/campaigns/{fc_id}",303)

# ══ AI ══
@app.post("/api/ai/generate")
async def ai_generate(request: Request):
    f = await request.form(); goal = f.get("goal","")
    result = call_ai([{"role":"system","content":"Write 3 SMS variants under 160 chars. Nigerian English. Number 1. 2. 3."},{"role":"user","content":f"Goal: {goal}"}],max_tokens=400)
    if not result: return JSONResponse({"error":"AI unavailable - add API key in Settings"},400)
    lines = [re.sub(r"^\d+\.\s*","",l).strip() for l in result.split("\n") if l.strip() and len(l)>8]
    return JSONResponse({"variants":(lines or[result.strip()[:159]])[:3]})

@app.post("/api/ai/smart-reply")
async def ai_smart_reply(request: Request):
    f = await request.form()
    result = call_ai([{"role":"system","content":"Helpful SMS reply under 160 chars. Nigerian English."},{"role":"user","content":f"Reply to: '{f.get('message','')}'"}],max_tokens=200)
    return JSONResponse({"reply":(result or"Thanks!").strip()[:159]})

@app.post("/api/ai/optimize")
async def ai_optimize(request: Request):
    f = await request.form()
    result = call_ai([{"role":"system","content":"Shorten and improve SMS. Return only improved version under 160 chars."},{"role":"user","content":f"Improve: {f.get('body','')}"}],max_tokens=200)
    return JSONResponse({"optimized":(result or f.get("body","")).strip()[:159]})

# ══ CHAT ══
@app.get("/chat")
async def chat_page(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    history = db.query(ChatMsg).order_by(desc(ChatMsg.at)).limit(50).all(); db.close()
    return tpl.TemplateResponse("chat.html",{"request":request,"user":u,"history":list(reversed(history)),"ai_ok":bool(ai_key())})

@app.post("/api/chat/send")
async def chat_send(request: Request):
    f = await request.form(); msg = f.get("message",""); file = f.get("file")
    fc="";fn=""
    if file and hasattr(file,"filename")and file.filename:
        fn=file.filename
        try:
            cnt=await file.read()
            if fn.lower().endswith((".csv",".txt")):fc=cnt.decode("utf-8",errors="replace")[:4000]
            else:fc=f"[File: {fn}, {len(cnt)} bytes]"
        except:fc=f"[Could not read: {fn}]"
    db = Session(engine)
    recent = db.query(ChatMsg).order_by(desc(ChatMsg.at)).limit(30).all()
    db.add(ChatMsg(role="user",content=msg[:3000])); db.commit()
    msgs=[{"role":"system","content":"You are BulkSMS AI assistant. Help with SMS campaigns, contacts, templates. Be concise."}]
    for m in reversed(recent[-29:]): msgs.append({"role":m.role,"content":m.content[:2000]})
    msgs.append({"role":"user","content":f"File: {fn}\n{fc[:3000]}\n\nUser: {msg}"if fc else msg})
    reply = call_ai(msgs,max_tokens=800)or"I'm here to help with SMS campaigns!"
    db.add(ChatMsg(role="assistant",content=reply[:3000])); db.commit(); db.close()
    return JSONResponse({"reply":reply[:3000]})

@app.post("/api/chat/clear")
async def chat_clear(request: Request):
    db = Session(engine); db.query(ChatMsg).delete(); db.commit(); db.close()
    return JSONResponse({"ok":True})

# ══ SETTINGS ══
@app.get("/settings")
async def settings(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    gw_ok,gw_msg = test_gw()
    ak = ai_key(); ai_ok,ai_msg = test_ai() if ak else (False,"API key not set")
    os_ok = bool(u.get("onesignal_player_id","") and u.get("onesignal_app","") and u.get("onesignal_key",""))
    return tpl.TemplateResponse("settings.html",{
        "request":request,"user":u,
        "gw_ok":gw_ok,"gw_msg":gw_msg,"gw_user":gw_u(),
        "ai_ok":ai_ok,"ai_msg":ai_msg,"ai_provider":ai_prov(),
        "os_ok":os_ok
    })

@app.post("/api/settings/save-gw")
async def save_gw(request: Request):
    f = await request.form()
    u = f.get("username",""); p = f.get("password","")
    if u: ss("gw_user",u)
    if p: ss("gw_pass",p)
    return RedirectResponse("/settings",303)

@app.post("/api/settings/save-ai")
async def save_ai(request: Request):
    f = await request.form()
    prov = f.get("provider","grok"); key = f.get("key","")
    ss("ai_provider",prov)
    if prov=="openai": ss("openai_key",key)
    elif prov=="gemini": ss("gemini_key",key)
    else: ss("xai_key",key)
    return RedirectResponse("/settings",303)

@app.post("/api/settings/save-os")
async def save_os(request: Request):
    f = await request.form(); u = get_user(request)
    app_id = f.get("app_id",""); key = f.get("key","")
    db = Session(engine)
    usr = db.query(User).filter_by(id=u["id"]).first()
    if usr:
        usr.onesignal_app = app_id or usr.onesignal_app
        usr.onesignal_key = key or usr.onesignal_key
        db.commit()
    db.close()
    return RedirectResponse("/settings",303)

@app.post("/api/settings/save-profile")
async def save_profile(request: Request):
    f = await request.form(); u = get_user(request)
    db = Session(engine)
    usr = db.query(User).filter_by(id=u["id"]).first()
    if usr:
        try: usr.sim = int(f.get("sim","1")or 1)
        except: pass
        db.commit()
    db.close()
    return RedirectResponse("/settings",303)

@app.post("/api/notifications/subscribe")
async def onesignal_subscribe(request: Request):
    u = get_user(request)
    if not u: return JSONResponse({"error":"Unauthorized"},401)
    f = await request.form(); pid = f.get("player_id","")
    if pid:
        db = Session(engine)
        usr = db.query(User).filter_by(id=u["id"]).first()
        if usr: usr.onesignal_id = pid; db.commit()
        db.close()
    return JSONResponse({"ok":True})

@app.post("/api/settings/test-gw")
async def test_gw_ep(request: Request):
    f = await request.form()
    ok,msg = test_gw(f.get("username","")or gw_u(),f.get("password","")or gw_p())
    c = "#16a34a" if ok else "#dc2626"
    return HTMLResponse(f'<p style="color:{c};text-align:center;margin-top:8px">{msg}</p>')

@app.post("/api/settings/test-ai")
async def test_ai_ep(request: Request):
    f = await request.form()
    prov = f.get("provider","")or ai_prov(); key = f.get("key","")or ai_key()
    if not key: return HTMLResponse('<p style="color:#dc2626;text-align:center;margin-top:8px">API key required</p>')
    if prov=="openai": ss("openai_key",key)
    elif prov=="gemini": ss("gemini_key",key)
    else: ss("xai_key",key)
    ss("ai_provider",prov)
    ok,msg = test_ai(prov,key)
    c = "#16a34a" if ok else "#dc2626"
    return HTMLResponse(f'<p style="color:{c};text-align:center;margin-top:8px">{msg}</p>')

@app.post("/api/settings/test-os")
async def test_os_ep(request: Request):
    f = await request.form()
    app = f.get("app_id",""); key = f.get("key","")
    if not app or not key: return HTMLResponse('<p style="color:#dc2626;text-align:center;margin-top:8px">App ID and REST Key required</p>')
    try:
        r = httpx.get("https://onesignal.com/api/v1/apps",headers={"Authorization":f"Basic {key}"},timeout=10)
        ok = r.status_code==200
        c = "#16a34a" if ok else "#dc2626"
        return HTMLResponse(f'<p style="color:{c};text-align:center;margin-top:8px">{"Connected!" if ok else f"HTTP {r.status_code}"}</p>')
    except Exception as e:
        return HTMLResponse(f'<p style="color:#dc2626;text-align:center;margin-top:8px">{str(e)[:60]}</p>')

# ══ TEMPLATES ══
@app.get("/templates")
async def templates(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine); ts = db.query(Template).order_by(desc(Template.created_at)).all(); db.close()
    return tpl.TemplateResponse("templates.html",{"request":request,"user":u,"templates":ts})

@app.post("/api/templates/create")
async def templates_create(request: Request):
    f = await request.form(); db = Session(engine)
    body = f.get("body",""); vs = list(set(re.findall(r"\{(\w+)\}",body)))
    db.add(Template(name=f.get("name",""),body=body,vars=vs))
    db.commit(); db.close()
    return RedirectResponse("/templates",303)

# ══ REPORTS ══
@app.get("/reports")
async def reports(request: Request, status: str = "", q: str = "", fmt: str = "html"):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    qq = db.query(MsgLog)
    if status: qq = qq.filter_by(status=status)
    if q: qq = qq.filter(MsgLog.body.contains(q)|MsgLog.phone.contains(q))
    logs = qq.order_by(desc(MsgLog.sent_at)).limit(500).all()
    if fmt=="csv":
        out = io.StringIO(); w = csv.writer(out)
        w.writerow(["ID","Phone","Direction","Status","Body","Error","Sent"])
        for l in logs: w.writerow([l.id,l.phone or"",l.direction,l.status,l.body,l.error or"",str(l.sent_at or"")])
        db.close()
        return Response(out.getvalue(),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=report.csv"})
    db.close()
    return tpl.TemplateResponse("reports.html",{"request":request,"user":u,"logs":logs,"status":status,"q":q})

# ══ INBOX ══
@app.get("/inbox")
async def inbox(request: Request, view: str = "inbox"):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine)
    inbound = db.query(MsgLog).filter(MsgLog.direction=="inbound").order_by(desc(MsgLog.sent_at)).limit(200).all()
    outbound = db.query(MsgLog).filter(MsgLog.direction=="outbound").order_by(desc(MsgLog.sent_at)).limit(50).all()
    drafts = db.query(Campaign).filter_by(status="draft").order_by(desc(Campaign.created_at)).limit(20).all()
    in_count = db.query(func.count(MsgLog.id)).filter_by(direction="inbound").scalar() or 0
    out_count = db.query(func.count(MsgLog.id)).filter_by(direction="outbound").scalar() or 0
    draft_count = db.query(func.count(Campaign.id)).filter_by(status="draft").scalar() or 0
    db.close()
    return tpl.TemplateResponse("inbox.html",{
        "request":request,"user":u,"view":view,
        "inbound":inbound,"outbound":outbound,"drafts":drafts,
        "in_count":in_count,"out_count":out_count,"draft_count":draft_count,"ai_ok":bool(ai_key())
    })

@app.post("/api/inbox/reply")
async def inbox_reply(request: Request):
    f = await request.form()
    log_id = f.get("log_id",""); body = f.get("body",""); frm = f.get("from","")
    sim = int(f.get("sim","1")or 1)
    db = Session(engine)
    try:
        ok,mid = send_sms(frm,body,sim)
        orig = db.query(MsgLog).filter_by(id=log_id).first()
        if orig:
            reply_log = MsgLog(campaign_id=orig.campaign_id or "",contact_id=orig.contact_id,
                              phone=frm,body=body,direction="outbound",
                              status="sent" if ok else "failed",
                              msgid=mid if ok else "",sent_at=datetime.utcnow())
            db.add(reply_log)
        db.commit()
    except Exception as e:
        db.rollback(); return HTMLResponse(f"Error: {e}",500)
    finally: db.close()
    return RedirectResponse("/inbox",303)

# ══ AUTO-REPLY ══
@app.get("/autoreply")
async def autoreply(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    db = Session(engine); rs = db.query(Rule).order_by(desc(Rule.id)).all(); db.close()
    return tpl.TemplateResponse("autoreply.html",{"request":request,"user":u,"rules":rs,"ai_ok":bool(ai_key())})

@app.post("/api/autoreply/create")
async def autoreply_create(request: Request):
    f = await request.form(); db = Session(engine)
    db.add(Rule(keyword=f.get("keyword",""),reply=f.get("response",""),match=f.get("match_type","exact"),use_ai=f.get("use_ai")=="1"))
    db.commit(); db.close()
    return RedirectResponse("/autoreply",303)

@app.post("/api/autoreply/toggle")
async def autoreply_toggle(request: Request):
    f = await request.form(); db = Session(engine)
    r = db.query(Rule).filter_by(id=f.get("id","")).first()
    if r: r.active = not r.active; db.commit()
    db.close(); return RedirectResponse("/autoreply",303)

# ══ WEBHOOK ══
@app.post("/api/webhook/smsgateway")
async def webhook(request: Request):
    db = Session(engine)
    try:
        ct = request.headers.get("content-type","")
        body = {}
        if ct and "json" in ct: body = await request.json()
        else:
            try:
                txt = await request.body()
                body = json.loads(txt)
            except: body = {}
        
        mid = body.get("id","") or body.get("message_id","")
        if mid:
            s = str(body.get("status","")).lower()
            m = "delivered" if "deliver" in s else "failed" if "fail" in s else "sent"
            log = db.query(MsgLog).filter_by(msgid=mid).first()
            if log:
                log.status = m
                if m == "delivered": log.delivered_at = datetime.utcnow()
        
        frm = body.get("from","") or body.get("number","") or body.get("sender","")
        txt = body.get("text","") or body.get("message","") or body.get("body","")
        if frm and txt and len(txt.strip()) > 0:
            ctact = db.query(Contact).filter_by(phone=frm).first()
            if not ctact:
                ctact = Contact(phone=frm, name=frm)
                db.add(ctact); db.flush()
            
            in_log = MsgLog(campaign_id="", phone=frm, body=txt, direction="inbound", status="delivered",
                           sent_at=datetime.utcnow(), contact_id=ctact.id)
            db.add(in_log)
            
            reply = None
            rules = db.query(Rule).filter_by(active=True).all()
            for r in rules:
                matched = False
                if r.match=="exact" and txt.strip().lower()==r.keyword.lower().strip(): matched=True
                elif r.match=="contains" and r.keyword.lower() in txt.lower(): matched=True
                elif r.match=="regex":
                    try: matched=bool(re.search(r.keyword,txt,re.I))
                    except: pass
                if matched:
                    if r.use_ai and ai_key():
                        ar = call_ai([{"role":"system","content":"Reply under 160 chars. Helpful."},
                                      {"role":"user","content":f"'{txt[:200]}'"}],max_tokens=200)
                        reply = (ar or r.reply)[:160]
                    else: reply = r.reply
                    break
            
            if reply:
                try:
                    ok, smid = send_sms(frm, reply)
                    reply_log = MsgLog(campaign_id="", phone=frm, body=reply, direction="outbound",
                                      status="sent" if ok else "failed",
                                      msgid=smid if ok else "", sent_at=datetime.utcnow(), contact_id=ctact.id)
                    db.add(reply_log)
                except: pass
            
            admin = db.query(User).filter(User.onesignal_id!="",User.onesignal_app!="",User.onesignal_key!="").first()
            if admin:
                send_onesignal(admin.onesignal_id, ctact.name or frm, txt[:160],
                              admin.onesignal_app, admin.onesignal_key)
        
        db.commit()
    except Exception as e:
        db.rollback()
        print(f"Webhook error: {e}")
    finally: db.close()
    return JSONResponse({"ok": True})

@app.get("/api/webhook/smsgateway")
async def webhook_get(): return JSONResponse({"ok": True})

# ══ DEBUGGER ══
@app.get("/api/debug")
async def debug_page(request: Request):
    u = get_user(request)
    if not u: return RedirectResponse("/",303)
    
    lines = [f"=== BulkSMS Debug Report ===",
             f"Time: {datetime.utcnow().isoformat()}",
             f"\n-- Database --"]
    db = Session(engine)
    lines.append(f"DB: {DB_PATH}")
    lines.append(f"Users: {db.query(func.count(User.id)).scalar()}")
    lines.append(f"Contacts: {db.query(func.count(Contact.id)).scalar()}")
    lines.append(f"Lists: {db.query(func.count(ContactList.id)).scalar()}")
    lines.append(f"Campaigns: {db.query(func.count(Campaign.id)).scalar()}")
    lines.append(f"Sent: {db.query(func.count(MsgLog.id)).filter(MsgLog.direction=='outbound',MsgLog.status.in_(['sent','delivered'])).scalar()}")
    lines.append(f"Failed: {db.query(func.count(MsgLog.id)).filter_by(direction='outbound',status='failed').scalar()}")
    lines.append(f"Inbound: {db.query(func.count(MsgLog.id)).filter_by(direction='inbound').scalar()}")
    
    recent_fails = db.query(MsgLog).filter_by(status="failed",direction="outbound").order_by(desc(MsgLog.sent_at)).limit(10).all()
    if recent_fails:
        lines.append("\n-- Recent Failures --")
        for fl in recent_fails: lines.append(f"  {fl.phone}: {(fl.error or '')[:80]}")
    db.close()
    
    gw_ok,gw_msg = test_gw()
    lines.append(f"\n-- SMS Gateway --")
    lines.append(f"{'✅' if gw_ok else '❌'} {gw_msg}")
    
    ak = ai_key()
    lines.append(f"\n-- AI ({ai_prov()}) --")
    lines.append(f"Key set: {bool(ak)} (len: {len(ak)})")
    if ak:
        ai_ok,ai_msg = test_ai()
        lines.append(f"Test: {'✅' if ai_ok else '❌'} {ai_msg}")
    
    lines.append(f"\n-- OneSignal --")
    lines.append(f"Player ID: {u.get('onesignal_id','Not set')[:30] if u.get('onesignal_id') else 'Not set'}")
    lines.append(f"App set: {bool(u.get('onesignal_app'))}, Key set: {bool(u.get('onesignal_key'))}")
    
    lines.append(f"\n-- Env --")
    lines.append(f"Python: {sys.version.split()[0]}")
    for k in sorted(os.environ.keys()):
        if any(x in k.upper() for x in ["SMS","GATEWAY","XAI","ONESIGNAL","JWT","OPENAI","GEMINI"]):
            v = os.environ[k]
            lines.append(f"  {k}={v[:15]}...{v[-5:] if len(v)>20 else ''}")
    
    return HTMLResponse("<pre style=padding:16px;font-family:monospace;font-size:13px;line-height:1.6;background:#1a1a2e;color:#e2e8f0;white-space:pre-wrap>"+"\n".join(lines)+"</pre>")

# ══ MANIFEST / HEALTH ══
@app.get("/manifest.json")
async def manifest():
    return JSONResponse({"name":"BulkSMS","short_name":"BulkSMS","start_url":"/dashboard","display":"standalone",
        "background_color":"#F4F2FA","theme_color":"#3D0F73",
        "icons":[{"src":"/static/icons/icon-192.png","sizes":"192x192","type":"image/png"},
                  {"src":"/static/icons/icon-512.png","sizes":"512x512","type":"image/png"}]})

@app.get("/health")
async def health(): return {"ok":True}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app,host="0.0.0.0",port=int(os.getenv("PORT","8000")))
