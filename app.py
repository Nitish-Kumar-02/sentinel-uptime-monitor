import os, secrets, hashlib, hmac, time, socket, ipaddress, asyncio
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
import httpx
from fastapi import FastAPI, HTTPException, Request, Depends, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Integer, Boolean, ForeignKey, select, delete
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session

engine=create_engine(os.getenv('DATABASE_URL','sqlite:///sentinel.db'))
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__='users'
    id: Mapped[int]=mapped_column(primary_key=True)
    email: Mapped[str]=mapped_column(String(254),unique=True)
    password: Mapped[str]=mapped_column(String(200))
class Token(Base):
    __tablename__='tokens'
    key: Mapped[str]=mapped_column(String(64),primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey('users.id'))
    expires: Mapped[int]
class Monitor(Base):
    __tablename__='monitors'
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey('users.id'))
    name: Mapped[str]=mapped_column(String(100))
    url: Mapped[str]=mapped_column(String(2048))
    public: Mapped[bool]=mapped_column(Boolean,default=False)
class Check(Base):
    __tablename__='checks'
    id: Mapped[int]=mapped_column(primary_key=True)
    monitor_id: Mapped[int]=mapped_column(ForeignKey('monitors.id'),index=True)
    at: Mapped[int]
    ok: Mapped[bool]
    ms: Mapped[int]
    detail: Mapped[str]=mapped_column(String(200))
class Incident(Base):
    __tablename__='incidents'
    id: Mapped[int]=mapped_column(primary_key=True)
    monitor_id: Mapped[int]=mapped_column(ForeignKey('monitors.id'))
    opened: Mapped[int]
    closed: Mapped[int|None]
    detail: Mapped[str]=mapped_column(String(200))
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def password_hash(p,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+':'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
def validate_url(url):
    u=urlsplit(url)
    if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.port not in (None,80,443): raise ValueError('Only public HTTP(S) URLs on standard ports are allowed')
    return u
async def probe(url):
    start=time.monotonic()
    try:
        u=validate_url(url)
        # Resolve once and connect to the validated IP, preventing DNS rebinding.
        records=await asyncio.wait_for(asyncio.to_thread(socket.getaddrinfo,u.hostname,u.port or (443 if u.scheme=='https' else 80),type=socket.SOCK_STREAM),5)
        ips=[r[4][0] for r in records]
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips): raise ValueError('Non-public address blocked')
        ip=ips[0]; authority=f'[{ip}]' if ':' in ip else ip
        target=f'{u.scheme}://{authority}:{u.port or (443 if u.scheme=="https" else 80)}{u.path or "/"}'+('?' + u.query if u.query else '')
        async with httpx.AsyncClient(timeout=8,follow_redirects=False,trust_env=False) as client:
            async with client.stream('GET',target,headers={'Host':u.netloc,'User-Agent':'SentinelMonitor/1.0'},extensions={'sni_hostname':u.hostname}) as r:
                return r.status_code<400,int((time.monotonic()-start)*1000),f'HTTP {r.status_code}'
    except Exception as e: return False,int((time.monotonic()-start)*1000),type(e).__name__
async def run_check(mid,url):
    ok,ms,detail=await probe(url); now=int(time.time())
    with Session(engine) as db:
        if not db.get(Monitor,mid): return
        db.add(Check(monitor_id=mid,at=now,ok=ok,ms=ms,detail=detail))
        incident=db.scalar(select(Incident).where(Incident.monitor_id==mid,Incident.closed.is_(None)))
        if not ok and not incident: db.add(Incident(monitor_id=mid,opened=now,detail=detail))
        if ok and incident: incident.closed=now
        db.commit()
async def worker():
    while True:
        with Session(engine) as db: monitors=[(m.id,m.url) for m in db.scalars(select(Monitor))]
        for mid,url in monitors:
            try: await run_check(mid,url)
            except Exception: pass
        await asyncio.sleep(60)
@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(engine)
    task=asyncio.create_task(worker()) if os.getenv('MONITOR_WORKER','1')=='1' else None
    yield
    if task: task.cancel(); await asyncio.gather(task,return_exceptions=True)
app=FastAPI(title='Sentinel',lifespan=lifespan)
def db_session():
    with Session(engine) as db: yield db
def current(request:Request,db:Session=Depends(db_session)):
    token=db.get(Token,digest(request.cookies.get('sentinel','')))
    if not token or token.expires<int(time.time()): raise HTTPException(401,'Sign in required')
    return token.user_id
class Credentials(BaseModel):
    email:str=Field(min_length=3,max_length=254)
    password:str=Field(min_length=10,max_length=128)
class MonitorInput(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    url:str=Field(max_length=2048)
    public:bool=False
@app.get('/api/health')
def health(): return {'status':'ok'}
@app.post('/api/register')
def register(c:Credentials,db:Session=Depends(db_session)):
    email=c.email.strip().lower()
    if '@' not in email: raise HTTPException(400,'Invalid email')
    if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,'Account exists')
    db.add(User(email=email,password=password_hash(c.password))); db.commit(); return {'ok':True}
@app.post('/api/login')
def login(c:Credentials,response:Response,db:Session=Depends(db_session)):
    u=db.scalar(select(User).where(User.email==c.email.strip().lower()))
    if not u or not hmac.compare_digest(u.password,password_hash(c.password,u.password.split(':')[0])): raise HTTPException(401,'Invalid credentials')
    raw=secrets.token_urlsafe(32); db.add(Token(key=digest(raw),user_id=u.id,expires=int(time.time())+86400)); db.commit()
    response.set_cookie('sentinel',raw,httponly=True,samesite='strict',secure=os.getenv('COOKIE_SECURE')=='1',max_age=86400); return {'ok':True}
@app.post('/api/logout')
def logout(request:Request,response:Response,db:Session=Depends(db_session)):
    db.execute(delete(Token).where(Token.key==digest(request.cookies.get('sentinel','')))); db.commit(); response.delete_cookie('sentinel'); return {'ok':True}
def summary(db,m):
    checks=list(db.scalars(select(Check).where(Check.monitor_id==m.id).order_by(Check.id.desc()).limit(100)))
    return {'id':m.id,'name':m.name,'url':m.url,'public':m.public,'status':'up' if checks and checks[0].ok else 'down' if checks else 'pending','uptime':round(sum(c.ok for c in checks)/len(checks)*100,2) if checks else None,'latency':checks[0].ms if checks else None,'checks':[{'at':c.at,'ok':c.ok,'ms':c.ms,'detail':c.detail} for c in reversed(checks)]}
@app.get('/api/monitors')
def monitors(uid:int=Depends(current),db:Session=Depends(db_session)): return [summary(db,m) for m in db.scalars(select(Monitor).where(Monitor.user_id==uid))]
@app.post('/api/monitors')
def add_monitor(c:MonitorInput,uid:int=Depends(current),db:Session=Depends(db_session)):
    try: validate_url(c.url)
    except ValueError as e: raise HTTPException(400,str(e))
    if len(list(db.scalars(select(Monitor).where(Monitor.user_id==uid))))>=10: raise HTTPException(400,'Maximum 10 monitors')
    m=Monitor(user_id=uid,**c.model_dump()); db.add(m); db.commit(); return {'id':m.id}
@app.delete('/api/monitors/{mid}')
def remove(mid:int,uid:int=Depends(current),db:Session=Depends(db_session)):
    m=db.get(Monitor,mid)
    if not m or m.user_id!=uid: raise HTTPException(404)
    for model in (Check,Incident): db.execute(delete(model).where(model.monitor_id==mid))
    db.delete(m); db.commit(); return {'ok':True}
@app.get('/api/incidents')
def incidents(uid:int=Depends(current),db:Session=Depends(db_session)):
    return [{'name':m.name,'opened':i.opened,'closed':i.closed,'detail':i.detail} for i,m in db.execute(select(Incident,Monitor).join(Monitor).where(Monitor.user_id==uid).order_by(Incident.id.desc()).limit(100))]
@app.get('/api/status/{mid}')
def status(mid:int,db:Session=Depends(db_session)):
    m=db.get(Monitor,mid)
    if not m or not m.public: raise HTTPException(404)
    s=summary(db,m); s.pop('url'); return s
app.mount('/',StaticFiles(directory='static',html=True),name='static')
