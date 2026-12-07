import os, time, secrets, datetime as dt, calendar
from typing import Literal, Optional
import bcrypt, jwt
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Integer, Date, DateTime, ForeignKey, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DB = os.environ.get("DATABASE_URL", "sqlite:///./dev.db")
if DB.startswith("postgres://"): DB = DB.replace("postgres://", "postgresql+psycopg2://", 1)
elif DB.startswith("postgresql://"): DB = DB.replace("postgresql://", "postgresql+psycopg2://", 1)
SECRET = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(48)  # set SECRET_KEY in production
engine = create_engine(DB, pool_pre_ping=True)
Session_ = sessionmaker(engine, expire_on_commit=False)

class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(60), unique=True)
    pw_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(10), default="staff")  # owner | staff
    active: Mapped[bool] = mapped_column(default=True)
class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[str] = mapped_column(String(200))
class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[int] = mapped_column(primary_key=True)
    first_name: Mapped[str] = mapped_column(String(60))
    second_name: Mapped[str] = mapped_column(String(60))
    last_name: Mapped[str] = mapped_column(String(60))
    id_type: Mapped[str] = mapped_column(String(20))
    id_number: Mapped[str] = mapped_column(String(40), unique=True)
    house_number: Mapped[str] = mapped_column(String(20))
    phone: Mapped[str] = mapped_column(String(30), default="")
    monthly_rent: Mapped[int] = mapped_column(Integer)
class Payment(Base):
    __tablename__ = "payments"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    receipt_no: Mapped[str] = mapped_column(String(20), default="")
    paid_on: Mapped[dt.date] = mapped_column(Date)
    amount: Mapped[int] = mapped_column(Integer)
    months: Mapped[int] = mapped_column(Integer)
    start_date: Mapped[dt.date] = mapped_column(Date)
    end_date: Mapped[dt.date] = mapped_column(Date)
    created_by: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
Base.metadata.create_all(engine)

def add_months(d: dt.date, m: int) -> dt.date:
    y, mo = divmod(d.month - 1 + m, 12)
    y += d.year; mo += 1
    return dt.date(y, mo, min(d.day, calendar.monthrange(y, mo)[1]))

def db():
    with Session_() as s: yield s

def hash_pw(p): return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()
def make_token(u): return jwt.encode({"sub": str(u.id), "exp": int(time.time()) + 8 * 3600}, SECRET, "HS256")

def current(request: Request, s: Session = Depends(db)) -> User:
    h = request.headers.get("authorization", "")
    try:
        data = jwt.decode(h.split(" ", 1)[1], SECRET, algorithms=["HS256"])
        u = s.get(User, int(data["sub"]))
    except Exception:
        raise HTTPException(401, "Not authenticated")
    if not u or not u.active: raise HTTPException(401, "Not authenticated")
    return u

def owner(u: User = Depends(current)) -> User:
    if u.role != "owner": raise HTTPException(403, "Owner only")
    return u

app = FastAPI(title="Rental Manager", docs_url=None, redoc_url=None)

@app.middleware("http")
async def headers(request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api"): r.headers["Cache-Control"] = "no-store"
    return r

# ---- auth
attempts: dict = {}
def throttle(ip):
    now = time.time(); a = [t for t in attempts.get(ip, []) if now - t < 600]
    if len(a) >= 8: raise HTTPException(429, "Too many attempts. Try again in 10 minutes.")
    a.append(now); attempts[ip] = a

class Setup(BaseModel):
    business: str = Field(min_length=2, max_length=120)
    username: str = Field(min_length=3, max_length=60)
    password: str = Field(min_length=8, max_length=100)
class Login(BaseModel):
    username: str; password: str

@app.get("/api/status")
def status(s: Session = Depends(db)):
    n = s.scalar(select(User.id).limit(1))
    b = s.get(Setting, "business")
    return {"needs_setup": n is None, "business": b.value if b else "Rental Manager"}

@app.post("/api/setup")
def setup(d: Setup, s: Session = Depends(db)):
    if s.scalar(select(User.id).limit(1)) is not None: raise HTTPException(403, "Already set up")
    u = User(username=d.username.strip().lower(), pw_hash=hash_pw(d.password), role="owner")
    s.add(u); s.merge(Setting(key="business", value=d.business.strip())); s.commit()
    return {"token": make_token(u)}

@app.post("/api/login")
def login(d: Login, request: Request, s: Session = Depends(db)):
    throttle(request.client.host if request.client else "x")
    u = s.scalar(select(User).where(User.username == d.username.strip().lower()))
    ok = u and u.active and bcrypt.checkpw(d.password.encode(), u.pw_hash.encode())
    if not ok: raise HTTPException(401, "Wrong username or password")
    return {"token": make_token(u)}

@app.get("/api/me")
def me(u: User = Depends(current), s: Session = Depends(db)):
    b = s.get(Setting, "business")
    return {"username": u.username, "role": u.role, "business": b.value if b else ""}

# ---- users (owner manages staff)
class NewUser(BaseModel):
    username: str = Field(min_length=3, max_length=60)
    password: str = Field(min_length=8, max_length=100)
@app.get("/api/users")
def users(_: User = Depends(owner), s: Session = Depends(db)):
    return [{"id": x.id, "username": x.username, "role": x.role, "active": x.active} for x in s.scalars(select(User).order_by(User.id))]
@app.post("/api/users")
def add_user(d: NewUser, _: User = Depends(owner), s: Session = Depends(db)):
    name = d.username.strip().lower()
    if s.scalar(select(User.id).where(User.username == name)): raise HTTPException(409, "Username taken")
    s.add(User(username=name, pw_hash=hash_pw(d.password), role="staff")); s.commit(); return {"ok": True}
@app.post("/api/users/{uid}/toggle")
def toggle(uid: int, me_: User = Depends(owner), s: Session = Depends(db)):
    u = s.get(User, uid)
    if not u or u.id == me_.id: raise HTTPException(400, "Not allowed")
    u.active = not u.active; s.commit(); return {"active": u.active}
@app.put("/api/business")
def biz(d: dict, _: User = Depends(owner), s: Session = Depends(db)):
    v = str(d.get("business", "")).strip()[:120]
    if len(v) < 2: raise HTTPException(400, "Invalid name")
    s.merge(Setting(key="business", value=v)); s.commit(); return {"ok": True}

# ---- tenants
class TenantIn(BaseModel):
    first_name: str = Field(min_length=1, max_length=60)
    second_name: str = Field(min_length=1, max_length=60)
    last_name: str = Field(min_length=1, max_length=60)
    id_type: Literal["National ID (NIDA)", "Passport"]
    id_number: str = Field(min_length=3, max_length=40)
    house_number: str = Field(min_length=1, max_length=20)
    phone: str = Field(default="", max_length=30)
    monthly_rent: int = Field(gt=0, lt=10**10)
def tdict(t): return {c.name: getattr(t, c.name) for c in Tenant.__table__.columns}

@app.get("/api/tenants")
def tenants(_: User = Depends(current), s: Session = Depends(db)):
    return [tdict(t) for t in s.scalars(select(Tenant).order_by(Tenant.house_number))]
@app.post("/api/tenants")
def add_tenant(d: TenantIn, _: User = Depends(current), s: Session = Depends(db)):
    if s.scalar(select(Tenant.id).where(Tenant.id_number == d.id_number.strip())): raise HTTPException(409, "ID/passport number already registered")
    t = Tenant(**{**d.model_dump(), "id_number": d.id_number.strip()}); s.add(t); s.commit(); return tdict(t)
@app.put("/api/tenants/{tid}")
def edit_tenant(tid: int, d: TenantIn, _: User = Depends(current), s: Session = Depends(db)):
    t = s.get(Tenant, tid)
    if not t: raise HTTPException(404, "Not found")
    dup = s.scalar(select(Tenant.id).where(Tenant.id_number == d.id_number.strip(), Tenant.id != tid))
    if dup: raise HTTPException(409, "ID/passport number already registered")
    for k, v in d.model_dump().items(): setattr(t, k, v.strip() if isinstance(v, str) else v)
    s.commit(); return tdict(t)
@app.delete("/api/tenants/{tid}", status_code=204)
def del_tenant(tid: int, _: User = Depends(owner), s: Session = Depends(db)):
    t = s.get(Tenant, tid)
    if t:
        for p in s.scalars(select(Payment).where(Payment.tenant_id == tid)): s.delete(p)
        s.delete(t); s.commit()

# ---- payments
class PayIn(BaseModel):
    tenant_id: int
    paid_on: dt.date
    start_date: dt.date
    months: Literal[3, 6, 12]
    amount: int = Field(gt=0, lt=10**10)
def pdict(p): return {c.name: (getattr(p, c.name).isoformat() if isinstance(getattr(p, c.name), dt.date) else getattr(p, c.name)) for c in Payment.__table__.columns}

@app.get("/api/payments")
def payments(_: User = Depends(current), s: Session = Depends(db)):
    return [pdict(p) for p in s.scalars(select(Payment).order_by(Payment.paid_on.desc(), Payment.id.desc()))]
@app.post("/api/payments")
def add_payment(d: PayIn, u: User = Depends(current), s: Session = Depends(db)):
    if not s.get(Tenant, d.tenant_id): raise HTTPException(404, "Client not found")
    p = Payment(tenant_id=d.tenant_id, paid_on=d.paid_on, amount=d.amount, months=d.months,
                start_date=d.start_date, end_date=add_months(d.start_date, d.months), created_by=u.username)
    s.add(p); s.flush(); p.receipt_no = f"RC-{p.id:04d}"; s.commit(); return pdict(p)
@app.delete("/api/payments/{pid}", status_code=204)
def del_payment(pid: int, _: User = Depends(owner), s: Session = Depends(db)):
    p = s.get(Payment, pid)
    if p: s.delete(p); s.commit()

@app.get("/")
def index(): return FileResponse(os.path.join(os.path.dirname(__file__), "index.html"), headers={"Cache-Control": "no-store"})
