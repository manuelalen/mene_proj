import os
import json
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from dotenv import load_dotenv

from .db import init_db_pool, pool
from .auth import (
    COOKIE_NAME,
    create_session,
    revoke_session,
    verify_password,
    get_current_user,
)

load_dotenv()

APP_TZ = ZoneInfo("Europe/Madrid")

app = FastAPI()
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))


def _parse_date(s: str | None):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s).date()
    except ValueError:
        return None


def cookie_secure() -> bool:
    return os.getenv("COOKIE_SECURE", "0").strip() == "1"


@app.on_event("startup")
async def startup():
    await init_db_pool()


@app.get("/login", response_class=HTMLResponse)
async def login_get(request: Request):
    user = await get_current_user(request)
    if user:
        return RedirectResponse("/", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request, "error": None, "user": None})


@app.post("/login")
async def login_post(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    q = """
    select id, email, password_hash, display_name
    from prd_meneitos.app_users
    where email = $1 and is_active = true
    """
    async with pool().acquire() as con:
        row = await con.fetchrow(q, email)

    if not row or not verify_password(password, row["password_hash"]):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Credenciales incorrectas.", "user": None},
            status_code=401,
        )

    token = await create_session(str(row["id"]))
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie(
        COOKIE_NAME,
        token,
        httponly=True,
        secure=cookie_secure(),
        samesite="lax",
        max_age=60 * 60 * 24 * 30,
    )
    return resp


@app.post("/logout")
async def logout(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        await revoke_session(token)
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie(COOKIE_NAME)
    return resp


@app.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    start: str | None = None,
    end: str | None = None,
    city: str | None = None,
    protection: str | None = None,
):
    user = await get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)

    start_d = _parse_date(start)
    end_d = _parse_date(end)

    protection_val = None
    if protection in ("true", "false"):
        protection_val = (protection == "true")

    filters = []
    params = [user["id"]]
    idx = 2  # $1 is user_id

    if start_d:
        filters.append(f"happened_at::date >= ${idx}")
        params.append(start_d)
        idx += 1
    if end_d:
        filters.append(f"happened_at::date <= ${idx}")
        params.append(end_d)
        idx += 1
    if city:
        filters.append(f"city = ${idx}")
        params.append(city)
        idx += 1
    if protection_val is not None:
        filters.append(f"protection_used = ${idx}")
        params.append(protection_val)
        idx += 1

    where_extra = (" and " + " and ".join(filters)) if filters else ""

    q_events = f"""
    select id, happened_at, city, place, duration_minutes, protection_used, notes
    from prd_meneitos.sex_events
    where user_id = $1
    {where_extra}
    order by happened_at desc
    limit 200
    """

    q_total = f"""
    select count(*)::int as c
    from prd_meneitos.sex_events
    where user_id = $1
    {where_extra}
    """

    q_last30 = """
    select count(*)::int as c
    from prd_meneitos.sex_events
    where user_id = $1
      and happened_at >= now() - interval '30 days'
    """

    q_this_month = """
    select count(*)::int as c
    from prd_meneitos.sex_events
    where user_id = $1
      and date_trunc('month', happened_at) = date_trunc('month', now())
    """

    q_series = f"""
    select date_trunc('month', happened_at) as bucket, count(*)::int as c
    from prd_meneitos.sex_events
    where user_id = $1
    {where_extra}
    group by 1
    order by 1
    """

    q_cities = """
    select distinct city
    from prd_meneitos.sex_events
    where user_id = $1 and city is not null and city <> ''
    order by 1
    """

    async with pool().acquire() as con:
        events = await con.fetch(q_events, *params)
        total = (await con.fetchrow(q_total, *params))["c"]
        last30 = (await con.fetchrow(q_last30, user["id"]))["c"]
        this_month = (await con.fetchrow(q_this_month, user["id"]))["c"]
        series = await con.fetch(q_series, *params)
        cities = await con.fetch(q_cities, user["id"])

    series_payload = [{"x": s["bucket"].date().isoformat(), "y": s["c"]} for s in series]

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "user": user,
            "events": [dict(r) for r in events],
            "total": total,
            "last30": last30,
            "this_month": this_month,
            "series_json": json.dumps(series_payload),
            "cities": [c["city"] for c in cities],
            "filters": {"start": start or "", "end": end or "", "city": city or "", "protection": protection or ""},
        },
    )


@app.get("/events/new", response_class=HTMLResponse)
async def new_event_get(request: Request):
    user = await get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)

    now_local = datetime.now(APP_TZ).replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M")

    return templates.TemplateResponse(
        "new_event.html",
        {"request": request, "user": user, "now_local": now_local},
    )


@app.post("/events")
async def new_event_post(
    request: Request,
    happened_at: str = Form(...),  # datetime-local (sin zona)
    city: str = Form(""),
    place: str = Form(""),
    notes: str = Form(""),
    duration_minutes: str = Form(""),
    protection_used: str = Form("false"),
):
    user = await get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)

    # Convertimos datetime-local (Europe/Madrid) -> UTC timestamptz
    try:
        naive = datetime.fromisoformat(happened_at)
        local_dt = naive.replace(tzinfo=APP_TZ)
        dt_utc = local_dt.astimezone(timezone.utc)
    except ValueError:
        dt_utc = datetime.now(timezone.utc)

    dur = None
    try:
        dur = int(duration_minutes) if duration_minutes.strip() else None
    except ValueError:
        dur = None

    prot = (protection_used == "true")

    q = """
    insert into prd_meneitos.sex_events
      (user_id, happened_at, city, place, notes, duration_minutes, protection_used)
    values ($1, $2, $3, $4, $5, $6, $7)
    """

    async with pool().acquire() as con:
        await con.execute(
            q,
            user["id"],
            dt_utc,
            city.strip() or None,
            place.strip() or None,
            notes.strip() or None,
            dur,
            prot,
        )

    return RedirectResponse("/", status_code=302)
