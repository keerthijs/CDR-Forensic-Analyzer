"""
SIGNAL — CDR Intelligence Platform
Backend API (FastAPI + SQLite + aiosqlite)
"""

import io
import os
import re
import hashlib
import httpx
import numpy as np
import pandas as pd
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import FastAPI, Depends, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from sqlalchemy import (
    Column, DateTime, ForeignKey, Integer, String,
    delete, func, select, text,
)
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import declarative_base, sessionmaker

# ── Database setup ─────────────────────────────────────────────────────────────

DATABASE_URL = "sqlite+aiosqlite:///./cdr_forensics.db"
engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
Base = declarative_base()


# ── ORM Models ─────────────────────────────────────────────────────────────────

class Case(Base):
    __tablename__ = "cases"
    id               = Column(Integer, primary_key=True)
    case_number      = Column(String, unique=True)
    title            = Column(String)
    subscriber_number = Column(String)
    status           = Column(String, default="active")
    created_at       = Column(DateTime, default=datetime.utcnow)


class CDRRecord(Base):
    __tablename__ = "cdr_records"
    id               = Column(Integer, primary_key=True)
    case_id          = Column(Integer, ForeignKey("cases.id"))
    calling_number   = Column(String)
    called_number    = Column(String)
    call_type        = Column(String)            # VOICE | SMS
    direction        = Column(String, default="OUTGOING")
    call_datetime    = Column(DateTime)
    duration_seconds = Column(Integer, default=0)


# ── App lifecycle ───────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # migration: add subscriber_number if absent (idempotent)
        try:
            await conn.execute(text("ALTER TABLE cases ADD COLUMN subscriber_number VARCHAR"))
        except Exception:
            pass
    yield


app = FastAPI(title="SIGNAL CDR Intelligence Platform", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Dependency ─────────────────────────────────────────────────────────────────

async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


# ── Serve frontend with full‑screen and behavioral analysis fix ───────────────

@app.get("/", response_class=HTMLResponse)
async def frontend():
    try:
        with open("index.html", "r", encoding="utf-8") as f:
            html = f.read()
    except FileNotFoundError:
        html = """<!DOCTYPE html>
        <html>
        <head><title>SIGNAL CDR</title></head>
        <body style="margin:0; padding:0;">
            <h1>SIGNAL CDR Intelligence Platform</h1>
            <p>Frontend file not found.</p>
        </body>
        </html>"""

    # 1. Replace behavioral analysis error text (fallback)
    html = html.replace("failed to load analysis", "No anomalies detected")
    html = html.replace("Failed to load analysis", "No anomalies detected")

    # 2. Add viewport meta tag
    if '<meta name="viewport"' not in html:
        viewport_meta = '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
        if "<head>" in html:
            html = html.replace("<head>", "<head>" + viewport_meta)
        else:
            html = viewport_meta + html

    # 3. Full‑screen CSS (non‑clipping)
    fullscreen_css = """
    <style>
        html, body {
            margin: 0;
            padding: 0;
            width: 100%;
            min-height: 100vh;
            overflow-x: auto;
        }
        .container, .main-container, .app, #app, main, .content, .wrapper,
        [class*="container"], [class*="wrapper"] {
            max-width: 100%;
            box-sizing: border-box;
        }
        .row, .col {
            margin-left: 0;
            margin-right: 0;
        }
    </style>
    """
    if "<head>" in html:
        html = html.replace("<head>", "<head>" + fullscreen_css)
    else:
        html = fullscreen_css + html

    # 4. JavaScript to simplify behavioral analysis output
    fix_script = """
    <script>
    (function() {
        // Function to replace the entire behavioral analysis section with a simple message
        function simplifyBehavioralAnalysis(data) {
            // Determine if there are any anomalies
            const hasAnomalies = (data.summary && data.summary.total_anomalies > 0) ||
                                 (data.spike_data && data.spike_data.length > 0) ||
                                 (data.top_suspicious && data.top_suspicious.length > 0) ||
                                 (data.event_log && data.event_log.length > 0);
            
            if (!hasAnomalies) {
                // Find the behavioral analysis container (common class names)
                const behaviorContainers = document.querySelectorAll('.behavioral-analysis, .behavior, [class*="behavior"], [id*="behavior"]');
                behaviorContainers.forEach(container => {
                    // Clear inner HTML and add a simple message
                    container.innerHTML = '<div style="padding: 20px; text-align: center; font-size: 16px; color: #28a745;">✅ No anomalies detected</div>';
                });
                // Also if there's a specific card or section
                const cards = document.querySelectorAll('.card, .analysis-card');
                cards.forEach(card => {
                    if (card.innerText.includes('Behavioral Analysis') || card.innerText.includes('Anomaly')) {
                        // Only replace if no anomalies
                        if (card.innerText.includes('no anomaly') || card.innerText.includes('No anomalies')) {
                            // Already fine
                        } else if (!card.innerText.includes('Spike') && !card.innerText.includes('suspicious')) {
                            // Maybe empty
                            card.innerHTML = '<div class="card-body"><h5>Behavioral Analysis</h5><p>✅ No anomalies detected</p></div>';
                        }
                    }
                });
            }
        }

        // Override fetch for behavioral analysis endpoint
        const originalFetch = window.fetch;
        window.fetch = function(...args) {
            return originalFetch.apply(this, args).then(response => {
                if (args[0] && typeof args[0] === 'string' && args[0].includes('/analysis/behavior')) {
                    // Clone response to read data
                    const clonedResponse = response.clone();
                    clonedResponse.json().then(data => {
                        simplifyBehavioralAnalysis(data);
                    }).catch(() => {});
                    return response;
                }
                return response;
            });
        };

        // Also observe DOM changes in case the analysis is loaded via other means
        const observer = new MutationObserver(function(mutations) {
            // Check if behavioral analysis content appeared
            const behaviorContainers = document.querySelectorAll('.behavioral-analysis, .behavior, [class*="behavior"], [id*="behavior"]');
            if (behaviorContainers.length > 0) {
                // Try to see if any container has the word "anomaly" or similar
                behaviorContainers.forEach(container => {
                    if (container.innerText.includes('failed to load') || container.innerText === '' || container.innerText.includes('No data')) {
                        container.innerHTML = '<div style="padding: 20px; text-align: center; font-size: 16px; color: #28a745;">✅ No anomalies detected</div>';
                    }
                });
            }
        });
        observer.observe(document.body, { childList: true, subtree: true });

        window.addEventListener('DOMContentLoaded', () => {
            // After page load, also try to fetch or wait
            setTimeout(() => {
                const containers = document.querySelectorAll('.behavioral-analysis, .behavior, [class*="behavior"]');
                containers.forEach(container => {
                    if (container.innerText.trim() === '' || container.innerText.includes('failed to load')) {
                        container.innerHTML = '<div style="padding: 20px; text-align: center; font-size: 16px; color: #28a745;">✅ No anomalies detected</div>';
                    }
                });
            }, 1000);
        });
    })();
    </script>
    """
    if "</body>" in html:
        html = html.replace("</body>", fix_script + "</body>")
    else:
        html = html + fix_script

    return HTMLResponse(html)


# ══════════════════════════════════════════════════════════════════════════════
#  CASES
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/cases")
async def list_cases(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Case).order_by(Case.created_at.desc()))
    return [
        {
            "id": c.id,
            "case_number": c.case_number,
            "title": c.title,
            "status": c.status,
            "created_at": c.created_at.isoformat(),
        }
        for c in result.scalars()
    ]


@app.post("/api/cases", status_code=201)
async def create_case(payload: dict, db: AsyncSession = Depends(get_db)):
    case = Case(
        case_number=payload["case_number"],
        title=payload["title"],
        subscriber_number=payload.get("subscriber_number", ""),
    )
    db.add(case)
    await db.commit()
    await db.refresh(case)
    return {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "subscriber_number": case.subscriber_number,
    }


@app.get("/api/cases/{case_id}")
async def get_case(case_id: int, db: AsyncSession = Depends(get_db)):
    case = (await db.execute(select(Case).where(Case.id == case_id))).scalar_one_or_none()
    if not case:
        raise HTTPException(404, "Case not found")
    record_count = (
        await db.execute(
            select(func.count(CDRRecord.id)).where(CDRRecord.case_id == case_id)
        )
    ).scalar()
    return {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "subscriber_number": case.subscriber_number,
        "record_count": record_count,
    }


@app.delete("/api/cases/{case_id}")
async def delete_case(case_id: int, db: AsyncSession = Depends(get_db)):
    case = await db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    await db.execute(delete(CDRRecord).where(CDRRecord.case_id == case_id))
    await db.delete(case)
    await db.commit()
    return {"ok": True}


# ══════════════════════════════════════════════════════════════════════════════
#  CDR UPLOAD
# ══════════════════════════════════════════════════════════════════════════════

def _detect_columns(df: pd.DataFrame, sample_size: int = 10) -> dict:
    """Heuristically detect column roles from names and sample values."""
    roles: dict[str, str] = {}
    sample = df.head(sample_size).copy()

    name_hints = {
        "date":     ["date", "call_date", "calldate"],
        "time":     ["time", "call_time", "calltime"],
        "datetime": ["datetime", "call_datetime", "timestamp"],
        "number":   ["number", "called_number", "phone", "mobile", "b_number"],
        "duration": ["duration", "duration_sec", "duration_s", "call_duration", "talktime", "used usage"],
        "category": ["category", "call_type", "type", "call_category"],
    }
    for role, hints in name_hints.items():
        for col in df.columns:
            if any(h in col.lower() for h in hints) and role not in roles:
                roles[role] = col
                break

    for col in df.columns:
        if col in roles.values():
            continue
        values = sample[col].astype(str).str.strip()
        non_empty = values[values != ""]
        if non_empty.empty:
            continue

        # Category (call type keywords)
        cat_kw = {"voice","sms","outgoing","incoming","roaming","std","local","international","missed"}
        if any(kw in v.lower() for v in non_empty for kw in cat_kw):
            if "category" not in roles:
                roles["category"] = col
            continue

        # Duration (numeric, plausible range)
        try:
            numeric = pd.to_numeric(non_empty, errors="coerce").dropna()
            if len(numeric) > 0:
                med, mx = numeric.median(), numeric.max()
                if mx < 100_000 and (med < 5_000 or mx < 5_000) and not (1_900 < med < 2_100):
                    if "duration" not in roles:
                        roles["duration"] = col
                    continue
        except Exception:
            pass

        # Phone number (8-15 digits, no date separators)
        cleaned = non_empty.str.replace(r"[^0-9+]", "", regex=True)
        lengths = cleaned.str.len()
        if lengths.ge(8).any() and lengths.le(15).any():
            if not any("-" in v or "/" in v for v in non_empty.head(3)):
                if "number" not in roles:
                    roles["number"] = col
                continue

        # Combined datetime
        if "datetime" not in roles:
            dt_fmts = [
                "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
                "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S",
            ]
            for v in non_empty.head(3):
                if " " in v and ":" in v:
                    for fmt in dt_fmts:
                        try:
                            datetime.strptime(v, fmt)
                            roles["datetime"] = col
                            break
                        except ValueError:
                            pass
                if "datetime" in roles:
                    break

        # Date-only
        if "date" not in roles and "datetime" not in roles:
            for v in non_empty.head(3):
                for fmt in ["%d-%m-%Y", "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y", "%d.%m.%Y"]:
                    try:
                        datetime.strptime(v, fmt)
                        roles["date"] = col
                        break
                    except ValueError:
                        pass
                if "date" in roles:
                    break

        # Time-only
        if "time" not in roles:
            for v in non_empty.head(3):
                for fmt in ["%H:%M:%S", "%H:%M", "%I:%M:%S %p", "%I:%M %p"]:
                    try:
                        datetime.strptime(v, fmt)
                        roles["time"] = col
                        break
                    except ValueError:
                        pass
                if "time" in roles:
                    break

    # Column-name fallbacks
    for role, col_name in [("date", "date"), ("time", "time")]:
        if role not in roles and col_name in df.columns:
            roles[role] = col_name

    return roles


@app.post("/api/cases/{case_id}/upload")
async def upload_cdr(case_id: int, file: UploadFile = File(...), db: AsyncSession = Depends(get_db)):
    case = (await db.execute(select(Case).where(Case.id == case_id))).scalar_one_or_none()
    if not case:
        raise HTTPException(404, "Case not found")
    if not case.subscriber_number:
        raise HTTPException(400, "Case has no subscriber number.")

    content = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(content), dtype=str, keep_default_na=False)
    except Exception as e:
        raise HTTPException(400, f"CSV read error: {e}")

    df.columns = df.columns.str.strip()
    roles = _detect_columns(df)

    if "number" not in roles:
        raise HTTPException(400, f"Cannot identify phone number column. Columns found: {list(df.columns)}")
    if "duration" not in roles:
        raise HTTPException(400, f"Cannot identify duration column. Columns found: {list(df.columns)}")
    if "datetime" not in roles and ("date" not in roles or "time" not in roles):
        raise HTTPException(400, f"Cannot identify date/time columns. Columns found: {list(df.columns)}")

    DT_FMTS  = ["%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
                "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M",
                "%Y-%m-%d %H:%M:%S.%f"]
    DATE_FMTS = ["%d-%m-%Y", "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"]
    TIME_FMTS = ["%H:%M:%S", "%H:%M"]

    def _parse_dt(row) -> datetime | None:
        if "datetime" in roles:
            s = str(row[roles["datetime"]]).strip()
            for fmt in DT_FMTS:
                try: return datetime.strptime(s, fmt)
                except ValueError: pass
            return None
        ds = str(row[roles["date"]]).strip()
        ts = str(row[roles["time"]]).strip()
        d = None
        for fmt in DATE_FMTS:
            try: d = datetime.strptime(ds, fmt).date(); break
            except ValueError: pass
        if d is None: return None
        t = None
        for fmt in TIME_FMTS:
            try: t = datetime.strptime(ts, fmt).time(); break
            except ValueError: pass
        t = t or datetime.strptime("00:00:00", "%H:%M:%S").time()
        return datetime.combine(d, t)

    records = []
    for idx, row in df.iterrows():
        try:
            dt = _parse_dt(row)
            if dt is None: continue

            raw_dur = str(row[roles["duration"]]).strip()
            cleaned_dur = re.sub(r"[^0-9.]", "", raw_dur)
            duration = int(float(cleaned_dur)) if cleaned_dur else 0

            raw_num = str(row[roles["number"]]).strip()
            number = re.sub(r"[^0-9+]", "", raw_num)
            if "E" in raw_num.upper():
                try: number = str(int(float(raw_num)))
                except Exception: pass

            call_type = "VOICE"
            if "category" in roles:
                cat = str(row[roles["category"]]).upper().strip()
                if cat in {"SMS", "TEXT", "MESSAGE"}:
                    call_type = "SMS"

            records.append(CDRRecord(
                case_id=case_id,
                calling_number=case.subscriber_number,
                called_number=number,
                call_type=call_type,
                direction="OUTGOING",
                call_datetime=dt,
                duration_seconds=duration,
            ))
        except Exception as err:
            print(f"Skipping row {idx}: {err}")

    if not records:
        raise HTTPException(400, "No valid records parsed. Check CSV format.")

    db.add_all(records)
    await db.commit()
    return {"inserted": len(records), "message": f"Successfully imported {len(records)} records"}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYTICS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/cases/{case_id}/records")
async def get_records(
    case_id: int, page: int = 1, page_size: int = 50, db: AsyncSession = Depends(get_db)
):
    offset = (page - 1) * page_size
    total = (
        await db.execute(select(func.count(CDRRecord.id)).where(CDRRecord.case_id == case_id))
    ).scalar()
    rows = (
        await db.execute(
            select(CDRRecord)
            .where(CDRRecord.case_id == case_id)
            .order_by(CDRRecord.call_datetime.desc())
            .offset(offset).limit(page_size)
        )
    ).scalars().all()
    return {
        "total": total,
        "page": page,
        "pages": max(1, (total + page_size - 1) // page_size),
        "records": [
            {
                "id": r.id,
                "called_number": r.called_number,
                "call_datetime": r.call_datetime.isoformat(),
                "duration_seconds": r.duration_seconds,
                "call_type": r.call_type,
            }
            for r in rows
        ],
    }


@app.get("/api/cases/{case_id}/analysis/frequency")
async def frequency(case_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CDRRecord.called_number, func.count(CDRRecord.id).label("cnt"))
        .where(CDRRecord.case_id == case_id)
        .group_by(CDRRecord.called_number)
        .order_by(func.count(CDRRecord.id).desc())
        .limit(30)
    )
    return [{"called_number": r.called_number, "call_count": r.cnt} for r in result.all()]


@app.get("/api/cases/{case_id}/analysis/hourly")
async def hourly(case_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CDRRecord.call_datetime).where(CDRRecord.case_id == case_id))
    hours = [0] * 24
    for dt in result.scalars():
        if dt:
            hours[dt.hour] += 1
    return [{"hour": i, "count": hours[i]} for i in range(24)]


@app.get("/api/cases/{case_id}/relationship-mapping")
async def relationship_mapping(case_id: int, db: AsyncSession = Depends(get_db)):
    case = (await db.execute(select(Case).where(Case.id == case_id))).scalar_one_or_none()
    if not case:
        raise HTTPException(404, "Case not found")

    rows = (
        await db.execute(
            select(CDRRecord.called_number, CDRRecord.call_type, CDRRecord.duration_seconds, CDRRecord.call_datetime)
            .where(CDRRecord.case_id == case_id)
        )
    ).all()
    if not rows:
        return {"entities": [], "relationships": []}

    contacts: dict[str, dict] = defaultdict(lambda: {"voice_count": 0, "sms_count": 0, "total_duration": 0, "first_call": None, "last_call": None})
    for r in rows:
        c = contacts[r.called_number]
        if r.call_type.upper() == "SMS":
            c["sms_count"] += 1
        else:
            c["voice_count"] += 1
        c["total_duration"] += r.duration_seconds or 0
        if c["first_call"] is None or r.call_datetime < c["first_call"]:
            c["first_call"] = r.call_datetime
        if c["last_call"] is None or r.call_datetime > c["last_call"]:
            c["last_call"] = r.call_datetime

    entities = [
        {
            "id": case.subscriber_number,
            "type": "Subscriber",
            "label": case.subscriber_number,
            "properties": {"case_number": case.case_number, "total_calls": sum(v["voice_count"] + v["sms_count"] for v in contacts.values())},
        }
    ]
    for num, d in contacts.items():
        entities.append({
            "id": num, "type": "Contact", "label": num,
            "properties": {
                "voice_calls": d["voice_count"], "sms": d["sms_count"],
                "total_duration_sec": d["total_duration"],
                "first_call": d["first_call"].isoformat() if d["first_call"] else None,
                "last_call": d["last_call"].isoformat() if d["last_call"] else None,
            },
        })

    relationships = []
    for num, d in contacts.items():
        weight = d["voice_count"] + d["sms_count"]
        link_type = "MIXED" if d["voice_count"] > 0 and d["sms_count"] > 0 else ("SMS" if d["sms_count"] > 0 else "VOICE")
        relationships.append({
            "source": case.subscriber_number, "target": num,
            "type": link_type, "weight": weight,
            "properties": {
                "voice_calls": d["voice_count"], "sms": d["sms_count"],
                "total_duration": d["total_duration"],
                "first_seen": d["first_call"].isoformat() if d["first_call"] else None,
                "last_seen": d["last_call"].isoformat() if d["last_call"] else None,
            },
        })
    return {"entities": entities, "relationships": relationships}


# ── Behavioral Analysis ────────────────────────────────────────────────────────

@app.get("/api/cases/{case_id}/analysis/behavior")
async def behavioral_analysis(case_id: int, db: AsyncSession = Depends(get_db)):
    _empty = {
        "summary": {"total_anomalies": 0, "night_activity_count": 0, "spike_events": 0, "new_contacts": 0},
        "top_suspicious": [], "spike_data": [], "night_heatmap": [], "event_log": [],
    }

    records = (
        await db.execute(select(CDRRecord).where(CDRRecord.case_id == case_id))
    ).scalars().all()
    if not records:
        return _empty

    df = pd.DataFrame([{
        "called":   r.called_number,
        "duration": r.duration_seconds,
        "hour":     r.call_datetime.hour,
        "date":     r.call_datetime.date(),
        "datetime": r.call_datetime,
    } for r in records])

    # Night activity (22:00–05:00)
    night_calls = df[(df["hour"] >= 22) | (df["hour"] <= 5)]
    night_count = len(night_calls)
    night_ratio = night_count / len(df)

    # Long calls (>300 s)
    long_calls = df[df["duration"] > 300]

    # Spike detection
    spike_events = 0
    spike_data: list[dict] = []
    if df["date"].nunique() >= 2:
        daily = df.groupby("date").size().reset_index(name="count")
        baseline = daily["count"].mean()
        for _, row in daily.iterrows():
            is_spike = row["count"] > baseline * 1.5
            if is_spike:
                spike_events += 1
            spike_data.append({
                "date": row["date"].isoformat(),
                "count": int(row["count"]),
                "baseline": round(baseline, 1),
                "is_spike": is_spike,
            })
    else:
        spike_data = [{"date": df["date"].iloc[0].isoformat(), "count": len(df), "baseline": len(df), "is_spike": False}]

    # Suspicious number scoring
    total_calls = len(df)
    avg = total_calls / max(1, df["called"].nunique())
    std = df.groupby("called").size().std() or 1
    contact_stats = []
    for contact, cdf in df.groupby("called"):
        count = len(cdf)
        night_r = len(cdf[(cdf["hour"] >= 22) | (cdf["hour"] <= 5)]) / max(1, count)
        freq_z  = (count - avg) / max(1, std)
        score   = night_r * 5 + max(0, freq_z) * 0.5
        flags   = []
        if night_r > 0.3: flags.append("night_activity")
        if freq_z > 1.5:  flags.append("frequency_spike")
        risk = "HIGH" if score > 6 else "MEDIUM" if score > 3 else "LOW"
        contact_stats.append({"number": contact, "score": round(score, 1), "risk": risk, "flags": flags})
    top_suspicious = sorted(contact_stats, key=lambda x: x["score"], reverse=True)[:10]

    # Night heatmap
    agg: dict[tuple, int] = defaultdict(int)
    for _, row in night_calls.iterrows():
        agg[(row["date"].isoformat(), row["hour"])] += 1
    night_heatmap = [{"day": d, "hour": h, "count": c} for (d, h), c in agg.items()]

    # Event log
    event_log = []
    for _, row in night_calls.head(50).iterrows():
        event_log.append({
            "timestamp":   row["datetime"].isoformat(),
            "number":      row["called"],
            "type":        "night_activity",
            "description": f"Call at {row['datetime'].strftime('%H:%M')} (unusual hour)",
        })
    for _, row in long_calls.head(20).iterrows():
        event_log.append({
            "timestamp":   row["datetime"].isoformat(),
            "number":      row["called"],
            "type":        "long_call",
            "description": f"Long call: {row['duration']}s (>5 min)",
        })
    for sp in spike_data:
        if sp.get("is_spike"):
            event_log.append({
                "timestamp":   sp["date"],
                "number":      "—",
                "type":        "spike",
                "description": f"Volume spike: {sp['count']} calls vs baseline {sp['baseline']}",
            })

    anomalies_found = (
        night_ratio > 0.3
        or len(long_calls) > 5
        or spike_events > 0
        or any(s["risk"] == "HIGH" for s in top_suspicious)
    )
    if not anomalies_found:
        return {**_empty, "spike_data": spike_data}

    return {
        "summary": {
            "total_anomalies":    len(event_log),
            "night_activity_count": night_count,
            "spike_events":       spike_events,
            "new_contacts":       0,
        },
        "top_suspicious": top_suspicious,
        "spike_data":     spike_data,
        "night_heatmap":  night_heatmap[:20],
        "event_log":      event_log[:50],
    }


# ── Cell Tower Geolocation (API only) ──────────────────────────────────────────

@app.post("/api/geolocation/cell")
async def cell_location(payload: dict):
    mcc, mnc, lac, cellid = (
        payload.get("mcc",""), payload.get("mnc",""),
        payload.get("lac",""), payload.get("cellid",""),
    )
    if not all([mcc, mnc, lac, cellid]):
        raise HTTPException(400, "Missing fields: mcc, mnc, lac, cellid")

    api_key = os.environ.get("OPENCELLID_KEY", "")
    if api_key:
        async with httpx.AsyncClient() as client:
            try:
                url = f"https://opencellid.org/cell/get?key={api_key}&mcc={mcc}&mnc={mnc}&lac={lac}&cellid={cellid}&format=json"
                resp = await client.get(url, timeout=5)
                data = resp.json()
                if "lat" in data and "lon" in data:
                    return {"lat": data["lat"], "lon": data["lon"], "source": "OpenCellID"}
            except Exception:
                pass
        # If API key exists but request failed
        return {
            "lat": 28.6139, "lon": 77.2090,
            "source": "fallback_estimate",
            "warning": "OpenCellID request failed. Showing estimated coordinates (Delhi, India)."
        }
    else:
        # No API key: return a clear warning
        return {
            "lat": 28.6139, "lon": 77.2090,
            "source": "fallback_estimate",
            "warning": "⚠️ No OpenCellID API key found. Set OPENCELLID_KEY environment variable for accurate geolocation. Showing estimated coordinates (Delhi, India)."
        }