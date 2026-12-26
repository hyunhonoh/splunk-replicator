"""복제 대상 조사: sourcetype, 인덱싱된 필드, B 상태, 이벤트 변환."""
import datetime
import hashlib
import json
import math
from zoneinfo import ZoneInfo

from splunk import SplunkError, check_index, q

RECEIVER = "rep_in"
TRACK = ("rep_id", "rep_src", "rep_job", "rep_st")
# 봉투로 따로 보내거나 B가 스스로 만드는 것
BASE = {"host", "source", "sourcetype", "index", "splunk_server", "splunk_server_group",
        "linecount", "punct", "eventtype", "tag", *TRACK}
DATE = ["date_hour", "date_mday", "date_minute", "date_month", "date_second", "date_wday",
        "date_year", "date_zone", "timestartpos", "timeendpos", "timestamp"]


def where(index, e, l, sts=None, cutoff=None):
    s = "index=%s earliest=%s latest=%s" % (q(check_index(index)), e, l)
    if cutoff:
        s += " _index_latest=%d" % cutoff
    if sts:
        s += " (%s)" % " OR ".join("sourcetype=" + q(t) for t in sts)
    return s


def servers(s, index):
    """이 인덱스를 검색에 내주고 있는 인덱서 이름들.
    인덱서가 꺼지면 Splunk는 경고 없이 일부 결과만 줄 때가 있어 직접 확인한다."""
    return sorted({r["server"] for r in s.rows("| eventcount summarize=false index=%s" % q(check_index(index))) if r.get("server")})


def as_list(v):
    return v if isinstance(v, list) else [v]


def usable(f):
    return bool(f) and f not in BASE and not f.startswith(("_", " ")) and not f.startswith("tag::") \
        and '"' not in f and "*" not in f


def doubled(v):
    v = as_list(v)
    n = len(v)
    return n >= 2 and n % 2 == 0 and v[:n // 2] == v[n // 2:]


FULL = 3_000_000  # 이보다 많으면 이벤트를 직접 훑지 않는다


def scan(a, index, e, l, cutoff, sample=300):
    """기간 안의 sourcetype과 각각의 인덱싱 필드를 찾는다."""
    warns = []
    sts = a.rows("| tstats count min(_time) as first max(_time) as last where %s by sourcetype"
                 % where(index, e, l, cutoff=cutoff))
    walk, full = set(), None  # full: walklex로 볼 수 없어 이벤트를 직접 훑을 시간 범위
    try:
        walk = {r["field"] for r in a.rows("| walklex index=%s type=field | stats count by field" % q(index),
                                           earliest=str(e), latest=str(l)) if r.get("field")}
        hot = a.rows("| dbinspect index=%s | search state=hot | stats min(startEpoch) as s max(endEpoch) as e" % q(index))
        if hot and hot[0].get("s"):
            full = max(e, int(float(hot[0]["s"]))), min(l, int(float(hot[0]["e"])) + 1)
        elif not walk:
            full = e, l
    except SplunkError:
        full = e, l
    if full and full[0] < full[1]:
        n = a.rows("| tstats count where %s" % where(index, *full, cutoff=cutoff))
        if n and int(n[0]["count"]) > FULL:
            warns.append("walklex로 볼 수 없는 구간의 이벤트가 %s건이라 표본에서만 필드를 찾았습니다. 드문 필드는 빠질 수 있습니다. "
                         "A 계정에 run_walklex 권한을 주거나 기간을 나누세요" % format(int(n[0]["count"]), ","))
        else:
            for r in a.rows("search %s | fields * | stats count(*) as *" % where(index, *full, cutoff=cutoff)):
                walk |= set(r)
    out = []
    for s in sorted(sts, key=lambda r: -int(r["count"])):
        st = s["sourcetype"]
        w = where(index, e, l, [st], cutoff)
        ev = a.rows("search %s | head %d | fields *" % (w, sample))
        seen = {k for r in ev for k in r}
        cand = sorted(f for f in seen | walk | set(DATE) if usable(f))
        fields = {}
        for i in range(0, len(cand), 50):
            part = cand[i:i + 50]
            r = a.rows("| tstats %s where %s" % (
                " ".join('count("%s") as c%d' % (f, n) for n, f in enumerate(part)), w))
            if r:
                fields.update({f: int(r[0].get("c%d" % n) or 0) for n, f in enumerate(part)})
        fields = {f: c for f, c in fields.items() if c}
        dbl = [f for f in fields if any(f in r for r in ev) and all(doubled(r[f]) for r in ev if f in r)]
        size = sum(len(r.get("_raw", "").encode()) for r in ev) / max(len(ev), 1)
        out.append({"sourcetype": st, "count": int(s["count"]), "first": float(s["first"]),
                    "last": float(s["last"]), "avg_bytes": round(size), "fields": fields, "doubled": dbl})
    return {"sourcetypes": out, "warnings": warns}


SPANS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000)


def peek(a, index, e, l, plan, opt, dest, cutoff, text="", most=200):
    """보낼 이벤트를 최근 것부터 most건, B에 저장될 모습으로 돌려준다. A에서 읽기만 한다."""
    w = where(index, e, l, list(plan), cutoff)
    span = next((s for s in SPANS if (l - e) / s <= 80), SPANS[-1])
    line = a.rows("| tstats count where %s by _time span=%ds | eval t=_time" % (w, span)) if not text else []
    out = []
    for ev in a.rows(export_spl(index, e, l, list(plan), plan, cutoff, (" " + q(text) if text else "") + " | head %d" % most)):
        made = envelope(ev, plan, opt, dest, index, "작업 번호")
        d = json.loads(made[0]) if made else None
        f = (d or {}).get("fields") or {}
        f.pop("rep_st", None)
        raw = ev.get("_raw") or ""
        out.append({"time": float(ev["rep_t"]), "raw": raw[:10000], "cut": len(raw) > 10000, "blank": not made,
                    "host": ev["host"], "source": ev["source"], "sourcetype": ev.get("_sourcetype") or ev["sourcetype"], "fields": f})
    return {"events": out, "span": span, "timeline": [[int(float(r["t"])), int(r["count"])] for r in line]}


def dest_status(b, index, e, l, sts=None):
    check_index(index)
    r = {"exists": bool(b.rows("| eventcount summarize=false index=%s" % q(index))), "existing": 0, "retention": None}
    if r["exists"]:
        c = b.rows("| tstats count where %s" % where(index, e, l, sts))
        r["existing"] = int(c[0]["count"]) if c else 0
        try:
            f = [int(x["f"]) for x in b.rows(
                "| rest /services/data/indexes/%s | stats min(frozenTimePeriodInSecs) as f" % index) if x.get("f")]
            r["retention"] = f[0] if f else None
        except SplunkError:
            pass
    return r


def export_spl(index, e, l, sts, plan, cutoff, tail=""):
    names = sorted({f for st in sts for f in plan[st]["fields"]})
    return "search %s%s | eval rep_t=_time | fields %s" % (
        where(index, e, l, sts, cutoff), tail,
        ", ".join(["_time", "_raw", "_bkt", "_cd", "_sourcetype", "rep_t", "host", "source", "sourcetype"] + [q(n) for n in names]))


_TZ = {}


def zone(name):
    try:
        return ZoneInfo(name)
    except Exception:
        if name == "Asia/Seoul":  # 윈도우 파이썬에는 시간대 데이터가 없다
            return datetime.timezone(datetime.timedelta(hours=9))
        raise SplunkError("시간대를 찾을 수 없습니다: %s (윈도우라면 pip install tzdata)" % name)


def date_fields(t, tz):
    z = _TZ.setdefault(tz, zone(tz))
    d = datetime.datetime.fromtimestamp(math.floor(t), z)
    return {"date_hour": str(d.hour), "date_mday": str(d.day), "date_minute": str(d.minute),
            "date_second": str(d.second), "date_year": str(d.year), "date_zone": "local",
            "date_month": ["january", "february", "march", "april", "may", "june", "july", "august",
                           "september", "october", "november", "december"][d.month - 1],
            "date_wday": ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"][d.weekday()]}


def rep_id(ev):
    """원본 이벤트의 위치(버킷+오프셋)로 만든 고유값. 다시 읽어도 같다."""
    if not ev.get("_bkt") or not ev.get("_cd"):
        raise SplunkError("A의 검색 결과에 _bkt/_cd가 없어 rep_id를 만들 수 없습니다")
    return hashlib.sha256(("%s|%s" % (ev["_bkt"], ev["_cd"])).encode()).hexdigest()[:20]


def envelope(ev, plan, opt, dest, src_index, job):
    """검색 결과 한 건 → (HEC JSON 바이트, rep_id, 원문 바이트 수). 빈 이벤트는 None."""
    raw = ev.get("_raw") or ""
    if not raw.strip():
        return None
    st = ev.get("_sourcetype") or ev["sourcetype"]
    p = plan.get(st) or plan.get(ev["sourcetype"])
    if p is None:
        raise SplunkError("조사 때 없던 sourcetype입니다: %s" % st)
    fields = {}
    for f in p["fields"]:
        v = ev.get(f)
        if v is None:
            continue
        if f in p["doubled"] and doubled(v):
            v = v[:len(v) // 2]
            v = v[0] if len(v) == 1 else v
        fields[f] = v
    if opt.get("fill_date") and "date_hour" not in fields:
        fields.update(date_fields(float(ev["rep_t"]), opt.get("tz") or "Asia/Seoul"))
    rid = None
    if opt.get("track"):
        rid = rep_id(ev)
        fields.update(rep_id=rid, rep_src=src_index, rep_job=job)
    d = {"time": ev["rep_t"], "host": ev["host"], "source": ev["source"], "index": dest, "event": raw, "sourcetype": st}
    if opt.get("receiver"):
        d["sourcetype"] = RECEIVER
        fields["rep_st"] = st
    if fields:
        d["fields"] = fields
    return json.dumps(d, ensure_ascii=False).encode("utf-8", "replace"), rid, len(raw.encode("utf-8", "replace"))
