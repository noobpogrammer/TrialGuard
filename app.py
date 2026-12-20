import hmac, math, secrets
from collections import defaultdict, deque
from contextlib import closing
import hashlib, json, os, sqlite3, time
from pathlib import Path
import joblib
from flask import Flask, request, jsonify
from rapidfuzz.fuzz import ratio
from email_validator import validate_email, EmailNotValidError
from disposable_email_domains import blocklist

os.chdir(Path(__file__).parent)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8192
app.config["ADMIN_PASSWORD"] = os.getenv("TRIAL_ADMIN_PASSWORD")
model = joblib.load("model.joblib")
dbfile = os.getenv("TRIAL_DB", "demo.db")
def setup(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, status TEXT, data TEXT)"
    )
    db.execute("CREATE TABLE IF NOT EXISTS attempts(network TEXT, browser TEXT, stamp REAL)")
    db.execute("CREATE INDEX IF NOT EXISTS by_time ON attempts(stamp)")
    db.execute("CREATE INDEX IF NOT EXISTS by_network ON attempts(network)")


with sqlite3.connect(dbfile) as db:
    setup(db)


def load_key():
    # Store separately from SQLite. Keep the same key across restarts.
    path = Path(dbfile + ".hmac-key")
    if not path.exists():
        try:
            with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as f:
                f.write(secrets.token_bytes(32))
        except FileExistsError:
            pass
    key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError("Invalid TrialGuard HMAC key")
    return key


KEY = load_key()


def digest(value, kind):
    return hmac.new(KEY, (kind + "\0" + value).encode(), hashlib.sha256).hexdigest()


def indirect_path(rows, browser, payment):
    """Shortest path to an account with no direct browser or payment match."""
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        for field in ("browser", "payment"):
            groups[field, row[field]].append(index)
    queue = deque([({"browser": browser, "payment": payment}, [])])
    seen, expanded = set(), set()
    while queue:
        row, path = queue.popleft()
        for field in ("browser", "payment"):
            edge = (field, row[field])
            if edge in expanded:
                continue
            expanded.add(edge)
            for index in groups[edge]:
                if index in seen:
                    continue
                seen.add(index)
                other = rows[index]
                route = path + [dict(via=field, id=other["id"], name=other["name"])]
                if other["browser"] != browser and other["payment"] != payment:
                    return route
                queue.append((other, route))
    return []


def admin_error():
    password = app.config["ADMIN_PASSWORD"]
    if not password:
        return "Set TRIAL_ADMIN_PASSWORD and restart to enable administration.", 503
    auth = request.authorization
    if not (auth and auth.type == "basic" and auth.username == "admin"
            and hmac.compare_digest((auth.password or "").encode(), password.encode())):
        return "Administrator login required.", 401, {
            "WWW-Authenticate": 'Basic realm="TrialGuard", charset="UTF-8"'
        }


@app.before_request
def protect_dashboard():
    if request.path in ("/admin", "/static/admin.html"):
        return admin_error()


def record_attempt(db, network, browser, now, limit):
    # BEGIN IMMEDIATE serializes the count and insert across Flask workers.
    db.execute("DELETE FROM attempts WHERE stamp <= ?", (now - 60,))
    count, first = db.execute(
        "SELECT COUNT(*), MIN(stamp) FROM attempts WHERE network=?", (network,)
    ).fetchone()
    if count >= limit:
        return max(1, math.ceil(first + 60 - now)), False
    db.execute("INSERT INTO attempts VALUES(?,?,?)", (network, browser, now))
    hits = db.execute(
        "SELECT COUNT(*) FROM attempts WHERE network=? AND browser=?",
        (network, browser),
    ).fetchone()[0]
    return 0, hits >= 5


def records(db):
    return [
        dict(json.loads(d), id=i, status=s)
        for i, s, d in db.execute(
            "SELECT id,status,data FROM entries ORDER BY id DESC"
        )
    ]


def infer(flags, score):
    facts = {k for k, v in flags.items() if v}
    trace = []

    def rule(i, conditions, result):
        if result not in facts and all(c in facts for c in conditions):
            facts.add(result)
            trace.append(f"R{i} · {' + '.join(conditions)} → {result}")

    while True:
        before = len(facts)
        if score >= 80:
            rule(1, ["High model score"], "Model alert")
        rule(2, ["Same browser", "Linked trial"], "Browser reuse")
        rule(3, ["Same payment", "Linked trial"], "Payment reuse")
        rule(17, ["Indirect account link"], "Review")
        rule(16, ["Rapid browser attempts"], "Review")
        rule(4, ["Frequent signups"], "Review")
        rule(5, ["Disposable email"], "Review")
        rule(6, ["Browser reuse", "Similar email"], "Review")
        rule(7, ["Browser reuse", "Payment reuse"], "Two matches")
        rule(8, ["Two matches", "Model alert"], "Deny")
        rule(9, ["Payment reuse"], "Review")
        rule(10, ["Browser reuse"], "Review")
        rule(11, ["Model alert"], "Review")
        rule(12, ["Medium model score"], "Review")
        rule(
            13,
            ["Same network", "Fresh identifiers"],
            "Shared network possible",
        )
        rule(
            14, ["Low model score", "Fresh identifiers"], "Routine signup"
        )
        rule(
            15,
            ["Unverified phone", "Similar email", "Same browser"],
            "Review",
        )
        if len(facts) == before:
            break
    if "Deny" in facts:
        return (
            "High",
            "Rejected",
            trace,
            "The browser and payment token match earlier records. A linked trial and a high model score triggered denial.",
        )
    if "Review" in facts:
        return (
            "Medium",
            "Pending",
            trace,
            "A review rule fired. Check the evidence below before granting credits.",
        )
    return (
        "Low",
        "Approved",
        trace,
        "No review or denial rule fired. The applicant received 100 credits.",
    )


@app.get("/")
@app.get("/admin")
def page():
    return app.send_static_file(
        "admin.html" if request.path == "/admin" else "index.html"
    )


@app.route("/api", methods=["GET", "POST"])
def api():
    with sqlite3.connect(dbfile) as db:
        if request.method in ("GET", "HEAD"):
            return admin_error() or (jsonify(records(db)), 200, {"Cache-Control": "no-store"})
        if not request.is_json:
            return "JSON required", 415
        d = request.json
        if not isinstance(d, dict):
            return "JSON object required", 400
        if "action" in d:
            error = admin_error()
            if error:
                return error
            if request.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
                return "Same-origin request required", 403
            if d["action"] not in ("Approved", "Rejected", "reset"):
                return "Unknown action", 400
        db.execute("BEGIN IMMEDIATE")
        if d.get("action") == "reset":
            db.execute("DELETE FROM attempts")
            db.execute("DELETE FROM entries")
            return "Reset complete."
        if d.get("action") in ("Approved", "Rejected"):
            if type(d.get("id")) is not int or not 0 < d["id"] < 2**63:
                return "Invalid record ID", 400
            count = db.execute(
                "UPDATE entries SET status=? WHERE id=? AND status='Pending'",
                (d["action"], int(d["id"])),
            ).rowcount
            return "Updated" if count else ("Already resolved", 409)
        return signup(db, d, time.time(), digest(request.remote_addr or "local", "network"), 20)


def signup(db, d, now, network, limit):
    profile = d.get("browser")
    browser = digest(profile if isinstance(profile, str) else "", "browser")
    retry, rapid = record_attempt(db, network, browser, now, limit)
    if retry:
        return f"Too many signup attempts. Retry in {retry} seconds.", 429, {
            "Retry-After": str(retry)
        }
    if (not all(isinstance(d.get(k, ""), str) for k in ("name", "email", "browser"))
            or type(d.get("payment", 0)) is not int):
        return "Check your details.", 400
    try:
        email = validate_email(
            d.get("email", ""), check_deliverability=False
        ).normalized
    except EmailNotValidError:
        return "Enter a valid test email.", 400
    name = d.get("name", "").strip()
    if (
        not name
        or not d.get("browser")
        or d.get("payment") not in range(1, 6)
    ):
        return "Check your details.", 400
    local, domain = email.rsplit("@", 1)
    if domain in ("gmail.com", "googlemail.com"):
        local = local.lower().split("+")[0].replace(".", "")
        domain = "gmail.com"
    key = local + "@" + domain
    if db.execute(
        "SELECT 1 FROM entries WHERE email=?", (key,)
    ).fetchone():
        return "An account with this email already exists.", 409
    rows = records(db)
    payment = "Payment_00" + str(d["payment"])
    b = [r for r in rows if r["browser"] == browser]
    p = [r for r in rows if r["payment"] == payment]
    net = any(r["network"] == network for r in rows)
    linked = any(r["status"] == "Approved" for r in b + p)
    recent = sum(now - r["time"] < 86400 for r in b)
    sim = max(
        (
            ratio(local.lower(), r["local"].lower()) / 100
            for r in rows
        ),
        default=0,
    )
    disposable = domain in blocklist
    edu = domain.endswith((".edu", ".edu.pk", ".ac.uk"))
    personal = domain in (
        "gmail.com",
        "outlook.com",
        "hotmail.com",
        "yahoo.com",
        "icloud.com",
    )
    kind = (
        "Disposable"
        if disposable
        else (
            "Educational"
            if edu
            else (
                "Personal"
                if personal
                else (
                    "Corporate"
                    if domain
                    in ("microsoft.com", "apple.com", "google.com")
                    else "Unknown"
                )
            )
        )
    )
    phone = d.get("phone") is True
    x = [
        bool(b),
        bool(p),
        net,
        linked,
        recent,
        sim,
        disposable,
        phone,
        edu,
        personal,
    ]
    score = round(float(model.predict_proba([x])[0, 1]) * 100, 1)
    path = indirect_path(rows, browser, payment)
    flags = {
        "Indirect account link": bool(path),
        "Rapid browser attempts": rapid,
        "Same browser": bool(b),
        "Same payment": bool(p),
        "Same network": net,
        "Linked trial": linked,
        "Frequent signups": recent >= 3,
        "Similar email": sim >= 0.8,
        "Disposable email": disposable,
        "Unverified phone": not phone,
        "Fresh identifiers": not b and not p,
        "High model score": score >= 80,
        "Medium model score": 40 <= score < 80,
        "Low model score": score < 40,
    }
    risk, status, trace, why = infer(flags, score)
    item = dict(
        path=path,
        name=name[:80],
        email=email,
        local=local,
        time=now,
        browser=browser,
        network=network,
        payment=payment,
        phone=phone,
        kind=kind,
        recent=recent,
        similarity=round(sim * 100),
        score=score,
        risk=risk,
        trace=trace,
        why=why,
        signals=[k for k in flags if flags[k]],
    )
    db.execute(
        "INSERT INTO entries(email,status,data) VALUES(?,?,?)",
        (key, status, json.dumps(item)),
    )
    return {
        "Approved": "Your free trial has been activated.",
        "Pending": "Your registration is under review.",
        "Rejected": "You are currently ineligible for a free trial.",
    }[status]


@app.get("/demo")
def demo():
    return app.send_static_file("demo.html")


@app.post("/demo/<case>")
def exercise(case):
    if case not in ("links", "keys", "limit") or not request.is_json:
        return "Unknown test", 400
    # Only fixed fictional inputs. No client can select a real account or network.
    samples = [("Ali", "A", 1), ("Ahmed", "A", 2), ("Hassan", "B", 2)]
    if case == "keys":
        samples[-1] = ("Hassan", "B", 3)
    if case == "limit":
        samples = [(f"User{i}", str(i), i % 5 + 1) for i in range(6)]
    attempts = []
    with closing(sqlite3.connect(":memory:")) as db:
        setup(db)
        now = time.time()
        network = digest("192.0.2.1", "demo-network")
        for name, profile, payment in samples:
            data = dict(name=name, email=name.lower()+"@example.com", phone=True,
                        browser="fictional-profile-"+profile, payment=payment)
            response = app.make_response(signup(db, data, now, network, 5))
            attempts.append(response.status_code)
        rows = records(db)[::-1]
        retry = response.headers.get("Retry-After")
        if case == "limit":
            # Advance only the isolated test clock to the exact expiry boundary.
            recovered = app.make_response(signup(db, data, now + 60, network, 5))
            attempts.append(recovered.status_code)
    if case == "links":
        passed = ([x["name"] for x in rows[-1]["path"]] == ["Ahmed", "Ali"]
                  and any(t.startswith("R17 ") for t in rows[-1]["trace"]))
    elif case == "keys":
        passed = rows[0]["browser"] == rows[1]["browser"] != rows[2]["browser"]
    else:
        passed = attempts == [200]*5 + [429, 200] and len(rows) == 5
    return jsonify(rows=rows, attempts=attempts, retry=retry, passed=passed)


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=3000)
