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
model = joblib.load("model.joblib")
dbfile = os.getenv("TRIAL_DB", "demo.db")
with sqlite3.connect(dbfile) as db:
    db.execute(
        "CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, status TEXT, data TEXT)"
    )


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


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:20]


@app.get("/")
@app.get("/admin")
def page():
    return app.send_static_file(
        "admin.html" if request.path == "/admin" else "index.html"
    )


@app.route("/api", methods=["GET", "POST"])
def api():
    with sqlite3.connect(dbfile) as db:
        if request.method == "GET":
            return jsonify(records(db))
        if not request.is_json:
            return "JSON required", 415
        d = request.json
        db.execute("BEGIN IMMEDIATE")
        if d.get("action") == "reset":
            db.execute("DELETE FROM entries")
            return "Reset complete."
        if d.get("action") in ("Approved", "Rejected"):
            count = db.execute(
                "UPDATE entries SET status=? WHERE id=? AND status='Pending'",
                (d["action"], int(d["id"])),
            ).rowcount
            return "Updated" if count else ("Already resolved", 409)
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
        browser = digest(d["browser"])
        network = digest(request.remote_addr or "local")
        payment = "Payment_00" + str(d["payment"])
        b = [r for r in rows if r["browser"] == browser]
        p = [r for r in rows if r["payment"] == payment]
        net = any(r["network"] == network for r in rows)
        linked = any(r["status"] == "Approved" for r in b + p)
        now = time.time()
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
        flags = {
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


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=3000)
