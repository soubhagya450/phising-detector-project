from flask import Flask, render_template, request, redirect
from urllib.parse import urlparse
from flask import send_file
from utils.whois_lookup import get_domain_info
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer
)
from reportlab.lib.styles import getSampleStyleSheet
import pandas as pd
import joblib
import sqlite3
import os

app = Flask(__name__)

TRUSTED_DOMAINS = {

    "google.com",
    "youtube.com",
    "github.com",
    "microsoft.com",
    "openai.com",
    "chatgpt.com",
    "whatsapp.com",
    "facebook.com",
    "instagram.com",
    "amazon.com",
    "linkedin.com",
    "reddit.com",
    "wikipedia.org",

    "research.google.com",
    "colab.research.google.com"
}


def is_trusted_domain(url):

    try:

        parsed = urlparse(url)

        domain = parsed.netloc or parsed.path

        domain = domain.replace(
            "www.",
            ""
        )

        for trusted in TRUSTED_DOMAINS:

            if domain == trusted:
                return True

            if domain.endswith("." + trusted):
                return True

        return False

    except:
        return False

# ==========================================
# MODEL
# ==========================================

MODEL_PATH = "model/logistic_multiclass.pkl"
VECTORIZER_PATH = "model/vectorizer.pkl"

model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)

# ==========================================
# DATABASE
# ==========================================

DB_PATH = "database/history.db"

os.makedirs("database", exist_ok=True)


def init_db():

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        url TEXT,

        prediction TEXT,

        confidence REAL,

        risk_score INTEGER,

        scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP

    )
    """)

    conn.commit()
    conn.close()


init_db()

# ==========================================
# URL CLEANER
# ==========================================


def clean_url(url):

    url = str(url).lower().strip()

    url = url.replace("http://", "")
    url = url.replace("https://", "")
    url = url.replace("www.", "")

    return url


# ==========================================
# RISK CALCULATOR
# ==========================================


def calculate_risk(url):

    risk = 0

    reasons = []

    if len(url) > 75:

        risk += 20

        reasons.append(
            "Long URL"
        )

    if "@" in url:

        risk += 20

        reasons.append(
            "@ Symbol Present"
        )

    if "-" in url:

        risk += 10

        reasons.append(
            "Hyphen In URL"
        )

    if url.count(".") > 4:

        risk += 15

        reasons.append(
            "Too Many Dots"
        )

    digit_count = sum(
        c.isdigit()
        for c in url
    )

    if digit_count > 5:

        risk += 15

        reasons.append(
            "Too Many Digits"
        )

    suspicious_words = [

        "login",
        "signin",
        "verify",
        "secure",
        "update",
        "account",
        "password",
        "bank",
        "wallet",
        "confirm",
        "payment",
        "paypal",

        "hack",
        "hacked",
        "crack",
        "torrent",
        "download",
        "keygen",

        "bitcoin",
        "crypto",
        "giftcard"
    ]

    found_words = []

    for word in suspicious_words:

        if word in url.lower():

            found_words.append(
                word
            )

    if found_words:

        risk += min(
            len(found_words) * 5,
            30
        )

        reasons.append(

            "Suspicious Keywords: "

            + ", ".join(
                found_words
            )
        )

    risk = min(
        risk,
        100
    )

    return risk, reasons


# ==========================================
# LABELS
# ==========================================

LABELS = {

    0: "Benign",

    1: "Phishing",

    2: "Malware",

    3: "Defacement"
}


# ==========================================
# HOME
# ==========================================

@app.route(
    "/",
    methods=["GET", "POST"]
)
def home():

    if request.method == "POST":

        url = request.form["url"]

        if is_trusted_domain(url):

            result = "Benign"

            confidence = 99.99

        else:

            cleaned_url = clean_url(
                url
            )

            vec = vectorizer.transform(
                [cleaned_url]
            )

            prediction = model.predict(
                vec
            )[0]

            probabilities = model.predict_proba(
                vec
            )[0]

            confidence = round(
                float(max(probabilities)) * 100,
                2
            )

            result = LABELS[
                int(prediction)
            ]

        risk_score, reasons = calculate_risk(
            url
        )
        if result == "Phishing":

            risk_score = max(
                risk_score,
                60
            )

        elif result == "Malware":

            risk_score = max(
                risk_score,
                85
            )

        elif result == "Defacement":

            risk_score = max(
                risk_score,
                75
            )

        elif result == "Benign":

            risk_score = min(
                risk_score,
                25
            )

        conn = sqlite3.connect(
            DB_PATH
        )

        cursor = conn.cursor()

        cursor.execute("""
        INSERT INTO scans(
            url,
            prediction,
            confidence,
            risk_score
        )
        VALUES(?,?,?,?)
        """, (
            url,
            result,
            confidence,
            risk_score
        ))

        scan_id = cursor.lastrowid

        conn.commit()
        conn.close()

        domain = urlparse(url)
        domain = domain.netloc or domain.path
        domain = domain.replace("www.", "")
        whois_info = get_domain_info(domain)

        print("\nDOMAIN:", domain)
        print("WHOIS INFO:", whois_info)

        return render_template(

            "report.html",

            url=url,
            domain=domain,

            result=result,

            confidence=confidence,

            risk_score=risk_score,

            reasons=reasons,

            whois_info=whois_info,

            scan_id=scan_id,

            vt_result=None
        )

    return render_template(
        "index.html"
    )


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    conn = sqlite3.connect(
        DB_PATH
    )

    cursor = conn.cursor()

    cursor.execute("""

    SELECT *

    FROM scans

    ORDER BY id DESC

    """)

    scans = cursor.fetchall()

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    """)

    total_scans = cursor.fetchone()[0]

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    WHERE prediction='Benign'

    """)

    benign_urls = cursor.fetchone()[0]

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    WHERE prediction='Phishing'

    """)

    phishing_urls = cursor.fetchone()[0]

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    WHERE prediction='Malware'

    """)

    malware_urls = cursor.fetchone()[0]

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    WHERE prediction='Defacement'

    """)

    defacement_urls = cursor.fetchone()[0]

    cursor.execute(
        "SELECT AVG(risk_score) FROM scans"
    )

    average_risk = round(
        cursor.fetchone()[0] or 0,
        2
    )

    cursor.execute(
        "SELECT MAX(risk_score) FROM scans"
    )

    highest_risk = cursor.fetchone()[0] or 0

    cursor.execute("""

    SELECT COUNT(*)

    FROM scans

    WHERE DATE(scan_time)=DATE('now')

    """)

    today_scans = cursor.fetchone()[0]

    conn.close()

    return render_template(

            "dashboard.html",

            scans=scans,

            total_scans=total_scans,

            benign_urls=benign_urls,

            phishing_urls=phishing_urls,

            malware_urls=malware_urls,

            defacement_urls=defacement_urls,

            average_risk=average_risk,

            highest_risk=highest_risk,

            today_scans=today_scans
        )


# ==========================================
# CLEAR HISTORY
# ==========================================

@app.route("/clear")
def clear():

    conn = sqlite3.connect(
        DB_PATH
    )

    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM scans"
    )

    conn.commit()

    conn.close()

    return redirect(
        "/dashboard"
    )


# ==========================================
# MAIN
# ==========================================

@app.route("/export/csv")
def export_csv():

    conn = sqlite3.connect(DB_PATH)

    df = pd.read_sql_query(

        "SELECT * FROM scans",

        conn

    )

    conn.close()

    csv_file = "scan_history.csv"

    df.to_csv(
        csv_file,
        index=False
    )

    return send_file(
        csv_file,
        as_attachment=True
    )

@app.route("/export/pdf")
def export_pdf():

    conn = sqlite3.connect(DB_PATH)

    scans = conn.execute(

        "SELECT * FROM scans"

    ).fetchall()

    conn.close()

    pdf_file = "scan_history.pdf"

    doc = SimpleDocTemplate(
        pdf_file
    )

    styles = getSampleStyleSheet()

    content = []

    content.append(

        Paragraph(
            "URL Security Scanner Report",
            styles["Title"]
        )

    )

    content.append(
        Spacer(1, 12)
    )

    for row in scans:

        content.append(

            Paragraph(

                f"""
                URL: {row[1]}<br/>
                Prediction: {row[2]}<br/>
                Confidence: {row[3]}%<br/>
                Risk Score: {row[4]}
                """,

                styles["BodyText"]

            )

        )

        content.append(
            Spacer(1, 10)
        )

    doc.build(content)

    return send_file(

        pdf_file,

        as_attachment=True

    )

@app.route("/download/<int:scan_id>")
def download(scan_id):

    conn = sqlite3.connect(DB_PATH)

    row = conn.execute(

        """

        SELECT *

        FROM scans

        WHERE id=?

        """,

        (scan_id,)

    ).fetchone()

    conn.close()

    if not row:

        return "Scan Not Found"

    pdf_file = f"scan_{scan_id}.pdf"

    doc = SimpleDocTemplate(
        pdf_file
    )

    styles = getSampleStyleSheet()

    content = [

        Paragraph(
            "URL Scan Report",
            styles["Title"]
        ),

        Spacer(1, 12),

        Paragraph(
            f"URL: {row[1]}",
            styles["BodyText"]
        ),

        Paragraph(
            f"Prediction: {row[2]}",
            styles["BodyText"]
        ),

        Paragraph(
            f"Confidence: {row[3]}%",
            styles["BodyText"]
        ),

        Paragraph(
            f"Risk Score: {row[4]}",
            styles["BodyText"]
        )

    ]

    doc.build(content)

    return send_file(

        pdf_file,

        as_attachment=True

    )

if __name__ == "__main__":

    app.run(

        debug=True,

        host="0.0.0.0",

        port=5000

    )