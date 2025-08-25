import time
import hmac
from flask import Flask, render_template, request, session, redirect, url_for, flash

app = Flask(__name__)
app.secret_key = "supersecret"  # ⚠️ change this in production

# Config
OTP_TTL = 300            # 5 minutes
OTP_MAX_ATTEMPTS = 3

# Mock functions (replace with real implementations)
def _new_otp():
    return "123456"  # Replace with random generator

def _hash_otp(otp):
    return hmac.new(b"secret", otp.encode(), "sha256").hexdigest()

def send_sms(phone, message):
    print(f"SMS to {phone}: {message}")
    return True

def _load_record():
    return session.get("otp_record")

def _update_record(rec):
    session["otp_record"] = rec

# ----------------- ROUTES ------------------

@app.route("/verify", methods=["GET", "POST"])
def verify():
    rec = _load_record()
    if not rec:
        flash("No active verification. Please start again.", "error")
        return redirect(url_for("login"))

    remaining = int(rec["expire_at"] - time.time())
    if remaining <= 0:
        flash("OTP expired. Please request a new one.", "error")
        session.pop("otp_record", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("otp", "").strip()

        if rec["attempts_left"] <= 0:
            flash("Too many attempts. Please request a new OTP.", "error")
            session.pop("otp_record", None)
            return redirect(url_for("login"))

        rec["attempts_left"] -= 1
        if hmac.compare_digest(_hash_otp(code), rec["otp_hash"]):
            # ✅ success → create session UID and clear OTP state
            session["uid"] = f"user:{rec['phone']}"
            session.pop("otp_record", None)
            return redirect(url_for("home"))
        else:
            _update_record(rec)
            flash(f"Incorrect OTP. Attempts left: {rec['attempts_left']}", "error")

    return render_template("verify.html", phone=rec["phone"], seconds_left=remaining)


@app.route("/resend")
def resend():
    rec = _load_record()
    if not rec:
        flash("No active verification. Start again.", "error")
        return redirect(url_for("login"))

    otp = _new_otp()
    rec["otp_hash"] = _hash_otp(otp)
    rec["expire_at"] = time.time() + OTP_TTL
    rec["attempts_left"] = OTP_MAX_ATTEMPTS
    _update_record(rec)

    if send_sms(rec["phone"], f"Your OTP is {otp}. It expires in {OTP_TTL//60} minutes."):
        flash("New OTP sent.", "info")
    else:
        flash("Failed to send OTP. Please try again.", "error")

    return redirect(url_for("verify"))


@app.route("/home")
def home():
    uid = session.get("uid")
    if not uid:
        return redirect(url_for("login"))
    return render_template("home.html", uid=uid)


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("login"))


@app.route("/login")
def login():
    # Dummy login page (for testing)
    return "Login Page (implement form to start OTP flow)"


if __name__ == "__main__":
    app.run(debug=True)
