
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
import mysql.connector
from mysql.connector import Error
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from config import DB_CONFIG, SECRET_KEY
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
app.secret_key = SECRET_KEY
csrf = CSRFProtect(app)


# ---------------- DATABASE CONNECTION ----------------

def get_db():
    return mysql.connector.connect(**DB_CONFIG)


# ---------------- LOGIN REQUIRED ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# ---------------- ADMIN REQUIRED ----------------

def admin_required(function):
    @wraps(function)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard"))
        return function(*args, **kwargs)
    return wrapper


# ---------------- HOME PAGE ----------------

@app.route("/")
def index():
    return render_template("index.html")


# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or len(password) < 8:
            flash("Enter valid details. Password must have at least 8 characters.", "danger")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        db = get_db()
        cursor = db.cursor()

        try:
            cursor.execute(
                """INSERT INTO users
                (full_name, email, password)
                VALUES (%s, %s, %s)""",
                (name, email, hashed_password)
            )
            db.commit()
            flash("Registration successful. Please login.", "success")
            return redirect(url_for("login"))

        except Error:
            db.rollback()
            flash("Email may already be registered.", "danger")

        finally:
            cursor.close()
            db.close()

    return render_template("register.html")


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        cursor = db.cursor(dictionary=True)

        try:
            cursor.execute(
                "SELECT * FROM users WHERE email=%s",
                (email,)
            )
            user = cursor.fetchone()

            if user and check_password_hash(user["password"], password):

                session.clear()
                session["user_id"] = user["id"]
                session["full_name"] = user["full_name"]
                session["role"] = user["role"]

                return redirect(url_for("dashboard"))

            flash("Invalid email or password.", "danger")

        finally:
            cursor.close()
            db.close()

    return render_template("login.html")


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        name=session["full_name"]
    )


# ---------------- CREATE / EDIT PROFILE ----------------

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT * FROM profiles WHERE user_id=%s",
            (session["user_id"],)
        )
        existing = cursor.fetchone()

        if request.method == "POST":

            try:
                age = int(request.form.get("age", "0"))
            except ValueError:
                age = 0

            gender = request.form.get("gender", "")
            city = request.form.get("city", "").strip()
            education = request.form.get("education", "").strip()
            occupation = request.form.get("occupation", "").strip()
            marital_status = request.form.get("marital_status", "").strip()
            about_me = request.form.get("about_me", "").strip()

            if not 18 <= age <= 100:
                flash("Profiles are only available to adults aged 18 or above.", "danger")
                return redirect(url_for("profile"))

            if gender not in ("Male", "Female", "Other"):
                flash("Please select a valid gender.", "danger")
                return redirect(url_for("profile"))

            if existing:

                cursor.execute("""
                    UPDATE profiles
                    SET age=%s, gender=%s, city=%s,
                        education=%s, occupation=%s,
                        marital_status=%s, about_me=%s,
                        is_approved=FALSE
                    WHERE user_id=%s
                """, (
                    age, gender, city, education,
                    occupation, marital_status, about_me,
                    session["user_id"]
                ))

            else:

                cursor.execute("""
                    INSERT INTO profiles
                    (user_id, age, gender, city, education,
                     occupation, marital_status, about_me)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                """, (
                    session["user_id"], age, gender, city,
                    education, occupation, marital_status,
                    about_me
                ))

            db.commit()
            flash("Profile saved and sent for admin approval.", "success")
            return redirect(url_for("dashboard"))

        return render_template(
            "profile_detail.html",
            profile=existing
        )

    finally:
        cursor.close()
        db.close()


# ---------------- VIEW MATCH PROFILES ----------------

@app.route("/profiles")
@login_required
def profiles():

    city = request.args.get("city", "").strip()
    gender = request.args.get("gender", "").strip()

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        query = """
            SELECT p.*, u.full_name
            FROM profiles p
            JOIN users u ON p.user_id = u.id
            WHERE p.is_approved=TRUE
            AND p.user_id != %s
        """

        params = [session["user_id"]]

        if city:
            query += " AND p.city LIKE %s"
            params.append("%" + city + "%")

        if gender in ("Male", "Female", "Other"):
            query += " AND p.gender=%s"
            params.append(gender)

        query += " ORDER BY p.created_at DESC"

        cursor.execute(query, tuple(params))
        profile_list = cursor.fetchall()

        return render_template(
            "profiles.html",
            profiles=profile_list
        )

    finally:
        cursor.close()
        db.close()


# ---------------- SEND INTEREST ----------------

@app.route("/interest/<int:receiver_id>", methods=["POST"])
@login_required
def send_interest(receiver_id):

    if receiver_id == session["user_id"]:
        flash("You cannot send interest to your own profile.", "warning")
        return redirect(url_for("profiles"))

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT user_id FROM profiles
            WHERE user_id=%s AND is_approved=TRUE
        """, (receiver_id,))

        if not cursor.fetchone():
            flash("This profile is not available.", "warning")
            return redirect(url_for("profiles"))

        cursor.execute("""
            INSERT INTO interests (sender_id, receiver_id)
            VALUES (%s, %s)
        """, (session["user_id"], receiver_id))

        db.commit()
        flash("Interest sent successfully.", "success")

    except Error:
        db.rollback()
        flash("Interest may already have been sent.", "warning")

    finally:
        cursor.close()
        db.close()

    return redirect(url_for("profiles"))


# ---------------- VIEW INTERESTS ----------------

@app.route("/interests")
@login_required
def interests():

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT i.id, i.status, u.full_name
            FROM interests i
            JOIN users u ON i.sender_id=u.id
            WHERE i.receiver_id=%s
            ORDER BY i.id DESC
        """, (session["user_id"],))

        received = cursor.fetchall()

        cursor.execute("""
            SELECT i.id, i.status, u.full_name
            FROM interests i
            JOIN users u ON i.receiver_id=u.id
            WHERE i.sender_id=%s
            ORDER BY i.id DESC
        """, (session["user_id"],))

        sent = cursor.fetchall()

        return render_template(
            "interests.html",
            received=received,
            sent=sent
        )

    finally:
        cursor.close()
        db.close()


# ---------------- ACCEPT / REJECT INTEREST ----------------

@app.route("/interest-response/<int:interest_id>", methods=["POST"])
@login_required
def interest_response(interest_id):

    status = request.form.get("status")

    if status not in ("Accepted", "Rejected"):
        flash("Invalid response.", "danger")
        return redirect(url_for("interests"))

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            UPDATE interests
            SET status=%s
            WHERE id=%s AND receiver_id=%s AND status='Pending'
        """, (status, interest_id, session["user_id"]))

        db.commit()

        if cursor.rowcount:
            flash("Interest response updated.", "success")
        else:
            flash("Interest not found or already responded to.", "warning")

    finally:
        cursor.close()
        db.close()

    return redirect(url_for("interests"))


# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin")
@admin_required
def admin():

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT p.*, u.full_name, u.email
            FROM profiles p
            JOIN users u ON p.user_id=u.id
            ORDER BY p.created_at DESC
        """)

        profile_list = cursor.fetchall()

        return render_template(
            "admin.html",
            profiles=profile_list
        )

    finally:
        cursor.close()
        db.close()


# ---------------- APPROVE / REJECT PROFILE ----------------

@app.route("/admin/profile/<int:profile_id>", methods=["POST"])
@admin_required
def approve_profile(profile_id):

    action = request.form.get("action")

    if action not in ("approve", "reject"):
        flash("Invalid action.", "danger")
        return redirect(url_for("admin"))

    approved = action == "approve"

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            UPDATE profiles
            SET is_approved=%s
            WHERE id=%s
        """, (approved, profile_id))

        db.commit()
        flash("Profile status updated.", "success")

    finally:
        cursor.close()
        db.close()

    return redirect(url_for("admin"))


# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():

    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(debug=True)


