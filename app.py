from flask import Flask, jsonify
from mysql.connector import Error
from db import get_db_connection
import os
from dotenv import load_dotenv
import re
from flask import request
from werkzeug.security import generate_password_hash
from mysql.connector import IntegrityError
from flask import session
from werkzeug.security import check_password_hash


load_dotenv()


app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

@app.route("/")
def home():
    return "Welcome to CloudQuiz!"


@app.route("/health")
def health():
    return jsonify({
        "status": "healthy",
        "application": "CloudQuiz",
        "version": "1.0"
    })


@app.route("/db-health")
def db_health():
    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT DATABASE(), VERSION()")
        database_name, mysql_version = cursor.fetchone()

        return jsonify({
            "status": "connected",
            "database": database_name,
            "mysql_version": mysql_version
        }), 200

    except Error:
        app.logger.exception("Database health check failed")

        return jsonify({
            "status": "error",
            "message": "Database connection failed"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/session-health")
def session_health():
    return {
        "status": "configured",
        "secret_key_loaded": bool(app.config["SECRET_KEY"]),
        "http_only": app.config["SESSION_COOKIE_HTTPONLY"]
    }



@app.route("/register", methods=["POST"])
def register():
    # Only accept JSON requests
    if not request.is_json:
        return jsonify({
            "message": "Content-Type must be application/json"
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "message": "Invalid JSON object"
        }), 400

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    # Validate data types
    if not all(isinstance(v, str) for v in
               (username, email, password)):
        return jsonify({
            "message": "Username, email and password must be strings"
        }), 400

    username = username.strip()
    email = email.strip().lower()

    # Validate username
    if not re.fullmatch(r"[A-Za-z0-9_]{3,100}", username):
        return jsonify({
            "message": "Username must be 3-100 letters, numbers or underscores"
        }), 400

    # Basic email validation
    if (len(email) > 255 or
            not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)):
        return jsonify({
            "message": "Invalid email address"
        }), 400

    # Validate password
    if len(password) < 12 or len(password) > 128:
        return jsonify({
            "message": "Password must be 12-128 characters"
        }), 400

    password_hash = generate_password_hash(password)

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        query = """
            INSERT INTO users
                (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'student')
        """

        cursor.execute(
            query,
            (username, email, password_hash)
        )

        connection.commit()

        return jsonify({
            "message": "Registration successful",
            "user_id": cursor.lastrowid,
            "username": username
        }), 201

    except IntegrityError as error:
        if connection is not None:
            connection.rollback()

        if error.errno == 1062:
            return jsonify({
                "message": "Username or email already registered"
            }), 409

        app.logger.exception("Registration integrity error")
        return jsonify({
            "message": "Registration failed"
        }), 500

    except Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Registration database error")
        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()



@app.route("/login", methods=["POST"])
def login():
    if not request.is_json:
        return jsonify({
            "message": "Content-Type must be application/json"
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "message": "Invalid JSON object"
        }), 400

    email = data.get("email")
    password = data.get("password")

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({
            "message": "Email and password must be strings"
        }), 400

    email = email.strip().lower()

    if not email or not password:
        return jsonify({
            "message": "Email and password are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        query = """
            SELECT user_id, username, email, password_hash, role
            FROM users
            WHERE email = %s
        """

        cursor.execute(query, (email,))
        user = cursor.fetchone()

        if user is None or not check_password_hash(
            user["password_hash"], password
        ):
            return jsonify({
                "message": "Invalid email or password"
            }), 401

        # Clear any existing session before logging in
        session.clear()

        # Store only minimal user information
        session["user_id"] = user["user_id"]

        return jsonify({
            "message": "Login successful",
            "user": {
                "user_id": user["user_id"],
                "username": user["username"],
                "email": user["email"],
                "role": user["role"]
            }
        }), 200

    except Error:
        app.logger.exception("Login database error")
        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/dashboard", methods=["GET"])
def dashboard():
    # Step 1: Check whether user is logged in
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        # Step 2: Connect to MySQL
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 3: Fetch the logged-in user
        query = """
            SELECT user_id, username, email, role, created_at
            FROM users
            WHERE user_id = %s
        """

        cursor.execute(query, (user_id,))
        user = cursor.fetchone()

        # Step 4: Handle a deleted or missing account
        if user is None:
            session.clear()

            return jsonify({
                "message": "Session is no longer valid. Please login."
            }), 401

        # Step 5: Return dashboard information
        return jsonify({
            "message": "Welcome to CloudQuiz Dashboard!",
            "user": {
                "user_id": user["user_id"],
                "username": user["username"],
                "email": user["email"],
                "role": user["role"],
                "joined_at": user["created_at"].isoformat()
            }
        }), 200

    except Error:
        app.logger.exception("Dashboard database error")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/logout", methods=["POST"])
def logout():
    # Check whether the user is logged in
    if session.get("user_id") is None:
        return jsonify({
            "message": "You are not logged in"
        }), 401

    # Clear all session data
    session.clear()

    return jsonify({
        "message": "Logout successful"
    }), 200



@app.route("/api/exams", methods=["GET"])
def get_exams():
    # Require an authenticated user
    if session.get("user_id") is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        # Connect to MySQL
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Retrieve exams and their question counts
        query = """
            SELECT
                e.exam_id,
                e.exam_title,
                e.description,
                e.duration_minutes,
                e.passing_percentage,
                COUNT(eq.question_id) AS total_questions
            FROM exams e
            LEFT JOIN exam_questions eq
                ON e.exam_id = eq.exam_id
            GROUP BY
                e.exam_id,
                e.exam_title,
                e.description,
                e.duration_minutes,
                e.passing_percentage
            ORDER BY e.exam_id
        """

        cursor.execute(query)
        exams = cursor.fetchall()

        # Convert Decimal to float for JSON
        for exam in exams:
            exam["passing_percentage"] = float(
                exam["passing_percentage"]
            )

        return jsonify({
            "total_exams": len(exams),
            "exams": exams
        }), 200

    except Error:
        app.logger.exception("Error retrieving exams")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/exams/<int:exam_id>/questions", methods=["GET"])
def get_exam_questions(exam_id):

    # Step 1: Require authentication
    if session.get("user_id") is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Check whether the exam exists
        cursor.execute("""
            SELECT
                exam_id,
                exam_title,
                duration_minutes,
                passing_percentage
            FROM exams
            WHERE exam_id = %s
        """, (exam_id,))

        exam = cursor.fetchone()

        if exam is None:
            return jsonify({
                "message": "Exam not found"
            }), 404

        # Step 3: Retrieve assigned questions
        # Never select correct_option or explanation
        cursor.execute("""
            SELECT
                q.question_id,
                eq.question_order,
                q.question_text,
                q.option_a,
                q.option_b,
                q.option_c,
                q.option_d,
                q.category,
                q.difficulty
            FROM exam_questions eq
            JOIN questions q
                ON eq.question_id = q.question_id
            WHERE eq.exam_id = %s
            ORDER BY eq.question_order
        """, (exam_id,))

        questions = cursor.fetchall()

        # Step 4: Prepare JSON-safe response
        exam["passing_percentage"] = float(
            exam["passing_percentage"]
        )

        return jsonify({
            "exam": exam,
            "total_questions": len(questions),
            "questions": questions
        }), 200

    except Error:
        app.logger.exception("Error retrieving exam questions")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/exams/<int:exam_id>/start", methods=["POST"])
def start_exam(exam_id):

    # Step 1: Check authentication
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Check exam exists and has questions
        cursor.execute("""
            SELECT
                e.exam_id,
                e.exam_title,
                COUNT(eq.question_id) AS total_questions
            FROM exams e
            LEFT JOIN exam_questions eq
                ON e.exam_id = eq.exam_id
            WHERE e.exam_id = %s
            GROUP BY e.exam_id, e.exam_title
        """, (exam_id,))

        exam = cursor.fetchone()

        if exam is None:
            return jsonify({
                "message": "Exam not found"
            }), 404

        if exam["total_questions"] == 0:
            return jsonify({
                "message": "This exam has no questions"
            }), 400

        # Step 3: Create a new exam attempt
        cursor.execute("""
            INSERT INTO exam_attempts
                (user_id, exam_id, status)
            VALUES (%s, %s, 'in_progress')
        """, (user_id, exam_id))

        connection.commit()

        attempt_id = cursor.lastrowid

        # Step 4: Return attempt information
        return jsonify({
            "message": "Exam started successfully",
            "attempt_id": attempt_id,
            "exam_id": exam_id,
            "exam_title": exam["exam_title"],
            "total_questions": exam["total_questions"],
            "status": "in_progress"
        }), 201

    except Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Error starting exam")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()



@app.route("/api/attempts/<int:attempt_id>/answers", methods=["POST"])
def save_answer(attempt_id):

    # Step 1: Require authentication
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    # Step 2: Validate JSON request
    if not request.is_json:
        return jsonify({
            "message": "Content-Type must be application/json"
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "message": "Invalid JSON object"
        }), 400

    question_id = data.get("question_id")
    selected_option = data.get("selected_option")

    if type(question_id) is not int or question_id <= 0:
        return jsonify({
            "message": "question_id must be a positive integer"
        }), 400

    if not isinstance(selected_option, str):
        return jsonify({
            "message": "selected_option must be A, B, C, or D"
        }), 400

    selected_option = selected_option.strip().upper()

    if selected_option not in ("A", "B", "C", "D"):
        return jsonify({
            "message": "selected_option must be A, B, C, or D"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 3: Verify ownership and lock the attempt
        cursor.execute("""
            SELECT exam_id, status
            FROM exam_attempts
            WHERE attempt_id = %s
              AND user_id = %s
            FOR UPDATE
        """, (attempt_id, user_id))

        attempt = cursor.fetchone()

        if attempt is None:
            return jsonify({
                "message": "Exam attempt not found"
            }), 404

        if attempt["status"] != "in_progress":
            return jsonify({
                "message": "This exam attempt is already completed"
            }), 409

        # Step 4: Verify question belongs to the exam
        cursor.execute("""
            SELECT question_id
            FROM exam_questions
            WHERE exam_id = %s
              AND question_id = %s
        """, (attempt["exam_id"], question_id))

        question = cursor.fetchone()

        if question is None:
            return jsonify({
                "message": "Question does not belong to this exam"
            }), 400

        # Step 5: Insert answer or update previous selection
        cursor.execute("""
            INSERT INTO attempt_answers
                (attempt_id, question_id, selected_option, is_correct)
            VALUES (%s, %s, %s, FALSE)
            ON DUPLICATE KEY UPDATE
                selected_option = %s,
                is_correct = FALSE
        """, (
            attempt_id,
            question_id,
            selected_option,
            selected_option
        ))

        connection.commit()

        return jsonify({
            "message": "Answer saved successfully",
            "attempt_id": attempt_id,
            "question_id": question_id,
            "selected_option": selected_option
        }), 200

    except Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Error saving exam answer")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/attempts/<int:attempt_id>/submit", methods=["POST"])
def submit_exam(attempt_id):

    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 1: Lock and verify the attempt
        cursor.execute("""
            SELECT
                a.exam_id,
                a.status,
                e.passing_percentage
            FROM exam_attempts a
            JOIN exams e ON a.exam_id = e.exam_id
            WHERE a.attempt_id = %s
              AND a.user_id = %s
            FOR UPDATE
        """, (attempt_id, user_id))

        attempt = cursor.fetchone()

        if attempt is None:
            connection.rollback()
            return jsonify({
                "message": "Exam attempt not found"
            }), 404

        if attempt["status"] != "in_progress":
            connection.rollback()
            return jsonify({
                "message": "Exam already submitted"
            }), 409

        # Step 2: Grade all questions in this exam
        cursor.execute("""
            SELECT
                q.question_id,
                q.correct_option,
                aa.selected_option
            FROM exam_questions eq
            JOIN questions q
                ON eq.question_id = q.question_id
            LEFT JOIN attempt_answers aa
                ON aa.question_id = q.question_id
               AND aa.attempt_id = %s
            WHERE eq.exam_id = %s
            ORDER BY eq.question_order
        """, (attempt_id, attempt["exam_id"]))

        questions = cursor.fetchall()

        total_questions = len(questions)

        if total_questions == 0:
            connection.rollback()
            return jsonify({
                "message": "Cannot submit an empty exam"
            }), 400

        correct_answers = 0

        for question in questions:
            is_correct = (
                question["selected_option"] is not None
                and question["selected_option"]
                    == question["correct_option"]
            )

            if is_correct:
                correct_answers += 1

            # Update correctness for saved answers only
            if question["selected_option"] is not None:
                cursor.execute("""
                    UPDATE attempt_answers
                    SET is_correct = %s
                    WHERE attempt_id = %s
                      AND question_id = %s
                """, (
                    is_correct,
                    attempt_id,
                    question["question_id"]
                ))

        # Step 3: Calculate final percentage
        score = round(
            (correct_answers / total_questions) * 100,
            2
        )

        passing_percentage = float(
            attempt["passing_percentage"]
        )

        result = (
            "PASS"
            if score >= passing_percentage
            else "FAIL"
        )

        # Step 4: Mark attempt as completed
        cursor.execute("""
            UPDATE exam_attempts
            SET
                score = %s,
                status = 'completed',
                completed_at = CURRENT_TIMESTAMP
            WHERE attempt_id = %s
        """, (score, attempt_id))

        connection.commit()

        return jsonify({
            "message": "Exam submitted successfully",
            "attempt_id": attempt_id,
            "exam_id": attempt["exam_id"],
            "total_questions": total_questions,
            "correct_answers": correct_answers,
            "incorrect_answers": (
                total_questions - correct_answers
            ),
            "score": score,
            "passing_percentage": passing_percentage,
            "result": result,
            "status": "completed"
        }), 200

    except Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Error submitting exam")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/attempts/<int:attempt_id>/results", methods=["GET"])
def get_exam_results(attempt_id):

    user_id = session.get("user_id")

    # Step 1: Authentication
    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Check attempt ownership
        cursor.execute("""
            SELECT
                a.attempt_id,
                a.exam_id,
                a.score,
                a.status,
                a.started_at,
                a.completed_at,
                e.exam_title,
                e.passing_percentage
            FROM exam_attempts a
            JOIN exams e
                ON a.exam_id = e.exam_id
            WHERE a.attempt_id = %s
              AND a.user_id = %s
        """, (attempt_id, user_id))

        attempt = cursor.fetchone()

        if attempt is None:
            return jsonify({
                "message": "Exam attempt not found"
            }), 404

        # Step 3: Prevent early answer disclosure
        if attempt["status"] != "completed":
            return jsonify({
                "message": "Exam is not yet completed"
            }), 409

        # Step 4: Retrieve question-by-question results
        cursor.execute("""
            SELECT
                eq.question_order,
                q.question_id,
                q.question_text,
                q.option_a,
                q.option_b,
                q.option_c,
                q.option_d,
                q.correct_option,
                q.explanation,
                q.category,
                q.difficulty,
                aa.selected_option,
                aa.is_correct
            FROM exam_questions eq
            JOIN questions q
                ON eq.question_id = q.question_id
            LEFT JOIN attempt_answers aa
                ON aa.question_id = q.question_id
               AND aa.attempt_id = %s
            WHERE eq.exam_id = %s
            ORDER BY eq.question_order
        """, (attempt_id, attempt["exam_id"]))

        questions = cursor.fetchall()

        # Step 5: Convert MySQL values for JSON
        score = float(attempt["score"])
        passing_percentage = float(
            attempt["passing_percentage"]
        )

        correct_answers = sum(
            1 for q in questions if q["is_correct"] == 1
        )

        total_questions = len(questions)

        result = (
            "PASS"
            if score >= passing_percentage
            else "FAIL"
        )

        return jsonify({
            "attempt_id": attempt["attempt_id"],
            "exam_id": attempt["exam_id"],
            "exam_title": attempt["exam_title"],
            "score": score,
            "passing_percentage": passing_percentage,
            "result": result,
            "status": attempt["status"],
            "total_questions": total_questions,
            "correct_answers": correct_answers,
            "incorrect_answers": (
                total_questions - correct_answers
            ),
            "started_at": (
                attempt["started_at"].isoformat()
                if attempt["started_at"] else None
            ),
            "completed_at": (
                attempt["completed_at"].isoformat()
                if attempt["completed_at"] else None
            ),
            "questions": questions
        }), 200

    except Error:
        app.logger.exception("Error retrieving exam results")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/attempts/history", methods=["GET"])
def get_exam_history():

    # Step 1: Check authentication
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Retrieve this student's attempts
        cursor.execute("""
            SELECT
                a.attempt_id,
                a.exam_id,
                e.exam_title,
                a.score,
                a.status,
                e.passing_percentage,
                a.started_at,
                a.completed_at
            FROM exam_attempts a
            JOIN exams e
                ON a.exam_id = e.exam_id
            WHERE a.user_id = %s
            ORDER BY a.started_at DESC, a.attempt_id DESC
        """, (user_id,))

        attempts = cursor.fetchall()

        # Step 3: Format results
        for attempt in attempts:

            passing_percentage = float(
                attempt["passing_percentage"]
            )

            attempt["passing_percentage"] = passing_percentage

            if attempt["score"] is not None:
                attempt["score"] = float(attempt["score"])

            if attempt["status"] == "completed":
                attempt["result"] = (
                    "PASS"
                    if attempt["score"] >= passing_percentage
                    else "FAIL"
                )
            else:
                attempt["result"] = None

            attempt["started_at"] = (
                attempt["started_at"].isoformat()
                if attempt["started_at"] else None
            )

            attempt["completed_at"] = (
                attempt["completed_at"].isoformat()
                if attempt["completed_at"] else None
            )

        # Step 4: Return history
        return jsonify({
            "total_attempts": len(attempts),
            "attempts": attempts
        }), 200

    except Error:
        app.logger.exception("Error retrieving exam history")

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


@app.route("/api/dashboard/stats", methods=["GET"])
def get_dashboard_stats():

    # Step 1: Check login
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Calculate statistics
        cursor.execute("""
            SELECT
                COUNT(*) AS completed_exams,

                COALESCE(AVG(a.score), 0)
                    AS average_score,

                COALESCE(MAX(a.score), 0)
                    AS highest_score,

                COALESCE(SUM(
                    CASE
                        WHEN a.score >= e.passing_percentage
                        THEN 1
                        ELSE 0
                    END
                ), 0) AS passed_exams

            FROM exam_attempts a

            JOIN exams e
                ON a.exam_id = e.exam_id

            WHERE a.user_id = %s
              AND a.status = 'completed'
        """, (user_id,))

        stats = cursor.fetchone()

        completed_exams = int(
            stats["completed_exams"]
        )

        passed_exams = int(
            stats["passed_exams"]
        )

        average_score = round(
            float(stats["average_score"]), 2
        )

        highest_score = round(
            float(stats["highest_score"]), 2
        )

        failed_exams = completed_exams - passed_exams

        # Step 3: Calculate pass rate
        pass_rate = (
            round(
                (passed_exams / completed_exams) * 100,
                2
            )
            if completed_exams > 0
            else 0.0
        )

        # Step 4: Return dashboard data
        return jsonify({
            "completed_exams": completed_exams,
            "passed_exams": passed_exams,
            "failed_exams": failed_exams,
            "average_score": average_score,
            "highest_score": highest_score,
            "pass_rate": pass_rate
        }), 200

    except Error:
        app.logger.exception(
            "Error retrieving dashboard statistics"
        )

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()



@app.route("/api/dashboard/progress", methods=["GET"])
def get_score_progress():

    # Step 1: Verify authentication
    user_id = session.get("user_id")

    if user_id is None:
        return jsonify({
            "message": "Unauthorized. Please login first."
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Step 2: Retrieve completed attempts
        # Oldest first for chronological charts
        cursor.execute("""
            SELECT
                a.attempt_id,
                a.exam_id,
                e.exam_title,
                a.score,
                a.completed_at
            FROM exam_attempts a
            JOIN exams e
                ON a.exam_id = e.exam_id
            WHERE a.user_id = %s
              AND a.status = 'completed'
            ORDER BY a.completed_at ASC, a.attempt_id ASC
        """, (user_id,))

        attempts = cursor.fetchall()

        # Step 3: Format chart data
        progress = []

        for index, attempt in enumerate(attempts, start=1):

            progress.append({
                "attempt_number": index,
                "attempt_id": attempt["attempt_id"],
                "exam_id": attempt["exam_id"],
                "exam_title": attempt["exam_title"],
                "score": float(attempt["score"]),
                "completed_at": (
                    attempt["completed_at"].isoformat()
                    if attempt["completed_at"] else None
                )
            })

        # Step 4: Return progression
        return jsonify({
            "total_completed_attempts": len(progress),
            "progress": progress
        }), 200

    except Error:
        app.logger.exception(
            "Error retrieving score progression"
        )

        return jsonify({
            "message": "Database error"
        }), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None and connection.is_connected():
            connection.close()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
