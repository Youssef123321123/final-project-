import sqlite3
from flask import Flask, request, render_template_string, redirect, url_for

app = Flask(__name__)

# Initialize a vulnerable in-memory database
def init_db():
    conn = sqlite3.connect(':memory:', check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)''')
    cursor.execute('''CREATE TABLE comments (id INTEGER PRIMARY KEY, content TEXT)''')
    
    # Admin account with a secure password to prove we can bypass it
    cursor.execute("INSERT INTO users (username, password) VALUES ('admin', 'SuperSecretPassword2026!')")
    conn.commit()
    return conn

db_conn = init_db()

# ----------------------------------------------------
# 1. Login Page (Vulnerable to SQL Injection)
# ----------------------------------------------------
login_template = """
<!DOCTYPE html>
<html>
<head>
    <title>Vulnerable App - Login</title>
</head>
<body style="font-family: Arial; margin: 50px; background-color: #fff0f0;">
    <h2>Login Page (VULNERABLE)</h2>
    <form method="POST" action="/login">
        <label>Username:</label><br>
        <input type="text" name="username" style="width: 300px; padding: 5px;"><br><br>
        <label>Password:</label><br>
        <input type="password" name="password" style="width: 300px; padding: 5px;"><br><br>
        <input type="submit" value="Login" style="padding: 5px 15px;">
    </form>
    {% if error %}<p style="color: red;">{{ error }}</p>{% endif %}
</body>
</html>
"""

@app.route('/', methods=['GET'])
def index():
    return render_template_string(login_template)

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    cursor = db_conn.cursor()
    
    # 🔴 VULNERABILITY: Direct string concatenation makes this prone to SQL Injection
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    print(f"[DEBUG SQL QUERY]: {query}") # This will print in your terminal so you can see the injection
    
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        return redirect(url_for('dashboard'))
    else:
        return render_template_string(login_template, error="Invalid Username or Password!")

# ----------------------------------------------------
# 2. Dashboard (Vulnerable to Stored XSS)
# ----------------------------------------------------
dashboard_template = """
<!DOCTYPE html>
<html>
<head>
    <title>Vulnerable Dashboard</title>
</head>
<body style="font-family: Arial; margin: 50px;">
    <h1>Welcome to the Vulnerable Dashboard!</h1>
    <hr>
    <h3>Submit a Comment/Feedback:</h3>
    <form method="POST" action="/add_comment">
        <textarea name="comment" rows="4" cols="50" style="padding: 5px;"></textarea><br><br>
        <input type="submit" value="Submit Comment" style="padding: 5px 15px;">
    </form>
    
    <h3>Recent Comments:</h3>
    <ul>
        {% for comment in comments %}
            # 🔴 VULNERABILITY: Using the '| safe' filter forces Flask to execute any raw JavaScript code
            <li>{{ comment[1] | safe }}</li>
        {% endfor %}
    </ul>
</body>
</html>
"""

@app.route('/dashboard', methods=['GET'])
def dashboard():
    cursor = db_conn.cursor()
    cursor.execute("SELECT * FROM comments")
    comments = cursor.fetchall()
    return render_template_string(dashboard_template, comments=comments)

@app.route('/add_comment', methods=['POST'])
def add_comment():
    comment = request.form['comment']
    cursor = db_conn.cursor()
    
    # Saving raw text into the database without clearing scripts or tags
    cursor.execute("INSERT INTO comments (content) VALUES (?)", (comment,))
    db_conn.commit()
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    # Running on port 5001
    app.run(port=5001, debug=True)