# vulnerable_app.py
from flask import Flask, request, session, redirect
import sqlite3
import os
import random
import hashlib

app = Flask(__name__)

# Hard-coded secret (bad)
app.secret_key = "supersecretkey123"

# Hard-coded DB path and creating a simple users table (for demo)
DB = "vuln.db"
conn = sqlite3.connect(DB)
conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT)")
# Insert a user with a plaintext password (bad)
try:
    conn.execute("INSERT INTO users (username, password) VALUES ('admin', 'password123')")
    conn.commit()
except:
    pass
conn.close()

def get_db():
    return sqlite3.connect(DB)

@app.route('/')
def index():
    if session.get("user"):
        return f"Hello {session['user']}"
    return "Not logged in. /login?user=...&pass=..."

# Insecure login: builds SQL with string concatenation -> SQL Injection risk
@app.route('/login')
def login():
    user = request.args.get('user', '')
    passwd = request.args.get('pass', '')
    db = get_db()
    query = f"SELECT * FROM users WHERE username = '{user}' AND password = '{passwd}'"
    cur = db.execute(query)
    row = cur.fetchone()
    if row:
        # Weak session token generation (predictable)
        token = hashlib.md5((user + str(random.random())).encode()).hexdigest()
        session['user'] = user
        session['token'] = token
        return f"Logged in as {user} (token {token})"
    return "Login failed"

# Dangerous endpoint: evaluates user input -> Remote Code Execution (RCE) risk
@app.route('/compute')
def compute():
    expr = request.args.get('expr', '2+2')
    # BAD: using eval on user input
    result = eval(expr)
    return f"Result: {result}"

# Insecure file read: trusts user-provided filename (path traversal)
@app.route('/read')
def read_file():
    filename = request.args.get('file', 'test.txt')
    with open(filename, 'r') as f:
        return f.read()

if __name__ == '__main__':
    # Runs in debug mode on production (exposes internals) - BAD
    app.run(host='0.0.0.0', port=5000, debug=True)
