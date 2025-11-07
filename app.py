from flask import Flask, render_template, request, redirect, session
import sqlite3, bcrypt

app = Flask(__name__)
app.secret_key = "secure_key"

# Create database
conn = sqlite3.connect('users.db')
conn.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT, attempts INTEGER)')
conn.close()

@app.route('/')
def home():
    return render_template("login.html")

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password'].encode('utf-8')
        hashed = bcrypt.hashpw(password, bcrypt.gensalt())

        conn = sqlite3.connect('users.db')
        try:
            conn.execute("INSERT INTO users VALUES (?, ?, ?)", (username, hashed, 0))
            conn.commit()
        except:
            return "User already exists!"
        conn.close()
        return redirect('/')
    return render_template("register.html")

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password'].encode('utf-8')

    conn = sqlite3.connect('users.db')
    cursor = conn.execute("SELECT password, attempts FROM users WHERE username=?", (username,))
    data = cursor.fetchone()

    if data:
        stored_password, attempts = data
        if attempts >= 3:
            return "Account locked due to multiple failed attempts!"

        if bcrypt.checkpw(password, stored_password):
            conn.execute("UPDATE users SET attempts=0 WHERE username=?", (username,))
            conn.commit()
            session['user'] = username
            return "Login Successful ✅"
        else:
            conn.execute("UPDATE users SET attempts=attempts+1 WHERE username=?", (username,))
            conn.commit()
            return "Incorrect Password ❌"
    return "User Not Found!"

if __name__ == '__main__':
    app.run(debug=True)
