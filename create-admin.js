require('dotenv').config();
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();

const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,20}$/;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,64}$/;

const [, , username, password] = process.argv;

if (!username || !password) {
    console.error('Usage: node create-admin.js <username> <password>');
    process.exit(1);
}

if (!USERNAME_REGEX.test(username) || !PASSWORD_REGEX.test(password)) {
    console.error('Error: Username must be 3-20 alphanumeric/underscore chars, and password must be 8+ chars with uppercase, lowercase, and a number.');
    process.exit(1);
}

const db = new sqlite3.Database('./users.db');

db.serialize(async () => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user'
    )`);

    const hashed = await bcrypt.hash(password, 12);
    db.run(
        `INSERT INTO users (username, password, role) VALUES (?, ?, 'admin')
         ON CONFLICT(username) DO UPDATE SET password = excluded.password, role = 'admin'`,
        [username.trim(), hashed],
        function (err) {
            if (err) {
                console.error('Failed to create admin:', err.message);
                process.exit(1);
            }
            console.log(`Trusted admin account provisioned: "${username.trim()}"`);
            db.close();
        }
    );
});
