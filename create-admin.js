require('dotenv').config();
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();

const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,20}$/;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,64}$/;

const adminUser = (process.env.ADMIN_USER || '').trim();
const adminPass = process.env.ADMIN_PASS || '';

if (!adminUser || !adminPass) {
    console.error('Error: ADMIN_USER and ADMIN_PASS must be defined in your .env file.');
    process.exit(1);
}

if (!USERNAME_REGEX.test(adminUser) || !PASSWORD_REGEX.test(adminPass)) {
    console.error('Error: ADMIN_USER must be 3-20 alphanumeric/underscore chars, and ADMIN_PASS must be 8-64 chars with uppercase, lowercase, and a number.');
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

    const hashed = await bcrypt.hash(adminPass, 12);
    db.run(
        `INSERT INTO users (username, password, role) VALUES (?, ?, 'admin')
         ON CONFLICT(username) DO UPDATE SET password = excluded.password, role = 'admin'`,
        [adminUser, hashed],
        function (err) {
            if (err) {
                console.error('Failed to provision admin:', err.message);
                process.exit(1);
            }
            console.log(`Trusted admin account provisioned from environment variables: "${adminUser}"`);
            db.close();
        }
    );
});
