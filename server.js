require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

if (!process.env.JWT_SECRET) {
    console.error('FATAL: JWT_SECRET is not defined in .env');
    process.exit(1);
}

const app = express();
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(express.static('public'));

// Basic security headers
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
});

// Connect to SQLite database
const db = new sqlite3.Database('./users.db', (err) => {
    if (err) {
        console.error('Database connection error:', err.message);
    } else {
        console.log('Connected to the SQLite database.');
    }
});

// Initialize tables and seed a default Admin account
db.serialize(async () => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user'
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    )`);

    // Seed initial admin if none exists (credentials configurable via .env)
    const adminUser = process.env.ADMIN_USER || 'admin';
    const adminPass = process.env.ADMIN_PASS || 'Admin@1234';

    db.get(`SELECT id FROM users WHERE role = 'admin' LIMIT 1`, async (err, row) => {
        if (!err && !row) {
            const hashed = await bcrypt.hash(adminPass, 12);
            db.run(
                `INSERT OR IGNORE INTO users (username, password, role) VALUES (?, ?, 'admin')`,
                [adminUser, hashed],
                () => console.log(`Seeded default admin account -> username: "${adminUser}"`)
            );
        }
    });
});

// Validation helpers
const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,20}$/;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,64}$/;

function validateCredentials(username, password) {
    if (typeof username !== 'string' || !USERNAME_REGEX.test(username)) {
        return 'Username must be 3–20 characters (letters, numbers, or underscores only).';
    }
    if (typeof password !== 'string' || !PASSWORD_REGEX.test(password)) {
        return 'Password must be 8–64 characters with at least 1 uppercase letter, 1 lowercase letter, and 1 number.';
    }
    return null;
}

// Rate limiter: blocks brute-force failed login attempts
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // 5 failed attempts per window
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many failed login attempts. Please try again in 15 minutes.' }
});

// REGISTER ROUTE (Strictly enforces 'user' role to prevent privilege escalation)
app.post('/register', async (req, res, next) => {
    try {
        const username = (req.body.username || '').trim();
        const password = req.body.password || '';

        const validationError = validateCredentials(username, password);
        if (validationError) {
            return res.status(400).json({ message: validationError });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        // Role is hardcoded to 'user'—any client-supplied role is ignored
        const sql = `INSERT INTO users (username, password, role) VALUES (?, ?, 'user')`;
        db.run(sql, [username, hashedPassword], function (err) {
            if (err) {
                if (err.message.includes('UNIQUE')) {
                    return res.status(409).json({ message: 'Username is already taken.' });
                }
                return next(err);
            }
            res.status(201).json({
                message: 'Account registered successfully with Standard User privileges.'
            });
        });
    } catch (error) {
        next(error);
    }
});

// LOGIN ROUTE (Rate-limited + issues HttpOnly JWT cookie with unique jti)
app.post('/login', loginLimiter, (req, res, next) => {
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password are required.' });
    }

    db.get(`SELECT * FROM users WHERE username = ?`, [username], async (err, user) => {
        try {
            if (err) return next(err);

            if (!user) {
                return res.status(401).json({ message: 'Invalid username or password.' });
            }

            const isMatch = await bcrypt.compare(password, user.password);
            if (!isMatch) {
                return res.status(401).json({ message: 'Invalid username or password.' });
            }

            const jti = crypto.randomUUID();
            const token = jwt.sign(
                { id: user.id, username: user.username, role: user.role, jti },
                process.env.JWT_SECRET,
                { expiresIn: '1h' }
            );

            res.cookie('token', token, {
                httpOnly: true,
                sameSite: 'strict',
                secure: process.env.NODE_ENV === 'production',
                maxAge: 60 * 60 * 1000 // 1 hour
            });

            res.json({
                message: 'Login successful!',
                user: { username: user.username, role: user.role }
            });
        } catch (error) {
            next(error);
        }
    });
});

// LOGOUT ROUTE (Revokes JWT in SQLite blocklist and clears HttpOnly cookie)
app.post('/logout', (req, res) => {
    const token = req.cookies?.token || extractBearerToken(req);

    if (token) {
        try {
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            if (decoded.jti && decoded.exp) {
                // Clean expired entries and record current jti as revoked
                const nowSec = Math.floor(Date.now() / 1000);
                db.run(`DELETE FROM revoked_tokens WHERE expires_at < ?`, [nowSec]);
                db.run(
                    `INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)`,
                    [decoded.jti, decoded.exp]
                );
            }
        } catch (_) {
            // Token already invalid or expired; proceed to clear cookie
        }
    }

    res.clearCookie('token', { httpOnly: true, sameSite: 'strict' });
    res.json({ message: 'Logged out and session token invalidated.' });
});

function extractBearerToken(req) {
    const authHeader = req.headers['authorization'];
    return authHeader && authHeader.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;
}

// MIDDLEWARE 1: Authenticate JWT & check revocation blocklist
function authenticateToken(req, res, next) {
    const token = req.cookies?.token || extractBearerToken(req);

    if (!token) {
        return res.status(401).json({ message: 'Access denied. Authentication required.' });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, decodedUser) => {
        if (err) {
            return res.status(401).json({ message: 'Invalid or expired session token.' });
        }

        db.get(`SELECT jti FROM revoked_tokens WHERE jti = ?`, [decodedUser.jti], (dbErr, revoked) => {
            if (dbErr) return next(dbErr);
            if (revoked) {
                return res.status(401).json({ message: 'Session has been invalidated. Please sign in again.' });
            }
            req.user = decodedUser;
            next();
        });
    });
}

// MIDDLEWARE 2: Authorize Role
function authorizeRole(requiredRole) {
    return (req, res, next) => {
        if (!req.user || req.user.role !== requiredRole) {
            return res.status(403).json({ message: 'Forbidden: Administrator privileges required.' });
        }
        next();
    };
}

// PROTECTED DASHBOARD ROUTE
app.get('/dashboard', authenticateToken, (req, res) => {
    res.json({
        message: `Welcome back, ${req.user.username}!`,
        username: req.user.username,
        yourRole: req.user.role,
        sessionId: req.user.jti,
        expiresAt: req.user.exp
    });
});

// PROTECTED ADMIN ROUTE
app.get('/admin', authenticateToken, authorizeRole('admin'), (req, res) => {
    res.json({ message: 'Access granted: Welcome to the restricted Admin Panel.' });
});

// ADMIN-ONLY USER ROLE PROMOTION ROUTE
app.patch('/admin/promote', authenticateToken, authorizeRole('admin'), (req, res, next) => {
    const targetUsername = (req.body.username || '').trim();
    if (!targetUsername) {
        return res.status(400).json({ message: 'Target username is required.' });
    }

    db.run(
        `UPDATE users SET role = 'admin' WHERE username = ?`,
        [targetUsername],
        function (err) {
            if (err) return next(err);
            if (this.changes === 0) {
                return res.status(404).json({ message: `User "${targetUsername}" not found.` });
            }
            res.json({ message: `User "${targetUsername}" has been promoted to Administrator.` });
        }
    );
});

// 404 Handler for unknown routes
app.use((req, res) => {
    res.status(404).json({ message: 'Endpoint not found.' });
});

// Centralized Error Handling Middleware
app.use((err, req, res, next) => {
    console.error('Unhandled Server Error:', err.message);
    res.status(500).json({ message: 'An unexpected internal server error occurred.' });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server running on http://localhost:${PORT}`);
    });
}

module.exports = app;