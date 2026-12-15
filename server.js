require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

// Validate JWT configuration at startup
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

if (!JWT_SECRET || JWT_SECRET.length < 32) {
    console.error('FATAL: JWT_SECRET must be set in .env and be at least 32 characters long.');
    process.exit(1);
}

// Convert duration strings (e.g., "1h", "30m", "3600s") to milliseconds so JWT and cookie expiry stay aligned
function parseExpiryToMs(expiry) {
    if (typeof expiry === 'number' && expiry > 0) return expiry * 1000;
    const match = String(expiry).trim().match(/^(\d+)([smhd])$/i);
    if (!match) {
        console.error('FATAL: JWT_EXPIRES_IN must use format like "30m", "1h", or "7d".');
        process.exit(1);
    }
    const value = Number(match[1]);
    const multipliers = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 };
    return value * multipliers[match[2].toLowerCase()];
}

const TOKEN_MAX_AGE_MS = parseExpiryToMs(JWT_EXPIRES_IN);

// Shared cookie attributes used identically on login and logout
const COOKIE_OPTIONS = {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    path: '/'
};

const app = express();

// Security headers via Helmet
app.use(
    helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc: ["'self'", "'unsafe-inline'"],
                scriptSrcAttr: ["'unsafe-inline'"],
                styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
                fontSrc: ["'self'", 'https://fonts.gstatic.com'],
                imgSrc: ["'self'", 'data:'],
                connectSrc: ["'self'"],
                frameAncestors: ["'none'"]
            }
        }
    })
);

app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(express.static('public'));

// CSRF Protection: SameSite=Strict cookie + same-origin check + custom header requirement on mutations
function csrfProtection(req, res, next) {
    const safeMethods = ['GET', 'HEAD', 'OPTIONS'];
    if (safeMethods.includes(req.method)) {
        return next();
    }

    const origin = req.get('origin');
    const host = req.get('host');
    if (origin) {
        try {
            const originHost = new URL(origin).host;
            if (originHost !== host) {
                return res.status(403).json({ message: 'CSRF validation failed: cross-origin request blocked.' });
            }
        } catch (_) {
            return res.status(403).json({ message: 'CSRF validation failed: invalid Origin header.' });
        }
    }

    if (req.get('x-requested-with') !== 'XMLHttpRequest') {
        return res.status(403).json({ message: 'CSRF validation failed: missing required request header.' });
    }

    next();
}

app.use(csrfProtection);

// Connect to SQLite database and initialize schema before accepting traffic
const db = new sqlite3.Database('./users.db', (err) => {
    if (err) {
        console.error('Database connection error:', err.message);
        process.exit(1);
    }
});

function initDatabase() {
    return new Promise((resolve, reject) => {
        db.serialize(() => {
            db.run(
                `CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user'
                )`,
                (err) => {
                    if (err) return reject(err);
                }
            );

            db.run(
                `CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                )`,
                (err) => {
                    if (err) return reject(err);
                    resolve();
                }
            );
        });
    });
}

app.ready = initDatabase();

// Validation rules for both registration and login
const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,20}$/;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,64}$/;

function validateAuthInput(username, password, isRegistration = false) {
    if (typeof username !== 'string' || typeof password !== 'string') {
        return 'Username and password must be valid text strings.';
    }
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
        return 'Username and password are required.';
    }
    if (!USERNAME_REGEX.test(trimmedUser)) {
        return 'Username must be 3–20 characters and contain only letters, numbers, or underscores.';
    }
    if (password.length < 8 || password.length > 64) {
        return 'Password must be between 8 and 64 characters.';
    }
    if (isRegistration && !PASSWORD_REGEX.test(password)) {
        return 'Password must include at least 1 uppercase letter, 1 lowercase letter, and 1 number.';
    }
    return null;
}

// Rate limiter: blocks repeated failed login attempts
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many failed login attempts. Please try again after 15 minutes.' }
});

// REGISTER ROUTE — Always assigns default 'user' role
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body || {};
        const validationError = validateAuthInput(username, password, true);
        if (validationError) {
            return res.status(400).json({ message: validationError });
        }

        const cleanUsername = username.trim();
        const hashedPassword = await bcrypt.hash(password, 12);

        const sql = `INSERT INTO users (username, password, role) VALUES (?, ?, 'user')`;
        db.run(sql, [cleanUsername, hashedPassword], function (err) {
            if (err) {
                if (err.message.includes('UNIQUE')) {
                    return res.status(409).json({ message: 'That username is already taken. Please choose another.' });
                }
                return next(err);
            }
            res.status(201).json({
                message: 'Registration successful! Your account was created with the default user role.'
            });
        });
    } catch (error) {
        next(error);
    }
});

// LOGIN ROUTE — Validates input, rate-limits failures, issues HttpOnly JWT cookie
app.post('/login', loginLimiter, (req, res, next) => {
    const { username, password } = req.body || {};
    const validationError = validateAuthInput(username, password, false);
    if (validationError) {
        return res.status(400).json({ message: validationError });
    }

    const cleanUsername = username.trim();

    db.get(`SELECT * FROM users WHERE username = ?`, [cleanUsername], async (err, user) => {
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
                JWT_SECRET,
                { expiresIn: JWT_EXPIRES_IN }
            );

            res.cookie('token', token, {
                ...COOKIE_OPTIONS,
                maxAge: TOKEN_MAX_AGE_MS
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

// LOGOUT ROUTE — Revokes JWT ID in SQLite blocklist and clears HttpOnly cookie with matching options
// LOGOUT ROUTE — Verifies SQLite token revocation succeeds before clearing cookie and responding
app.post('/logout', (req, res, next) => {
    const token = req.cookies?.token || extractBearerToken(req);

    if (!token) {
        res.clearCookie('token', COOKIE_OPTIONS);
        return res.json({ message: 'Logged out successfully.' });
    }

    let decoded;
    try {
        decoded = jwt.verify(token, JWT_SECRET);
    } catch (_) {
        res.clearCookie('token', COOKIE_OPTIONS);
        return res.json({ message: 'Logged out successfully.' });
    }

    if (!decoded.jti || !decoded.exp) {
        res.clearCookie('token', COOKIE_OPTIONS);
        return res.json({ message: 'Logged out successfully.' });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    db.serialize(() => {
        db.run(`DELETE FROM revoked_tokens WHERE expires_at < ?`, [nowSec], (cleanupErr) => {
            if (cleanupErr) {
                console.error('Failed to prune expired revoked tokens:', cleanupErr.message);
            }
        });

        db.run(
            `INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)`,
            [decoded.jti, decoded.exp],
            function (err) {
                if (err) {
                    return next(err);
                }
                res.clearCookie('token', COOKIE_OPTIONS);
                res.json({ message: 'Logged out successfully. Your session token has been invalidated.' });
            }
        );
    });
});

function extractBearerToken(req) {
    const authHeader = req.headers['authorization'];
    return authHeader && authHeader.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;
}

// MIDDLEWARE 1: Verify JWT & reject revoked tokens
function authenticateToken(req, res, next) {
    const token = req.cookies?.token || extractBearerToken(req);

    if (!token) {
        return res.status(401).json({ message: 'Access denied. Please sign in to continue.' });
    }

    jwt.verify(token, JWT_SECRET, (err, decodedUser) => {
        if (err) {
            return res.status(401).json({ message: 'Session expired or invalid. Please sign in again.' });
        }

        db.get(`SELECT jti FROM revoked_tokens WHERE jti = ?`, [decodedUser.jti], (dbErr, revoked) => {
            if (dbErr) return next(dbErr);
            if (revoked) {
                return res.status(401).json({ message: 'This session has been logged out. Please sign in again.' });
            }
            req.user = decodedUser;
            next();
        });
    });
}

// MIDDLEWARE 2: Enforce Role-Based Access Control
function authorizeRole(requiredRole) {
    return (req, res, next) => {
        if (!req.user || req.user.role !== requiredRole) {
            return res.status(403).json({ message: 'Forbidden: Administrator privileges are required.' });
        }
        next();
    };
}

// PROTECTED USER DASHBOARD
app.get('/dashboard', authenticateToken, (req, res) => {
    res.json({
        message: `Welcome back, ${req.user.username}!`,
        username: req.user.username,
        yourRole: req.user.role,
        sessionId: req.user.jti,
        expiresAt: req.user.exp
    });
});

// PROTECTED ADMIN PANEL
app.get('/admin', authenticateToken, authorizeRole('admin'), (req, res) => {
    res.json({ message: 'Access granted: Welcome to the restricted Admin Panel.' });
});

// ADMIN-ONLY PROMOTION ENDPOINT
app.patch('/admin/promote', authenticateToken, authorizeRole('admin'), (req, res, next) => {
    const targetUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    if (!USERNAME_REGEX.test(targetUsername)) {
        return res.status(400).json({ message: 'Please provide a valid username (3–20 alphanumeric/underscore characters).' });
    }

    db.run(
        `UPDATE users SET role = 'admin' WHERE username = ?`,
        [targetUsername],
        function (err) {
            if (err) return next(err);
            if (this.changes === 0) {
                return res.status(404).json({ message: `User "${targetUsername}" was not found.` });
            }
            res.json({ message: `User "${targetUsername}" has been promoted to Administrator.` });
        }
    );
});

// 404 Handler
app.use((req, res) => {
    res.status(404).json({ message: 'Requested endpoint not found.' });
});

// Centralized Error Handler
app.use((err, req, res, next) => {
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.status(400).json({ message: 'Invalid JSON request body.' });
    }
    console.error('Unhandled Server Error:', err.message);
    res.status(500).json({ message: 'An unexpected server error occurred. Please try again later.' });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
    app.ready
        .then(() => {
            console.log('Connected to SQLite database and verified schema.');
            app.listen(PORT, () => {
                console.log(`Server running on http://localhost:${PORT}`);
            });
        })
        .catch((err) => {
            console.error('FATAL: Failed to initialize SQLite tables:', err.message);
            process.exit(1);
        });
}

module.exports = app;