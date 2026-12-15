# VaultAuth — Secure User Authentication & RBAC System

A full-stack authentication and role-based access control (RBAC) web application built with Node.js, Express, SQLite, and vanilla HTML/CSS/JavaScript.

## Project Overview
VaultAuth implements session and endpoint security from scratch:
- Prevents privilege escalation during registration by strictly defaulting new accounts to the `user` role.
- Secures sessions with `HttpOnly`, `SameSite=Strict` JWT cookies whose expiration aligns with the signed token lifetime.
- Supports immediate server-side logout invalidation via a SQLite `jti` token blocklist.
- Protects endpoints against brute-force logins, cross-site request forgery (CSRF), and common HTTP header vulnerabilities.

## Features
- **Password Hashing & Input Validation:** Validates username format (3–20 alphanumeric/underscore characters) and password strength (8–64 characters with uppercase, lowercase, and a digit) on both client and server, hashing passwords with `bcryptjs` (12 salt rounds).
- **Strict Role-Based Access Control (RBAC):** Public signup only creates `user` accounts. Admin accounts are provisioned exclusively via `create-admin.js` using environment variables or promoted by an existing administrator (`PATCH /admin/promote`).
- **Hardened Sessions & Logout Revocation:** Validates `JWT_SECRET` length at startup, aligns JWT and cookie `Max-Age` lifetimes, clears cookies with matching attributes on logout, and revokes token IDs (`jti`) in SQLite.
- **Defense-in-Depth Security Middleware:** Uses `helmet` for HTTP security headers, `express-rate-limit` to throttle failed login attempts (`429 Too Many Requests`), and origin plus custom-header CSRF protection on state-changing routes.

## Technologies Used
- **Backend:** Node.js, Express 5, SQLite3
- **Security & Auth:** `jsonwebtoken`, `bcryptjs`, `cookie-parser`, `helmet`, `express-rate-limit`, `dotenv`
- **Frontend:** Semantic HTML5, CSS3, Vanilla JavaScript (Fetch API)
- **Testing:** Node.js built-in `assert` & `fetch` automated security test suite (`npm test`)

## Project Architecture
```text
PRODIGY_Task_01/
├── public/
│   └── index.html        # Split-screen Auth UI & Protected Dashboard
├── create-admin.js       # Trusted CLI script to provision admin accounts from .env
├── server.js             # Express server, security middleware, auth & RBAC routes
├── test.js               # Automated 10-point security, CSRF & RBAC test suite
├── .env.example          # Environment variable template
├── .gitignore            # Excludes .env, SQLite databases, and node_modules
└── package.json          # Project metadata, dependencies, and npm scripts
```

## Installation & Setup
1. **Clone the repository and install dependencies:**
   ```bash
   git clone [https://github.com/](https://github.com/)dhanalakshmiwork68-byte/PRODIGY_Task_01.git
   cd PRODIGY_Task_01
   npm install
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env` and set strong values:
   ```env
   JWT_SECRET=replace_with_a_strong_random_secret_at_least_32_characters
   JWT_EXPIRES_IN=1h
   ADMIN_USER=your_admin_username
   ADMIN_PASS=YourStrongAdminPassword1
   ```
3. **Provision an administrator account:**
   ```bash
   node create-admin.js
   ```
4. **Start the server:**
   ```bash
   npm start
   ```
   Open `http://localhost:3000` in your browser.

## API Endpoints

| Method | Endpoint | Access | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/register` | Public | Validates input, hashes password, and creates a `user` account (`201` / `400` / `409`). |
| `POST` | `/login` | Public (Rate-Limited) | Authenticates user and sets an `HttpOnly` JWT cookie (`200` / `401` / `429`). |
| `POST` | `/logout` | Authenticated | Records token `jti` in `revoked_tokens` and clears the session cookie (`200`). |
| `GET` | `/dashboard` | Authenticated (`user` / `admin`) | Returns active user profile and `jti` session metadata (`200` / `401`). |
| `GET` | `/admin` | Admin Only | Verifies administrator access control (`200` / `401` / `403`). |
| `PATCH` | `/admin/promote` | Admin Only | Promotes an existing standard user to the `admin` role (`200` / `400` / `403` / `404`). |

## Testing
Run the automated security and RBAC test suite:
```bash
npm test
```
