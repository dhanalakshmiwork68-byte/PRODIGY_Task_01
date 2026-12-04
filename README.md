cat << 'EOF' > README.md
# Secure User Authentication System (PRODIGY_FS_01)

A hardened full-stack authentication and role-based access control (RBAC) system built with Node.js, Express, SQLite, and vanilla HTML/CSS/JavaScript.

## Project Features
- **Secure Role Assignment:** Public registration strictly assigns the default `user` role. Admin accounts can only be provisioned via the trusted CLI script (`create-admin.js`) or promoted by an existing admin (`PATCH /admin/promote`).
- **Input Validation & Password Hashing:** Validates username (`3–20` alphanumeric/underscore chars) and password complexity (`8–64` chars with uppercase, lowercase, and digit) on both registration and login, hashing passwords with `bcryptjs` (12 salt rounds).
- **Hardened JWT Authentication & Logout Revocation:** Validates `JWT_SECRET` strength at startup, issues JWTs in `HttpOnly`, `SameSite=Strict` cookies, and invalidates tokens on logout using a SQLite `jti` blocklist.
- **Brute-Force & Error Protection:** Applies `express-rate-limit` on `/login` (`429 Too Many Requests` after 5 failed attempts) and returns safe error messages without leaking internal details.

## Installation & Setup
1. Clone the repository and install dependencies:
   ```bash
   git clone [https://github.com/dhanalakshmiwork68-byte/PRODIGY_Task_01.git](https://github.com/dhanalakshmiwork68-byte/PRODIGY_Task_01.git)
   cd PRODIGY_Task_01
   npm install