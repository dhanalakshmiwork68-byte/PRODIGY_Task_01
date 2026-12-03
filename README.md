cat << 'EOF' > README.md
# Secure User Authentication (PRODIGY_Task_01)

A hardened full-stack authentication system built with Node.js, Express, SQLite, and vanilla HTML/CSS/JS.

## Features
- **Secure Registration & Validation:** Validates username/password rules, hashes passwords with `bcryptjs` (12 rounds), and strictly assigns the `user` role to prevent privilege escalation.
- **HttpOnly JWT Sessions & Logout Revocation:** Issues JWTs in `HttpOnly`, `SameSite=Strict` cookies and revokes token IDs (`jti`) in SQLite on logout.
- **RBAC & Rate Limiting:** Protects `/dashboard` and `/admin` routes, limits failed logins with `express-rate-limit`, and includes an automated security test suite (`node test.js`).

EOF
