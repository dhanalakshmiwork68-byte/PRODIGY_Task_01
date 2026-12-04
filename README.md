# Secure User Authentication System (PRODIGY_FS_01)

A full-stack user authentication and role-based access control (RBAC) system built with Node.js, Express, SQLite, and vanilla HTML/CSS/JavaScript.

## Features
- **Strict Role Assignment:** Public registration always assigns the default `user` role. Administrator accounts are never hardcoded and can only be provisioned via `create-admin.js` using environment variables or promoted by an existing admin (`PATCH /admin/promote`).
- **Input Validation & Password Hashing:** Validates username (3-20 alphanumeric/underscore characters) and password strength (8-64 characters with uppercase, lowercase, and a number) on both registration and login, hashing passwords with `bcryptjs` (12 salt rounds).
- **Hardened JWT Sessions & Logout Revocation:** Validates `JWT_SECRET` length at startup, delivers JWTs via `HttpOnly`, `SameSite=Strict` cookies, and invalidates tokens on logout using a SQLite `jti` blocklist.
- **Rate Limiting & Safe Error Handling:** Blocks repeated failed login attempts via `express-rate-limit` (`429 Too Many Requests`) and returns structured error responses without leaking internal details.

## Installation
1. Clone the repository and install dependencies:
   ```bash
   git clone [https://github.com/](https://github.com/)dhanalakshmiwork68-byte/PRODIGY_Task_01.git
   cd PRODIGY_Task_01
   npm install
   ```

## Environment Variable Setup
Create a `.env` file in the root directory (see `.env.example`):
```env
JWT_SECRET=replace_with_a_strong_random_secret_at_least_32_characters
JWT_EXPIRES_IN=1h
ADMIN_USER=your_admin_username
ADMIN_PASS=YourStrongAdminPassword1
```
- `JWT_SECRET` must be at least **32 characters** long or the server will refuse to start.
- `ADMIN_USER` and `ADMIN_PASS` are used exclusively by `create-admin.js` to provision a trusted administrator account.

## Running the Application
1. Provision the administrator account from `.env`:
   ```bash
   node create-admin.js
   ```
2. Start the server:
   ```bash
   npm start
   ```
3. Open `http://localhost:3000` in your browser.

## Testing
### Automated Security & RBAC Suite
Run `npm test` to execute `node test.js` and verify all 9 security, validation, rate-limiting, logout revocation, and RBAC checks.

### Manual Testing
1. Register a standard account in the browser UI and click **Test /admin Route** on the dashboard to confirm `403 Forbidden`.
2. Sign out, then sign in with the `ADMIN_USER` and `ADMIN_PASS` configured in your `.env` file to verify `/admin` access (`200`) and promote standard users.

## Screenshots
- **Authentication Screen (`http://localhost:3000`):** Split-screen sign-in and registration interface with live password strength feedback, inline field validation, and loading states.
- **Protected Dashboard (`GET /dashboard`):** Displays active `HttpOnly` session metadata (`jti` session ID, role claim, and expiration), `/admin` RBAC verification, and admin user-promotion controls.
