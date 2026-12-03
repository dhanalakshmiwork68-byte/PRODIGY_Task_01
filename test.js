const assert = require('assert');
const app = require('./server');

async function runSecurityTests() {
    const server = app.listen(0);
    const port = server.address().port;
    const baseUrl = `http://localhost:${port}`;
    const testUser = `user_${Date.now()}`;

    try {
        console.log('Running security & RBAC test suite...\n');

        // 1. Unauthenticated dashboard access must return 401
        let res = await fetch(`${baseUrl}/dashboard`);
        assert.strictEqual(res.status, 401, 'Expected 401 for unauthenticated /dashboard');
        console.log('1. [PASS] Unauthenticated /dashboard blocked (401)');

        // 2. Weak password / invalid username must return 400
        res = await fetch(`${baseUrl}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'ab', password: '123' })
        });
        assert.strictEqual(res.status, 400, 'Expected 400 for weak credentials');
        console.log('2. [PASS] Weak credentials rejected by input validator (400)');

        // 3. Privilege escalation test: passing role: "admin" during registration must be ignored
        res = await fetch(`${baseUrl}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: testUser, password: 'Password123', role: 'admin' })
        });
        assert.strictEqual(res.status, 201, 'Expected 201 on valid registration');

        res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: testUser, password: 'Password123' })
        });
        assert.strictEqual(res.status, 200, 'Expected 200 on valid login');
        const userCookie = res.headers.get('set-cookie').split(';')[0];
        const loginData = await res.json();
        assert.strictEqual(loginData.user.role, 'user', 'Role must be forced to "user"');
        console.log('3. [PASS] Privilege escalation blocked: user registered strictly as "user"');

        // 4. Standard user accessing /admin must return 403
        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 403, 'Expected 403 when standard user accesses /admin');
        console.log('4. [PASS] Standard user blocked from /admin (403)');

        // 5. Seeded Admin accessing /admin must return 200
        res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: process.env.ADMIN_USER || 'admin',
                password: process.env.ADMIN_PASS || 'Admin@1234'
            })
        });
        const adminCookie = res.headers.get('set-cookie').split(';')[0];
        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: adminCookie }
        });
        assert.strictEqual(res.status, 200, 'Expected 200 when admin accesses /admin');
        console.log('5. [PASS] Seeded Admin granted access to /admin (200)');

        // 6. Logout must invalidate JWT on server so replaying the cookie fails with 401
        res = await fetch(`${baseUrl}/logout`, {
            method: 'POST',
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 200, 'Expected 200 on logout');

        res = await fetch(`${baseUrl}/dashboard`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 401, 'Expected 401 when replaying revoked token after logout');
        console.log('6. [PASS] Server-side logout revoked JWT (replayed cookie blocked with 401)');

        // 7. Rate limiter must block excessive failed login attempts with 429
        let lastStatus = 0;
        for (let i = 0; i < 6; i++) {
            res = await fetch(`${baseUrl}/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: testUser, password: 'WrongPassword1' })
            });
            lastStatus = res.status;
        }
        assert.strictEqual(lastStatus, 429, 'Expected 429 Too Many Requests after repeated failures');
        console.log('7. [PASS] Login rate limiter active (429 after 5 failed attempts)');

        console.log('\nAll 7 security & RBAC tests passed!');
    } finally {
        server.close();
    }
}

runSecurityTests().catch((err) => {
    console.error('\nTEST FAILED:', err.message);
    process.exit(1);
});