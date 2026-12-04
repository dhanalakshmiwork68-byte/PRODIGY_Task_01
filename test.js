require('dotenv').config();
const assert = require('assert');
const { execFileSync } = require('child_process');
const app = require('./server');

async function runSecurityTests() {
    const adminUser = process.env.ADMIN_USER;
    const adminPass = process.env.ADMIN_PASS;

    if (!adminUser || !adminPass) {
        throw new Error('ADMIN_USER and ADMIN_PASS must be configured in .env before running tests.');
    }

    // Provision trusted admin using environment variables
    execFileSync('node', ['create-admin.js'], { stdio: 'inherit' });

    const server = app.listen(0);
    const port = server.address().port;
    const baseUrl = `http://localhost:${port}`;
    const testUser = `user_${Date.now()}`;

    try {
        console.log('\nRunning security, validation & RBAC test suite...\n');

        // 1. Unauthenticated dashboard access -> 401
        let res = await fetch(`${baseUrl}/dashboard`);
        assert.strictEqual(res.status, 401);
        console.log('1. [PASS] Unauthenticated /dashboard blocked (401)');

        // 2. Weak registration credentials -> 400
        res = await fetch(`${baseUrl}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'ab', password: '123' })
        });
        assert.strictEqual(res.status, 400);
        console.log('2. [PASS] Invalid registration input rejected (400)');

        // 3. Invalid login format -> 400
        res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'bad user!', password: '123' })
        });
        assert.strictEqual(res.status, 400);
        console.log('3. [PASS] Invalid login input format rejected (400)');

        // 4. Privilege escalation blocked: role: "admin" in signup is ignored -> role stays "user"
        res = await fetch(`${baseUrl}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: testUser, password: 'Password123', role: 'admin' })
        });
        assert.strictEqual(res.status, 201);

        // 5. Duplicate username registration -> 409
        res = await fetch(`${baseUrl}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: testUser, password: 'Password123' })
        });
        assert.strictEqual(res.status, 409);
        console.log('4. [PASS] Duplicate username handled gracefully (409)');

        res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: testUser, password: 'Password123' })
        });
        assert.strictEqual(res.status, 200);
        const userCookie = res.headers.get('set-cookie').split(';')[0];
        const loginData = await res.json();
        assert.strictEqual(loginData.user.role, 'user');
        console.log('5. [PASS] Privilege escalation blocked: new account assigned "user" role');

        // 6. Standard user accessing /admin -> 403
        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 403);
        console.log('6. [PASS] Standard user blocked from /admin (403)');

        // 7. Environment-provisioned Admin accessing /admin -> 200
        res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: adminUser, password: adminPass })
        });
        assert.strictEqual(res.status, 200);
        const adminCookie = res.headers.get('set-cookie').split(';')[0];

        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: adminCookie }
        });
        assert.strictEqual(res.status, 200);
        console.log('7. [PASS] Environment-configured Admin granted access to /admin (200)');

        // 8. Logout invalidates JWT on server -> replaying cookie returns 401
        res = await fetch(`${baseUrl}/logout`, {
            method: 'POST',
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 200);

        res = await fetch(`${baseUrl}/dashboard`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 401);
        console.log('8. [PASS] Logout invalidated JWT (replayed cookie blocked with 401)');

        // 9. Login rate limiter blocks brute-force attempts -> 429
        let lastStatus = 0;
        for (let i = 0; i < 6; i++) {
            res = await fetch(`${baseUrl}/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: testUser, password: 'WrongPassword1' })
            });
            lastStatus = res.status;
        }
        assert.strictEqual(lastStatus, 429);
        console.log('9. [PASS] Login rate limiter active (429 after 5 failed attempts)');

        console.log('\nAll 9 security, validation & RBAC tests passed!');
    } finally {
        server.close();
    }
}

runSecurityTests().catch((err) => {
    console.error('\nTEST FAILED:', err.message);
    process.exit(1);
});
