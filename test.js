require("dotenv").config();
const assert = require("assert");
const { execFileSync } = require("child_process");
const app = require("./server");

const CSRF_HEADERS = {
    "Content-Type": "application/json",
    "X-Requested-With": "XMLHttpRequest"
};

async function runSecurityTests() {
    const adminUser = process.env.ADMIN_USER;
    const adminPass = process.env.ADMIN_PASS;

    if (!adminUser || !adminPass) {
        throw new Error("ADMIN_USER and ADMIN_PASS must be configured in .env before running tests.");
    }

    await app.ready;
    execFileSync("node", ["create-admin.js"], { stdio: "inherit" });

    const server = app.listen(0);
    const port = server.address().port;
    const baseUrl = `http://localhost:${port}`;
    const testUser = `user_${Date.now()}`;

    try {
        console.log("\nRunning security, validation, CSRF & RBAC test suite...\n");

        // 1. Unauthenticated dashboard access -> 401
        let res = await fetch(`${baseUrl}/dashboard`);
        assert.strictEqual(res.status, 401);
        console.log("1. [PASS] Unauthenticated /dashboard blocked (401)");

        // 2. CSRF protection blocks headerless and cross-origin mutations -> 403
        res = await fetch(`${baseUrl}/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: testUser, password: "Password123" })
        });
        assert.strictEqual(res.status, 403);

        res = await fetch(`${baseUrl}/login`, {
            method: "POST",
            headers: { ...CSRF_HEADERS, Origin: "https://evil.example.com" },
            body: JSON.stringify({ username: testUser, password: "Password123" })
        });
        assert.strictEqual(res.status, 403);
        console.log("2. [PASS] CSRF protection blocks headerless and cross-origin mutations (403)");

        // 3. Weak registration credentials -> 400
        res = await fetch(`${baseUrl}/register`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: "ab", password: "123" })
        });
        assert.strictEqual(res.status, 400);
        console.log("3. [PASS] Invalid registration input rejected (400)");

        // 4. Invalid login format -> 400
        res = await fetch(`${baseUrl}/login`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: "bad user!", password: "123" })
        });
        assert.strictEqual(res.status, 400);
        console.log("4. [PASS] Invalid login input format rejected (400)");

        // 5. Privilege escalation blocked & duplicate username -> 409
        res = await fetch(`${baseUrl}/register`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: testUser, password: "Password123", role: "admin" })
        });
        assert.strictEqual(res.status, 201);

        res = await fetch(`${baseUrl}/register`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: testUser, password: "Password123" })
        });
        assert.strictEqual(res.status, 409);
        console.log("5. [PASS] Duplicate username handled gracefully (409)");

        // 6. Login verifies default user role + HttpOnly, SameSite=Strict & aligned Max-Age
        res = await fetch(`${baseUrl}/login`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: testUser, password: "Password123" })
        });
        assert.strictEqual(res.status, 200);
        const setCookieHeader = res.headers.get("set-cookie");
        assert.ok(setCookieHeader.includes("HttpOnly"));
        assert.ok(setCookieHeader.includes("SameSite=Strict"));
        assert.ok(setCookieHeader.includes("Max-Age=3600"));

        const userCookie = setCookieHeader.split(";")[0];
        const loginData = await res.json();
        assert.strictEqual(loginData.user.role, "user");
        console.log("6. [PASS] Privilege escalation blocked & HttpOnly/SameSite/Max-Age verified");

        // 7. Standard user accessing /admin -> 403
        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 403);
        console.log("7. [PASS] Standard user blocked from /admin (403)");

        // 8. Environment-provisioned Admin accessing /admin -> 200
        res = await fetch(`${baseUrl}/login`, {
            method: "POST",
            headers: CSRF_HEADERS,
            body: JSON.stringify({ username: adminUser, password: adminPass })
        });
        assert.strictEqual(res.status, 200);
        const adminCookie = res.headers.get("set-cookie").split(";")[0];

        res = await fetch(`${baseUrl}/admin`, {
            headers: { Cookie: adminCookie }
        });
        assert.strictEqual(res.status, 200);
        console.log("8. [PASS] Environment-configured Admin granted access to /admin (200)");

        // 9. Logout clears cookie and revokes JWT -> replaying cookie returns 401
        res = await fetch(`${baseUrl}/logout`, {
            method: "POST",
            headers: { Cookie: userCookie, "X-Requested-With": "XMLHttpRequest" }
        });
        assert.strictEqual(res.status, 200);

        res = await fetch(`${baseUrl}/dashboard`, {
            headers: { Cookie: userCookie }
        });
        assert.strictEqual(res.status, 401);
        console.log("9. [PASS] Logout cleared cookie & revoked JWT (replayed cookie blocked with 401)");

        // 10. Login rate limiter blocks brute-force attempts -> 429
        let lastStatus = 0;
        for (let i = 0; i < 6; i++) {
            res = await fetch(`${baseUrl}/login`, {
                method: "POST",
                headers: CSRF_HEADERS,
                body: JSON.stringify({ username: testUser, password: "WrongPassword1" })
            });
            lastStatus = res.status;
        }
        assert.strictEqual(lastStatus, 429);
        console.log("10. [PASS] Login rate limiter active (429 after 5 failed attempts)");

        console.log("\nAll 10 security, validation, CSRF & RBAC tests passed!");
    } finally {
        server.close();
    }
}

runSecurityTests().catch((err) => {
    console.error("\nTEST FAILED:", err.message);
    process.exit(1);
});
