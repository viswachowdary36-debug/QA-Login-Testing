const assert = require("node:assert/strict");
const { after, before, test } = require("node:test");
const Database = require("better-sqlite3");
const { createApp } = require("./server");

const db = new Database(":memory:");
const app = createApp({
    db,
    sessionSecret: "test-secret-that-is-long-enough-for-tests"
});
let server;
let baseUrl;
let sessionCookie;

before(async () => {
    await new Promise((resolve) => {
        server = app.listen(0, "127.0.0.1", resolve);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    });
    db.close();
});

async function postJson(path, body, cookie) {
    const headers = { "Content-Type": "application/json" };
    if (cookie) {
        headers.Cookie = cookie;
    }
    return fetch(`${baseUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body)
    });
}

test("registers an account, rejects invalid credentials, logs in, and logs out", async () => {
    const registration = await postJson("/api/register", {
        username: "test_user",
        password: "correct-horse"
    });
    assert.equal(registration.status, 201);

    const invalidRegistration = await postJson("/api/register", {
        username: "x",
        password: "short"
    });
    assert.equal(invalidRegistration.status, 400);

    const wrongPassword = await postJson("/api/login", {
        username: "test_user",
        password: "wrong-password"
    });
    assert.equal(wrongPassword.status, 401);

    const login = await postJson("/api/login", {
        username: "TEST_USER",
        password: "correct-horse"
    });
    assert.equal(login.status, 200);
    sessionCookie = login.headers.get("set-cookie").split(";")[0];

    const authenticated = await fetch(`${baseUrl}/api/me`, {
        headers: { Cookie: sessionCookie }
    });
    assert.deepEqual(await authenticated.json(), {
        authenticated: true,
        username: "test_user"
    });

    const logout = await postJson("/api/logout", {}, sessionCookie);
    assert.equal(logout.status, 200);

    const unauthenticated = await fetch(`${baseUrl}/api/me`, {
        headers: { Cookie: sessionCookie }
    });
    assert.deepEqual(await unauthenticated.json(), { authenticated: false });

    for (let attempt = 0; attempt < 8; attempt += 1) {
        const rejectedLogin = await postJson("/api/login", {
            username: "test_user",
            password: "wrong-password"
        });
        assert.equal(rejectedLogin.status, 401);
    }

    const rateLimitedLogin = await postJson("/api/login", {
        username: "test_user",
        password: "wrong-password"
    });
    assert.equal(rateLimitedLogin.status, 429);

    const registrationAfterLoginLimit = await postJson("/api/register", {
        username: "second_user",
        password: "another-valid-password"
    });
    assert.equal(registrationAfterLoginLimit.status, 201);
});
