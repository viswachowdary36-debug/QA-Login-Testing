require("dotenv").config();

const path = require("node:path");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const session = require("express-session");

const USERNAME_PATTERN = /^[A-Za-z0-9._-]{3,32}$/;
const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_BYTES = 72;

function createApp(options = {}) {
    const sessionSecret = options.sessionSecret || process.env.SESSION_SECRET;
    if (!sessionSecret || Buffer.byteLength(sessionSecret) < 32) {
        throw new Error("Set SESSION_SECRET to a random value of at least 32 characters in .env.");
    }

    const db = options.db || new Database(path.join(__dirname, "users.sqlite"));
    db.pragma("journal_mode = WAL");
    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL
        )
    `);

    const app = express();
    app.locals.db = db;
    app.use(express.json({ limit: "10kb" }));
    app.use(session({
        name: "login.sid",
        secret: sessionSecret,
        resave: false,
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            sameSite: "lax",
            secure: process.env.NODE_ENV === "production",
            maxAge: 30 * 60 * 1000
        }
    }));

    const createAuthLimiter = () => rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 10,
        standardHeaders: "draft-8",
        legacyHeaders: false,
        message: { error: "Too many attempts. Please wait 15 minutes and try again." }
    });
    const registrationLimiter = createAuthLimiter();
    const loginLimiter = createAuthLimiter();

    app.get("/", (req, res) => {
        res.sendFile(path.join(__dirname, "index.html"));
    });

    app.get("/api/me", (req, res) => {
        if (!req.session.user) {
            return res.json({ authenticated: false });
        }
        res.json({ authenticated: true, username: req.session.user.username });
    });

    app.post("/api/register", registrationLimiter, async (req, res, next) => {
        const { username, password } = req.body || {};
        if (typeof username !== "string" || !USERNAME_PATTERN.test(username.trim())) {
            return res.status(400).json({
                error: "Username must be 3–32 characters: letters, numbers, dots, underscores, or hyphens."
            });
        }
        if (typeof password !== "string"
            || password.length < MIN_PASSWORD_LENGTH
            || Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) {
            return res.status(400).json({
                error: "Password must be at least 8 characters and no more than 72 bytes."
            });
        }

        try {
            const passwordHash = await bcrypt.hash(password, 12);
            db.prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)")
                .run(username.trim(), passwordHash);
            res.status(201).json({ message: "Account created." });
        } catch (error) {
            if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
                return res.status(409).json({ error: "That username is already in use." });
            }
            next(error);
        }
    });

    app.post("/api/login", loginLimiter, async (req, res, next) => {
        const { username, password } = req.body || {};
        if (typeof username !== "string" || typeof password !== "string") {
            return res.status(400).json({ error: "Enter a username and password." });
        }

        try {
            const user = db.prepare("SELECT id, username, password_hash FROM users WHERE username = ?")
                .get(username.trim());
            if (!user || !await bcrypt.compare(password, user.password_hash)) {
                return res.status(401).json({ error: "Invalid username or password." });
            }

            req.session.regenerate((error) => {
                if (error) {
                    return next(error);
                }
                req.session.user = { id: user.id, username: user.username };
                req.session.save((saveError) => {
                    if (saveError) {
                        return next(saveError);
                    }
                    res.json({ username: user.username });
                });
            });
        } catch (error) {
            next(error);
        }
    });

    app.post("/api/logout", (req, res, next) => {
        req.session.destroy((error) => {
            if (error) {
                return next(error);
            }
            res.clearCookie("login.sid", {
                httpOnly: true,
                sameSite: "lax",
                secure: process.env.NODE_ENV === "production"
            });
            res.json({ message: "Logged out." });
        });
    });

    app.use((error, req, res, next) => {
        console.error(error);
        if (res.headersSent) {
            return next(error);
        }
        res.status(500).json({ error: "An unexpected server error occurred." });
    });

    return app;
}

if (require.main === module) {
    const app = createApp();
    const port = Number(process.env.PORT) || 3000;
    app.listen(port, () => {
        console.log(`Login app running at http://localhost:${port}`);
    });
}

module.exports = { createApp };
