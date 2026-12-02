const express = require("express");
const rateLimit = require("express-rate-limit");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const wafMiddleware = require("./waf");

const app = express();

const PORT = 3000;

// --------------------------------
// REQUEST BODY PARSING
// --------------------------------

app.use(express.json({
    limit: "10kb"
}));

app.use(express.urlencoded({
    extended: true,
    limit: "10kb"
}));

// --------------------------------
// COOKIE PARSER
// --------------------------------

app.use(cookieParser());

// --------------------------------
// BASIC SECURITY
// --------------------------------

app.disable("x-powered-by");

// --------------------------------
// RATE LIMITING
// --------------------------------

const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 100,

    message: {
        status: "blocked",
        message: "Too many requests. Please try again later."
    }
});

app.use(limiter);

// --------------------------------
// WAF SECURITY LAYER
// --------------------------------

app.use(wafMiddleware);
// --------------------------------
// DASHBOARD
// --------------------------------

app.use(express.static(path.join(__dirname, "public")));

app.get("/api/dashboard", (req, res) => {

    const logFile = path.join(
        __dirname,
        "logs",
        "security.log"
    );

    let logs = [];

    if (fs.existsSync(logFile)) {

        const content =
            fs.readFileSync(logFile, "utf8");

        logs = content
            .split("\n")
            .filter(line => line.trim() !== "")
            .map(line => {
                try {
                    return JSON.parse(line);
                } catch {
                    return null;
                }
            })
            .filter(log => log !== null);
    }

    const total = logs.length;

    const allowed =
        logs.filter(log =>
            log.type === "ALLOWED"
        ).length;

    const blocked =
        logs.filter(log =>
            log.type === "BLOCKED"
        ).length;

    const xss =
        logs.filter(log =>
            log.reason &&
            log.reason.includes("XSS")
        ).length;

    const sql =
        logs.filter(log =>
            log.reason &&
            log.reason.includes("SQL Injection")
        ).length;

    const csrf =
        logs.filter(log =>
            log.reason &&
            log.reason.includes("CSRF")
        ).length;

    res.json({
        total,
        allowed,
        blocked,
        xss,
        sql,
        csrf,
        logs: logs.slice(-20).reverse()
    });

});

// --------------------------------
// CSRF TOKEN
// --------------------------------

app.get("/api/csrf-token", (req, res) => {

    const token = crypto.randomBytes(32).toString("hex");

    res.cookie("csrfToken", token, {
        httpOnly: false,
        sameSite: "strict"
    });

    res.json({
        status: "success",
        message: "CSRF token generated",
        csrfToken: token
    });
});

// --------------------------------
// CSRF PROTECTED TEST API
// --------------------------------

app.post("/api/secure-action", (req, res) => {

    const cookieToken = req.cookies.csrfToken;
    const headerToken = req.headers["x-csrf-token"];

    if (
        !cookieToken ||
        !headerToken ||
        cookieToken !== headerToken
    ) {

        return res.status(403).json({
            status: "blocked",
            message: "Request blocked by WAF",
            reason: "Invalid or missing CSRF token"
        });
    }

    res.json({
        status: "success",
        message: "CSRF protected request accepted"
    });
});

// --------------------------------
// HOME PAGE
// --------------------------------

app.get("/", (req, res) => {

    res.send(`
        <!DOCTYPE html>

        <html>

        <head>
            <title>Web Application Firewall</title>
        </head>

        <body>

            <h1>Web Application Firewall</h1>

            <p>
                The WAF is running successfully.
            </p>

            <h2>Security Features</h2>

            <ul>
                <li>SQL Injection Detection</li>
                <li>XSS Detection</li>
                <li>IP Filtering</li>
                <li>Rate Limiting</li>
                <li>CSRF Protection</li>
                <li>Security Logging</li>
            </ul>

        </body>

        </html>
    `);

});

// --------------------------------
// STATUS API
// --------------------------------

app.get("/api/status", (req, res) => {

    res.json({

        status: "success",

        message:
            "Request passed through the WAF",

        time:
            new Date().toISOString()

    });

});

// --------------------------------
// TEST API
// --------------------------------

app.get("/api/test", (req, res) => {

    res.json({

        status: "success",

        message:
            "Protected API is working"

    });

});

// --------------------------------
// 404 HANDLER
// --------------------------------

app.use((req, res) => {

    res.status(404).json({

        status: "error",

        message: "Page not found"

    });

});

// --------------------------------
// START SERVER
// --------------------------------

app.listen(PORT, () => {

    console.log("----------------------------------");

    console.log(
        "Web Application Firewall Started"
    );

    console.log("----------------------------------");

    console.log(
        `Server: http://localhost:${PORT}`
    );

});