const fs = require("fs");
const path = require("path");

// --------------------------------
// LOGGING
// --------------------------------

const logDirectory = path.join(__dirname, "logs");

if (!fs.existsSync(logDirectory)) {
    fs.mkdirSync(logDirectory, { recursive: true });
}

const logFile = path.join(logDirectory, "security.log");

// --------------------------------
// IP WHITELIST
// --------------------------------

const whitelist = [
    "127.0.0.1",
    "::1",
    "::ffff:127.0.0.1"
];

// --------------------------------
// IP BLACKLIST
// --------------------------------

const blacklist = [
    "192.0.2.10",
    "203.0.113.10"
];

// --------------------------------
// WHITELIST MODE
// --------------------------------

// false = normal WAF mode
// true = only whitelisted IPs are allowed

const whitelistMode = false;

// --------------------------------
// SQL INJECTION PATTERNS
// --------------------------------

const sqlInjectionPatterns = [
    /union\s+select/i,
    /select\s+.+\s+from/i,
    /insert\s+into/i,
    /drop\s+table/i,
    /delete\s+from/i,
    /(\bor\b|\band\b)\s+[\w'"]+\s*=\s*[\w'"]/i,
    /--/i
];

// --------------------------------
// XSS PATTERNS
// --------------------------------

const xssPatterns = [
    /<script[\s\S]*?>[\s\S]*?<\/script>/i,
    /javascript:/i,
    /onerror\s*=/i,
    /onload\s*=/i,
    /<iframe/i
];

// --------------------------------
// WRITE SECURITY LOG
// --------------------------------

function writeLog(type, req, reason, clientIp) {

    const logEntry = {
        time: new Date().toISOString(),
        type: type,
        method: req.method,
        url: req.originalUrl,
        ip: clientIp,
        reason: reason
    };

    fs.appendFileSync(
        logFile,
        JSON.stringify(logEntry) + "\n"
    );
}

// --------------------------------
// GET REQUEST DATA
// --------------------------------

function getRequestData(req) {

    return JSON.stringify({
        url: req.originalUrl,
        query: req.query,
        body: req.body,
        userAgent: req.headers["user-agent"]
    });
}

// --------------------------------
// CHECK PATTERNS
// --------------------------------

function containsPattern(value, patterns) {

    if (!value) {
        return false;
    }

    return patterns.some(pattern =>
        pattern.test(String(value))
    );
}

// --------------------------------
// WAF MIDDLEWARE
// --------------------------------

function wafMiddleware(req, res, next) {

    // For local demonstration only:
    // X-Demo-IP allows us to simulate different IP addresses.
    // Do not use this mechanism in a production WAF.

    let clientIp = req.ip;

    if (
        process.env.NODE_ENV === "development" &&
        req.headers["x-demo-ip"]
    ) {
        clientIp = req.headers["x-demo-ip"];
    }

    // --------------------------------
    // 1. BLACKLIST CHECK
    // --------------------------------

    if (blacklist.includes(clientIp)) {

        writeLog(
            "BLOCKED",
            req,
            "IP address is blacklisted",
            clientIp
        );

        return res.status(403).json({
            status: "blocked",
            message: "Request blocked by WAF",
            reason: "IP address is blacklisted"
        });
    }

    // --------------------------------
    // 2. WHITELIST CHECK
    // --------------------------------

    if (
        whitelistMode &&
        !whitelist.includes(clientIp)
    ) {

        writeLog(
            "BLOCKED",
            req,
            "IP address is not whitelisted",
            clientIp
        );

        return res.status(403).json({
            status: "blocked",
            message: "Request blocked by WAF",
            reason: "IP address is not whitelisted"
        });
    }

    // --------------------------------
    // 3. XSS DETECTION
    // --------------------------------

    const requestData = getRequestData(req);

    if (containsPattern(requestData, xssPatterns)) {

        writeLog(
            "BLOCKED",
            req,
            "Possible XSS attack detected",
            clientIp
        );

        return res.status(403).json({
            status: "blocked",
            message: "Request blocked by WAF",
            reason: "Possible XSS attack detected"
        });
    }

    // --------------------------------
    // 4. SQL INJECTION DETECTION
    // --------------------------------

    if (containsPattern(requestData, sqlInjectionPatterns)) {

        writeLog(
            "BLOCKED",
            req,
            "Possible SQL Injection detected",
            clientIp
        );

        return res.status(403).json({
            status: "blocked",
            message: "Request blocked by WAF",
            reason: "Possible SQL Injection detected"
        });
    }

    // --------------------------------
    // 5. ALLOW REQUEST
    // --------------------------------

    writeLog(
        "ALLOWED",
        req,
        "Request passed WAF rules",
        clientIp
    );

    next();
}

module.exports = wafMiddleware;