# 🔐 Web Application Firewall (WAF)

A basic Web Application Firewall developed using **Node.js and Express.js** to monitor incoming HTTP requests, detect suspicious activity, and block potentially malicious requests using predefined security rules.

## 📌 Project Overview

A Web Application Firewall (WAF) acts as an additional security layer between clients and web applications. It examines incoming requests and applies security rules to identify suspicious traffic.

This project demonstrates a rule-based WAF that detects common SQL Injection and Cross-Site Scripting (XSS) patterns, verifies CSRF tokens, applies IP filtering and rate limiting, and maintains security logs.

## 🎯 Objectives

- Develop a basic Web Application Firewall.
- Monitor incoming HTTP requests.
- Detect common SQL Injection patterns.
- Detect common XSS patterns.
- Implement CSRF token verification.
- Demonstrate IP blacklisting.
- Apply request rate limiting.
- Maintain logs of allowed and blocked requests.

## ✨ Features

| Feature | Description |
|---|---|
| SQL Injection Detection | Identifies selected suspicious SQL patterns |
| XSS Detection | Identifies selected script-related patterns |
| CSRF Protection | Verifies tokens on state-changing requests |
| IP Blacklisting | Blocks configured blacklisted IP addresses |
| Rate Limiting | Limits excessive requests |
| Traffic Monitoring | Processes incoming HTTP requests |
| Security Logging | Records allowed and blocked requests |
| Web Dashboard | Provides a simple interface for testing |

**Note:** IP whitelisting is a planned enhancement and is not yet enforced in the current implementation.

## 🛠️ Technologies Used

- Node.js
- Express.js
- JavaScript
- HTML5
- CSS3
- dotenv
- express-rate-limit

## 📂 Project Structure

```text
WAF-Minor-Project/
│
├── public/
│   ├── index.html
│   ├── dashboard.html
│   └── style.css
│
├── logs/
│   └── security.log
│
├── screenshots/
│
├── server.js
├── waf.js
├── package.json
├── package-lock.json
├── .env
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### 1. Install Node.js

Download and install Node.js from:

https://nodejs.org/

Verify the installation:

```bash
node --version
npm --version
```

### 2. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Navigate to the project folder:

```bash
cd WAF-Minor-Project
```

### 3. Install dependencies

```bash
npm install
```

### 4. Configure environment variables

Create a `.env` file in the root directory:

```env
PORT=3000
CSRF_TOKEN=your-demo-csrf-token
NODE_ENV=development
```

Use the same CSRF token in the dashboard's test request, or update the dashboard to retrieve it securely.

### 5. Start the application

```bash
node server.js
```

The server will run at:

http://localhost:3000

## 🧪 Testing

Open the application in your browser:

http://localhost:3000

### Test 1: Normal Request

```text
http://localhost:3000/api/status
```

Expected result: Request allowed.

### Test 2: XSS Detection

```text
http://localhost:3000/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E
```

Expected result: Suspicious request blocked.

### Test 3: SQL Injection Detection

```text
http://localhost:3000/?id=1%20UNION%20SELECT%20username%20FROM%20users
```

Expected result: Suspicious request blocked.

### Test 4: CSRF Protection

Send a POST request to:

```text
http://localhost:3000/api/test
```

A missing or invalid CSRF token should result in a blocked request.

### Test 5: IP Blacklisting

Use the development-only `X-Demo-IP` header with the configured test IP:

```text
192.0.2.10
```

Expected result: Request blocked.

## 📊 Security Logging

The application records allowed and blocked requests in:

```text
logs/security.log
```

The log contains information such as:

- Timestamp
- Request method
- Request URL
- Client IP
- Security status
- Blocking reason

## 🏗️ Working Principle

1. A client sends an HTTP request.
2. The request passes through the rate limiter.
3. The WAF middleware examines the request.
4. Security rules check for suspicious patterns and blocked IP addresses.
5. CSRF verification is performed for state-changing requests.
6. Suspicious requests are blocked and logged.
7. Requests that pass the checks are forwarded to the application.

## ⚠️ Limitations

- Detection uses predefined patterns and is not capable of identifying every attack.
- Pattern matching may produce false positives.
- The current CSRF token is a demonstration mechanism, not production-ready CSRF protection.
- IP whitelisting is not yet implemented.
- Basic rate limiting does not provide complete protection against distributed denial-of-service attacks.
- The project is an educational prototype, not a production-grade WAF.

## 🚀 Future Enhancements

- Implement IP whitelisting.
- Add an advanced security monitoring dashboard.
- Introduce database-based security logs.
- Add real-time alerts.
- Improve attack detection using machine learning.
- Implement secure authentication for administrators.
- Add production-ready HTTPS and CSRF protection.

## 🎓 Project Information

**Project Title:** Web Application Firewall (WAF)

**Project Type:** Minor Internship Project

**Organization:** Internzvalley

**Backend:** Node.js and Express.js

**Frontend:** HTML, CSS and JavaScript

## 👩‍💻 Author

**Yashaswini**

Engineering Student

## 📜 Disclaimer

This project is developed for educational and learning purposes. All security testing should be performed only on systems owned by the developer or where explicit authorization has been provided.

## ⭐ Acknowledgement

Developed as part of the Internzvalley internship program to gain practical knowledge of web application security and firewall mechanisms.