# website-health-auditor

# Website Health Auditor (PHP 8.1+)

A zero-dependency PHP 8.1+ library that audits any public website for **SSL certificate expiration**, **Time To First Byte (TTFB) speed**, **HTTP status & compression**, **HTTP security headers**, and **essential on-page SEO meta tags**, returning a structured report with a 0–100 score and letter grade (`A`–`F`).

## Features
- **SSL / TLS Inspection:** Checks certificate validity, issuer, expiration date, and days remaining.
- **Performance & HTTP:** Measures TTFB (ms), total response time, HTTP status code, and Gzip/Brotli compression.
- **Security Headers Check:** Verifies `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **On-Page SEO Audit:** Extracts `<title>`, title length, meta description, `<h1>` count, and canonical URL.
- **Zero External Dependencies:** Uses only built-in PHP `cURL`, `OpenSSL`, and `DOM` extensions.

## Requirements
- PHP `>= 8.1`
- Extensions: `ext-curl`, `ext-openssl`, `ext-dom`

## Installation
```bash
composer require milanjankovi/website-health-auditor
```

## Quick Usage
```php
<?php
require_once 'vendor/autoload.php';

use Milanjankovi\WebsiteHealthAuditor\WebsiteHealthAuditor;

\$auditor = new WebsiteHealthAuditor(timeoutSeconds: 10);
report = auditor->audit('https://majstormilan.rs');

echo "Grade: {\(report['grade']} ({\)report['score']}/100)\n";
echo "SSL Days Remaining: {\$report['ssl']['days_remaining']}\n";
echo "TTFB: {\$report['http']['ttfb_ms']} ms\n";
```

## License
MIT License — Copyright (c) Milan Janković ([majstormilan.rs](https://majstormilan.rs)).
