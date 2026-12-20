<?php
declare(strict_types=1);

namespace Milanjankovi\WebsiteHealthAuditor;

use DOMDocument;
use InvalidArgumentException;
use RuntimeException;

/**
 * Audits any public URL for SSL certificate validity, response speed (TTFB),
 * HTTP security headers, compression, and essential on-page SEO tags.
 *
 * @package Milanjankovi\WebsiteHealthAuditor
 * @author  Milan Janković <https://majstormilan.rs>
 * @license MIT
 */
class WebsiteHealthAuditor
{
    private int $timeoutSeconds;
    private string $userAgent;

    /**
     * @param int    $timeoutSeconds Maximum request timeout in seconds.
     * @param string $userAgent      Custom User-Agent header for the audit probe.
     */
    public function __construct(
        int $timeoutSeconds = 12,
        string $userAgent = 'WebsiteHealthAuditor/1.0 (+https://majstormilan.rs)'
    ) {
        $this->timeoutSeconds = max(3, $timeoutSeconds);
        $this->userAgent = $userAgent;
    }

    /**
     * Runs a complete health, SSL, security, and SEO audit against the given URL.
     *
     * @param string $url Target website URL (with or without scheme).
     *
     * @return array<string, mixed> Structured audit report with overall score (0-100).
     * @throws InvalidArgumentException If the URL format is invalid.
     * @throws RuntimeException         If the target host cannot be reached.
     */
    public function audit(string $url): array
    {
        $normalizedUrl = $this->normalizeUrl($url);
        $parsed = parse_url($normalizedUrl);
        $host = $parsed['host'] ?? '';
        $scheme = strtolower($parsed['scheme'] ?? 'https');

        if ($host === '') {
            throw new InvalidArgumentException('Invalid target URL provided.');
        }

        $httpResult = $this->fetchHttp($normalizedUrl);
        $sslResult = $scheme === 'https'
            ? $this->inspectSsl($host, (int)($parsed['port'] ?? 443))
            : ['valid' => false, 'reason' => 'Site is not using HTTPS'];

        $securityHeaders = $this->evaluateSecurityHeaders($httpResult['headers']);
        $seoData = $this->parseSeoTags($httpResult['body']);

        $score = $this->calculateScore($httpResult, $sslResult, $securityHeaders, $seoData);

        return [
            'url'              => $normalizedUrl,
            'score'            => $score,
            'grade'            => $this->scoreToGrade($score),
            'http'             => [
                'status_code'    => $httpResult['status_code'],
                'ttfb_ms'        => $httpResult['ttfb_ms'],
                'total_time_ms'  => $httpResult['total_time_ms'],
                'content_type'   => $httpResult['headers']['content-type'] ?? null,
                'compression'    => $httpResult['headers']['content-encoding'] ?? 'none',
            ],
            'ssl'              => $sslResult,
            'security_headers' => $securityHeaders,
            'seo'              => $seoData,
        ];
    }

    /**
     * Ensures the URL has a valid scheme and structure.
     */
    private function normalizeUrl(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            throw new InvalidArgumentException('Target URL cannot be empty.');
        }

        if (!preg_match('#^https?://#i', $url)) {
            $url = 'https://' . $url;
        }

        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            throw new InvalidArgumentException('Malformed URL: ' . $url);
        }

        return $url;
    }

    /**
     * Executes an HTTP GET request via cURL and captures headers, timing, and HTML body.
     *
     * @return array<string, mixed>
     */
    private function fetchHttp(string $url): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL session.');
        }

        $rawHeaders = [];
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(6, $this->timeoutSeconds),
            CURLOPT_USERAGENT      => $this->userAgent,
            CURLOPT_ENCODING       => '',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$rawHeaders): int {
                $len = strlen($headerLine);
                $parts = explode(':', $headerLine, 2);
                if (count($parts) === 2) {
                    $name = strtolower(trim($parts[0]));
                    $rawHeaders[$name] = trim($parts[1]);
                }
                return $len;
            },
        ]);

        $body = curl_exec($ch);
        if ($body === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new RuntimeException('HTTP request failed: ' . $err);
        }

        $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $ttfbMs = (int)round((float)curl_getinfo($ch, CURLINFO_STARTTRANSFER_TIME) * 1000);
        $totalMs = (int)round((float)curl_getinfo($ch, CURLINFO_TOTAL_TIME) * 1000);
        curl_close($ch);

        return [
            'status_code'   => $statusCode,
            'ttfb_ms'       => $ttfbMs,
            'total_time_ms' => $totalMs,
            'headers'       => $rawHeaders,
            'body'          => (string)$body,
        ];
    }
    /**
     * Connects over TLS to read SSL certificate issuer and expiration date.
     *
     * @return array<string, mixed>
     */
    private function inspectSsl(string $host, int $port = 443): array
    {
        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer'       => false,
                'verify_peer_name'  => false,
                'SNI_enabled'       => true,
                'peer_name'         => $host,
            ],
        ]);

        $client = @stream_socket_client(
            "ssl://{$host}:{$port}",
            $errno,
            $errstr,
            min(6, $this->timeoutSeconds),
            STREAM_CLIENT_CONNECT,
            $context
        );

        if ($client === false) {
            return [
                'valid'  => false,
                'reason' => "TLS connection failed: {$errstr} ({$errno})",
            ];
        }

        $params = stream_context_get_params($client);
        fclose($client);

        $certResource = $params['options']['ssl']['peer_certificate'] ?? null;
        if ($certResource === null) {
            return ['valid' => false, 'reason' => 'No peer certificate returned.'];
        }

        $parsedCert = openssl_x509_parse($certResource);
        if (!is_array($parsedCert)) {
            return ['valid' => false, 'reason' => 'Unable to parse X.509 certificate.'];
        }

        $validTo = (int)($parsedCert['validTo_time_t'] ?? 0);
        $daysRemaining = (int)floor(($validTo - time()) / 86400);

        return [
            'valid'          => $daysRemaining > 0,
            'issuer'         => $parsedCert['issuer']['O'] ?? ($parsedCert['issuer']['CN'] ?? 'Unknown'),
            'subject'        => $parsedCert['subject']['CN'] ?? $host,
            'valid_until'    => gmdate('Y-m-d H:i:s', $validTo) . ' UTC',
            'days_remaining' => $daysRemaining,
        ];
    }

    /**
     * Checks presence of key HTTP security headers.
     *
     * @param array<string, string> $headers
     * @return array<string, bool>
     */
    private function evaluateSecurityHeaders(array $headers): array
    {
        return [
            'strict-transport-security' => isset($headers['strict-transport-security']),
            'content-security-policy'   => isset($headers['content-security-policy']),
            'x-frame-options'           => isset($headers['x-frame-options']),
            'x-content-type-options'    => isset($headers['x-content-type-options']),
            'referrer-policy'           => isset($headers['referrer-policy']),
        ];
    }

    /**
     * Extracts essential on-page SEO tags from HTML content.
     *
     * @return array<string, mixed>
     */
    private function parseSeoTags(string $html): array
    {
        if (trim($html) === '') {
            return ['title' => null, 'meta_description' => null, 'h1_count' => 0, 'canonical' => null];
        }

        $dom = new DOMDocument();
        libxml_use_internal_errors(true);
        $dom->loadHTML('<?xml encoding="UTF-8">' . $html);
        libxml_clear_errors();

        $titles = $dom->getElementsByTagName('title');
        $title = $titles->length > 0 ? trim((string)$titles->item(0)?->textContent) : null;

        $metaDescription = null;
        foreach ($dom->getElementsByTagName('meta') as $meta) {
            if (strtolower($meta->getAttribute('name')) === 'description') {
                $metaDescription = trim($meta->getAttribute('content'));
                break;
            }
        }

        $canonical = null;
        foreach ($dom->getElementsByTagName('link') as $link) {
            if (strtolower($link->getAttribute('rel')) === 'canonical') {
                $canonical = trim($link->getAttribute('href'));
                break;
            }
        }

        return [
            'title'            => $title !== '' ? $title : null,
            'title_length'     => mb_strlen((string)$title, 'UTF-8'),
            'meta_description' => $metaDescription !== '' ? $metaDescription : null,
            'h1_count'         => $dom->getElementsByTagName('h1')->length,
            'canonical'        => $canonical !== '' ? $canonical : null,
        ];
    }

    /**
     * Computes an overall 0-100 health score.
     *
     * @param array<string, mixed> $http
     * @param array<string, mixed> $ssl
     * @param array<string, bool>  $secHeaders
     * @param array<string, mixed> $seo
     */
    private function calculateScore(array $http, array $ssl, array $secHeaders, array $seo): int
    {
        $score = 0;

        if (($http['status_code'] ?? 0) === 200) {
            $score += 25;
        }
        if (($http['ttfb_ms'] ?? 9999) <= 600) {
            $score += 15;
        } elseif (($http['ttfb_ms'] ?? 9999) <= 1200) {
            $score += 8;
        }

        if (!empty($ssl['valid'])) {
            $score += ($ssl['days_remaining'] ?? 0) > 14 ? 20 : 10;
        }

        foreach ($secHeaders as $present) {
            if ($present) {
                $score += 4;
            }
        }

        if (!empty($seo['title'])) {
            $score += 8;
        }
        if (!empty($seo['meta_description'])) {
            $score += 7;
        }
        if (($seo['h1_count'] ?? 0) === 1) {
            $score += 5;
        }

        return min(100, $score);
    }

    private function scoreToGrade(int $score): string
    {
        return match (true) {
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 60 => 'D',
            default      => 'F',
        };
    }
}
