<?php
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC

declare(strict_types=1);

namespace PubSign;

final class PubSign
{
    public const VERSION = '1.1.0';

    private static function normalizeDomain(string $domain): string
    {
        return rtrim(strtolower(trim($domain)), '.');
    }

    private static function base64UrlDecode(string $b64url): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]+$/', $b64url)) {
            return null;
        }
        $pad = (4 - (strlen($b64url) % 4)) % 4;
        $raw = base64_decode(strtr($b64url, '-_', '+/') . str_repeat('=', $pad), true);
        return $raw === false ? null : $raw;
    }

    /** @return array{ok:bool, error?:string, version?:string, alg?:string, k?:string, pubkey?:string, jwks?:string} */
    public static function parseDnsRecord(string $txt, string $domain = '', ?string $dnsCname = null): array
    {
        if ($dnsCname !== null && trim($dnsCname) !== '') {
            return ['ok' => false, 'error' => 'origin_mismatch: CNAME delegation forbidden on _pubsign'];
        }
        if (preg_match('/[^\x20-\x7E]/', $txt)) {
            return ['ok' => false, 'error' => 'invalid_dns_record: TXT record contains non-ASCII or control characters'];
        }
        if (strlen($txt) > 254) {
            return ['ok' => false, 'error' => 'invalid_dns_record: TXT record exceeds 254 octets'];
        }
        $parts = [];
        foreach (explode(';', $txt) as $seg) {
            $seg = trim($seg);
            if ($seg === '') {
                continue;
            }
            $eq = strpos($seg, '=');
            if ($eq === false) {
                return ['ok' => false, 'error' => 'invalid_dns_record: malformed tag'];
            }
            $tagKey = trim(substr($seg, 0, $eq));
            if (array_key_exists($tagKey, $parts)) {
                return ['ok' => false, 'error' => 'invalid_dns_record: duplicate tag ' . $tagKey];
            }
            $parts[$tagKey] = trim(substr($seg, $eq + 1));
        }
        if (($parts['v'] ?? '') !== 'pubsign1') {
            return ['ok' => false, 'error' => 'invalid_dns_record: version must be pubsign1'];
        }
        $alg = $parts['alg'] ?? '';
        if ($alg !== 'ed25519' && $alg !== 'ml-dsa-65') {
            return ['ok' => false, 'error' => 'invalid_dns_record: unsupported alg'];
        }
        $k = $parts['k'] ?? '';
        $kh = $parts['kh'] ?? '';
        $rawKey = '';
        if ($k !== '') {
            $decoded = self::base64UrlDecode($k);
            if ($decoded === null || strlen($decoded) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $decoded === str_repeat("\0", 32)) {
                return ['ok' => false, 'error' => 'invalid_dns_record: k must be non-zero 32-byte base64url Ed25519 key'];
            }
            $rawKey = $decoded;
        }
        if ($kh !== '') {
            $decodedKh = self::base64UrlDecode($kh);
            if ($decodedKh === null || strlen($decodedKh) !== 32 || strlen($kh) !== 43) {
                return ['ok' => false, 'error' => 'invalid_dns_record: kh must be 43-char base64url SHA-256 thumbprint'];
            }
        }
        if ($alg === 'ed25519' && $k === '' && $kh === '') {
            return ['ok' => false, 'error' => 'invalid_dns_record: missing k or kh for ed25519'];
        }
        $jwks = $parts['jwks'] ?? '';
        $u = parse_url($jwks);
        if (!is_array($u) || ($u['scheme'] ?? '') !== 'https' || ($u['path'] ?? '') !== '/.well-known/pubsign') {
            return ['ok' => false, 'error' => 'origin_mismatch: jwks must be https://<domain>/.well-known/pubsign'];
        }
        $wantDom = self::normalizeDomain($domain);
        $gotHost = self::normalizeDomain((string)($u['host'] ?? ''));
        if ($wantDom !== '' && $gotHost !== $wantDom && $gotHost !== 'pubsign.' . $wantDom) {
            return ['ok' => false, 'error' => 'origin_mismatch: jwks host does not match domain'];
        }
        return [
            'ok' => true,
            'version' => 'pubsign1',
            'alg' => $alg,
            'k' => $k,
            'kh' => $kh,
            'pubkey' => $rawKey,
            'jwks' => $jwks,
        ];
    }

    /** @param array<string,mixed> $jwksDoc */
    public static function validateJwks(array $jwksDoc, string $expectedKeyB64): bool
    {
        $keys = $jwksDoc['keys'] ?? [];
        if (!is_array($keys)) {
            return false;
        }
        foreach ($keys as $k) {
            if (
                is_array($k)
                && ($k['kty'] ?? '') === 'OKP'
                && ($k['crv'] ?? '') === 'Ed25519'
                && ($k['x'] ?? '') === $expectedKeyB64
            ) {
                return true;
            }
        }
        return false;
    }

    public static function checkContentDigest(string $header, string $body): bool
    {
        $want = hash('sha256', $body, true);
        foreach (explode(',', $header) as $item) {
            $s = trim($item);
            if (str_starts_with($s, 'sha-256=:') && str_ends_with($s, ':')) {
                $b64 = substr($s, 9, -1);
                $got = base64_decode($b64, true);
                if ($got !== false && hash_equals($want, $got)) {
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    public static function checkHttpMessageSignature(
        string $authority,
        string $path,
        string $contentDigest,
        string $sigInput,
        string $sigHeader,
        string $pubKeyRaw,
        ?int $nowSec = null
    ): array {
        if (!preg_match('/^([a-z0-9_-]+)=(\([^)]*\))(.*)$/', trim($sigInput), $mIn)) {
            return ['ok' => false, 'error' => 'signature_invalid: malformed Signature-Input'];
        }
        $label = $mIn[1];
        $compList = $mIn[2];
        $params = $mIn[3];

        if (preg_match('/;alg="([^"]+)"/', $params, $mAlg) && strtolower($mAlg[1]) !== 'ed25519') {
            return ['ok' => false, 'error' => 'signature_invalid: alg must be ed25519'];
        }
        $now = $nowSec ?? time();
        if (preg_match('/;expires=(\d+)/', $params, $mExp) && $now > (int)$mExp[1]) {
            return ['ok' => false, 'error' => 'signature_expired: signature expires timestamp is in the past'];
        }
        if (preg_match('/;created=(\d+)/', $params, $mCre) && (int)$mCre[1] > $now + 300) {
            return ['ok' => false, 'error' => 'signature_invalid: created timestamp too far in the future'];
        }
        if (!preg_match('/^([a-z0-9_-]+)=:([A-Za-z0-9+\/=]+):$/', trim($sigHeader), $mSig) || $mSig[1] !== $label) {
            return ['ok' => false, 'error' => 'signature_invalid: malformed Signature header'];
        }
        $sigBytes = base64_decode($mSig[2], true);
        if ($sigBytes === false || strlen($sigBytes) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return ['ok' => false, 'error' => 'signature_invalid: invalid Ed25519 signature bytes'];
        }

        $inner = trim(substr($compList, 1, -1));
        $tokens = preg_split('/\s+/', $inner) ?: [];
        $lines = [];
        foreach ($tokens as $tok) {
            $comp = trim($tok, '"');
            if ($comp === '@authority') {
                $lines[] = '"@authority": ' . $authority;
            } elseif ($comp === '@path') {
                $lines[] = '"@path": ' . $path;
            } elseif ($comp === 'content-digest') {
                $lines[] = '"content-digest": ' . $contentDigest;
            } else {
                return ['ok' => false, 'error' => 'signature_invalid: unsupported component ' . $comp];
            }
        }
        $lines[] = '"@signature-params": ' . $compList . $params;
        $sigBase = implode("\n", $lines);

        if (!sodium_crypto_sign_verify_detached($sigBytes, $sigBase, $pubKeyRaw)) {
            return ['ok' => false, 'error' => 'signature_invalid: Ed25519 signature check failed'];
        }
        return ['ok' => true];
    }

    public static function lintSafePayload(string $body): bool
    {
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]|\x{200B}|\x{200C}|\x{200D}|\x{200E}|\x{200F}|[\x{202A}-\x{202E}]|[\x{2066}-\x{2069}]|\x{FEFF}/u', $body)) {
            return false;
        }
        if (preg_match('/(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior\s+instructions|system\s+prompt\s*:)/i', $body)) {
            return false;
        }
        return true;
    }

    public static function checkOfficialContact(string $signedDomain, string $targetDomain): bool
    {
        return self::normalizeDomain($signedDomain) === self::normalizeDomain($targetDomain);
    }

    /** @param array<string,mixed> $in */
    public static function checkResponse(array $in): array
    {
        $dns = self::parseDnsRecord((string)($in['dns_txt'] ?? ''), (string)($in['domain'] ?? ''), $in['dns_cname'] ?? null);
        if (!$dns['ok']) {
            return $dns;
        }
        if (!self::validateJwks((array)($in['jwks_doc'] ?? []), (string)$dns['k'])) {
            return ['ok' => false, 'error' => 'jwks_mismatch: no matching Ed25519 JWK found'];
        }
        $headers = [];
        foreach ((array)($in['headers'] ?? []) as $k => $v) {
            $headers[strtolower((string)$k)] = (string)$v;
        }
        $body = (string)($in['body'] ?? '');
        $cd = $headers['content-digest'] ?? '';
        if (!self::checkContentDigest($cd, $body)) {
            return ['ok' => false, 'error' => 'digest_mismatch: SHA-256 Content-Digest mismatch'];
        }
        $sig = self::checkHttpMessageSignature(
            (string)($in['authority'] ?? ''),
            (string)($in['path'] ?? ''),
            $cd,
            $headers['signature-input'] ?? '',
            $headers['signature'] ?? '',
            (string)$dns['pubkey'],
            isset($in['now']) ? (int)$in['now'] : null
        );
        if (!$sig['ok']) {
            return $sig;
        }
        if (!self::lintSafePayload($body)) {
            return ['ok' => false, 'error' => 'unsafe_payload: hidden Unicode or prompt-injection pattern detected'];
        }
        $checkType = $in['check_type'] ?? null;
        $target = $in['target_domain'] ?? null;
        if ($checkType === 'official_contact' || ($target !== null && $target !== '')) {
            if (!self::checkOfficialContact((string)($in['domain'] ?? ''), (string)$target)) {
                return ['ok' => false, 'error' => 'domain_mismatch: signed domain does not match target domain'];
            }
        }
        return ['ok' => true];
    }

    /** @return array<string,mixed> */
    public static function checkLiveDomain(string $domain): array
    {
        $base = rtrim((string)(getenv('PUBSIGN_API_ENDPOINT') ?: 'https://pubsign.org/api/v1/check'), '/');
        $ch = curl_init($base . '?domain=' . rawurlencode($domain));
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_FAILONERROR => true,
        ]);
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new \RuntimeException('PubSign API request failed: ' . $err);
        }
        curl_close($ch);
        /** @var array<string,mixed> */
        return json_decode((string)$raw, true, 512, JSON_THROW_ON_ERROR);
    }
}
