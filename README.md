# `pubsign-php` (Official PHP SDK)

Zero-dependency PHP 8.1+ reference checker for **Public Sign (`_pubsign`) v1** using built-in `ext-sodium` (Ed25519), `hash('sha256')` (RFC 9530), and `ext-curl` (IETF `draft-heggie-pubsign-01`).

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Core Spec & Conformance Suite:** [pubsign/pubsign](https://github.com/pubsign/pubsign)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01` to `POS-02`, `NEG-01` to `NEG-08`, including IDNA2008 Punycode homograph protection)
- **License:** [Apache-2.0](https://github.com/pubsign/pubsign-php/blob/main/LICENSE)

## Install

```bash
composer require pubsign/pubsign
```

## Quick Start

### Check a Live Domain

```php
<?php
use PubSign\PubSign;

$res = PubSign::checkLiveDomain('pubsign.org');
var_dump($res['ok'], $res['dnssec_ad'], $res['kid']);
```

### Offline Cryptographic Check (Zero Network Calls)

```php
<?php
use PubSign\PubSign;

$res = PubSign::checkResponse([
    'domain' => 'example.com',
    'dns_txt' => $dnsTxt,
    'jwks_doc' => $jwksDoc,
    'authority' => 'example.com',
    'path' => '/.well-known/pubsign',
    'headers' => $headers,
    'body' => $bodyBytes,
]);
var_dump($res['ok']);
```

## Run Conformance Tests

```bash
php tests/conformance.php
```
