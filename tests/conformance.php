<?php
// SPDX-License-Identifier: Apache-2.0
declare(strict_types=1);

require_once __DIR__ . '/../src/PubSign.php';

use PubSign\PubSign;

$raw = file_get_contents(__DIR__ . '/../conformance/vectors.json');
if ($raw === false) {
    fwrite(STDERR, "Failed to read conformance/vectors.json\n");
    exit(1);
}
$suite = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
$vectors = $suite['vectors'] ?? [];
if (count($vectors) !== 10) {
    fwrite(STDERR, "Expected 10 golden vectors, got " . count($vectors) . "\n");
    exit(1);
}

$passed = 0;
foreach ($vectors as $v) {
    $res = PubSign::checkResponse($v);
    $expected = (bool)$v['expected_ok'];
    if ($res['ok'] !== $expected) {
        fwrite(STDERR, sprintf(
            "FAIL %s (%s): got ok=%s (err=%s), want ok=%s\n",
            $v['id'],
            $v['description'],
            $res['ok'] ? 'true' : 'false',
            $res['error'] ?? 'none',
            $expected ? 'true' : 'false'
        ));
        exit(1);
    }
    $passed++;
    echo "PASS {$v['id']}: {$v['description']}\n";
}

echo "\nAll {$passed}/10 Golden Conformance Vectors passed.\n";
