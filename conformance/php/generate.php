<?php

// Runs every case in ../cases through pragmarx/google2fa (v9.1.0) and writes ../fixtures/<group>.json
// with a provenance header.

declare(strict_types=1);

use PragmaRX\Google2FA\Exceptions\IncompatibleWithGoogleAuthenticatorException;
use PragmaRX\Google2FA\Exceptions\InvalidAlgorithmException;
use PragmaRX\Google2FA\Exceptions\InvalidCharactersException;
use PragmaRX\Google2FA\Exceptions\SecretKeyTooShortException;
use PragmaRX\Google2FA\Google2FA;

require __DIR__ . '/vendor/autoload.php';

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$files = glob($casesDir . '/*.json') ?: [];
sort($files);

foreach ($files as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = ['id' => $case['id'], 'out' => dispatch($case)];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n"
    );
}

/** @param array<string, mixed> $case */
function makeEngine(array $case): Google2FA
{
    $g2fa = new Google2FA();
    if (isset($case['algorithm'])) {
        $g2fa->setAlgorithm($case['algorithm']);
    }
    if (isset($case['digits'])) {
        $g2fa->setOneTimePasswordLength((int) $case['digits']);
    }
    if (isset($case['period'])) {
        $g2fa->setKeyRegeneration((int) $case['period']);
    }
    if (isset($case['window'])) {
        $g2fa->setWindow((int) $case['window']);
    }
    if (array_key_exists('enforce_ga', $case)) {
        $g2fa->setEnforceGoogleAuthenticatorCompatibility((bool) $case['enforce_ga']);
    }
    return $g2fa;
}

/** @param array<string, mixed> $case */
function dispatch(array $case): mixed
{
    try {
        $g2fa = makeEngine($case);
        return match ($case['fn']) {
            'oath_totp' => $g2fa->oathTotp(
                (string) $case['secret'],
                isset($case['unix_secs'])
                    ? intdiv((int) $case['unix_secs'], $g2fa->getKeyRegeneration())
                    : (int) $case['counter']
            ),
            'oath_truncate' => $g2fa->oathTruncate((string) hex2bin((string) $case['hash_hex'])),
            'to_base32' => $g2fa->toBase32(
                isset($case['input_hex'])
                    ? (string) hex2bin((string) $case['input_hex'])
                    : (string) $case['input']
            ),
            'base32_decode' => bin2hex($g2fa->base32Decode((string) $case['secret'])),
            'remove_invalid_chars' => $g2fa->removeInvalidChars((string) $case['input']),
            'verify_key' => $g2fa->verifyKey(
                (string) $case['secret'],
                (string) $case['code'],
                array_key_exists('call_window', $case) ? $case['call_window'] : null,
                isset($case['unix_secs'])
                    ? intdiv((int) $case['unix_secs'], $g2fa->getKeyRegeneration())
                    : (int) $case['counter']
            ),
            'verify' => $g2fa->verify(
                (string) $case['code'],
                (string) $case['secret'],
                array_key_exists('call_window', $case) ? $case['call_window'] : null,
                (int) $case['counter']
            ),
            'verify_key_newer' => $g2fa->verifyKeyNewer(
                (string) $case['secret'],
                (string) $case['code'],
                array_key_exists('old_timestamp', $case) ? $case['old_timestamp'] : null,
                array_key_exists('call_window', $case) ? $case['call_window'] : null,
                isset($case['unix_secs'])
                    ? intdiv((int) $case['unix_secs'], $g2fa->getKeyRegeneration())
                    : (int) $case['counter']
            ),
            'get_qr_code_url' => $g2fa->getQRCodeUrl(
                (string) $case['company'],
                (string) $case['holder'],
                (string) $case['secret']
            ),
            'set_algorithm' => $g2fa->setAlgorithm((string) $case['set_algorithm'])->getAlgorithm(),
            default => throw new InvalidArgumentException("unknown fn {$case['fn']}"),
        };
    } catch (SecretKeyTooShortException) {
        return ['error' => 'secret_key_too_short'];
    } catch (InvalidCharactersException) {
        return ['error' => 'invalid_characters'];
    } catch (IncompatibleWithGoogleAuthenticatorException) {
        return ['error' => 'incompatible_with_google_authenticator'];
    } catch (InvalidAlgorithmException) {
        return ['error' => 'invalid_algorithm'];
    }
}
