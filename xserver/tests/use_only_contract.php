<?php
declare(strict_types=1);

use KeyVault\XServer\ApiException;
use KeyVault\XServer\Security;
use KeyVault\XServer\Validator;

require dirname(__DIR__) . '/src/autoload.php';

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function expectInvalid(callable $action, string $message): void
{
    try {
        $action();
        throw new RuntimeException($message);
    } catch (ApiException $error) {
        assertTrue($error->status === 400, $message . ' status=' . $error->status);
        assertTrue($error->errorCode === 'INVALID_REQUEST', $message . ' code=' . $error->errorCode);
    }
}

$p256 = Security::base64Url("\x04" . str_repeat('A', 64));
$salt = Security::base64Url(str_repeat('s', 32));
$nonce = Security::base64Url(str_repeat('n', 12));
$cipher = Security::base64Url(str_repeat('c', 32));
$digest = hash('sha256', str_repeat('c', 32));
$shareId = '11111111-1111-4111-8111-111111111111';
$ownerId = '22222222-2222-4222-8222-222222222222';
$recipientId = '33333333-3333-4333-8333-333333333333';
$entryRef = '44444444-4444-4444-8444-444444444444';
$deviceId = '55555555-5555-4555-8555-555555555555';
$fillKeyId = '66666666-6666-4666-8666-666666666666';
$created = '2026-09-12T11:21:55.000Z';

$share = [
    'schema_version' => 2,
    'share_id' => $shareId,
    'owner_user_id' => $ownerId,
    'recipient_user_id' => $recipientId,
    'scope_kind' => 'entry',
    'scope_root_id' => 'owner-entry-1',
    'access_mode' => 'use_only',
    'created_at' => $created,
    'revoked_at' => null,
    'revision' => 1,
];
$parsedShare = Validator::useOnlyShare($share);
assertTrue($parsedShare['access_mode'] === 'use_only' && $parsedShare['schema_version'] === 2,
    'UseOnlyShareV2 must keep exact access_mode and version.');
$shareNoMillis = $share;
$shareNoMillis['created_at'] = '2026-09-12T11:21:55Z';
assertTrue(Validator::useOnlyShare($shareNoMillis)['created_at'] === '2026-09-12T11:21:55Z',
    'UseOnlyShareV2 created_at must accept UTC RFC3339 without fractional seconds.');
expectInvalid(function () use ($share): void {
    $bad = $share;
    $bad['created_at'] = '2026-09-12T11:21:55+09:00';
    Validator::useOnlyShare($bad);
}, 'Non-UTC created_at must be rejected.');

$catalog = [
    'schema_version' => 1,
    'share_id' => $shareId,
    'entry_ref' => $entryRef,
    'display_title' => '社内ポータル',
    'category_path' => '業務/ポータル',
    'allowed_origins' => ['https://portal.example.test'],
    'access_mode' => 'use_only',
    'usable' => true,
    'revision' => 1,
];
$parsedCatalog = Validator::useOnlyCatalogEntry($catalog);
assertTrue($parsedCatalog['entry_ref'] === $entryRef && $parsedCatalog['allowed_origins'] === ['https://portal.example.test'],
    'Catalog must keep opaque entry_ref and HTTPS origins.');

$capsule = [
    'schema_version' => 1,
    'share_id' => $shareId,
    'entry_ref' => $entryRef,
    'recipient_device_id' => $deviceId,
    'device_fill_key_id' => $fillKeyId,
    'capsule_revision' => 1,
    'algorithm' => 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    'sender_public_key' => $p256,
    'salt' => $salt,
    'nonce' => $nonce,
    'ciphertext' => $cipher,
    'ciphertext_sha256' => $digest,
];
$parsedCapsule = Validator::useOnlyCapsule($capsule);
assertTrue($parsedCapsule['algorithm'] === 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    'Capsule algorithm must stay on the pairing wire name.');

$fill = Validator::deviceFillKey([
    'operation_id' => '77777777-7777-4777-8777-777777777777',
    'device_fill_key_id' => $fillKeyId,
    'key_generation' => 1,
    'algorithm' => 'ECDH-P256',
    'public_key_base64url' => $p256,
]);
assertTrue($fill['key_generation'] === 1, 'Fill-key generation 1 must be accepted.');

expectInvalid(function () use ($share): void {
    $bad = $share;
    $bad['readable'] = true;
    Validator::useOnlyShare($bad);
}, 'Unknown UseOnlyShareV2 keys must be rejected.');

expectInvalid(function () use ($catalog): void {
    $bad = $catalog;
    $bad['username'] = 'alice';
    Validator::useOnlyCatalogEntry($bad);
}, 'Catalog username must be rejected.');

expectInvalid(function () use ($catalog): void {
    $bad = $catalog;
    $bad['password'] = 'secret';
    Validator::useOnlyCatalogEntry($bad);
}, 'Catalog password must be rejected.');

expectInvalid(function () use ($share): void {
    Validator::assertNoSecretMaterial(['vault_password' => 'x', 'nested' => ['.kvkey' => 'y']]);
}, 'Vault password and .kvkey must be rejected.');

expectInvalid(function () use ($catalog): void {
    $bad = $catalog;
    $bad['allowed_origins'] = ['https://portal.example.test/path'];
    Validator::useOnlyCatalogEntry($bad);
}, 'Origin with a path must be rejected.');

expectInvalid(function () use ($catalog): void {
    $bad = $catalog;
    $bad['allowed_origins'] = ['http://portal.example.test'];
    Validator::useOnlyCatalogEntry($bad);
}, 'HTTP origin must be rejected.');

expectInvalid(function () use ($capsule, $digest): void {
    $bad = $capsule;
    $bad['ciphertext_sha256'] = str_repeat('0', 64);
    Validator::useOnlyCapsule($bad);
}, 'Mismatched ciphertext_sha256 must be rejected.');

expectInvalid(function () use ($share): void {
    $bad = $share;
    $bad['access_mode'] = 'legacy_readable';
    Validator::useOnlyShare($bad);
}, 'Non-use_only access_mode must be rejected.');

expectInvalid(function () use ($fillKeyId, $p256): void {
    Validator::deviceFillKey([
        'operation_id' => '77777777-7777-4777-8777-777777777777',
        'device_fill_key_id' => $fillKeyId,
        'key_generation' => 1,
        'algorithm' => 'ECDH-P256',
        'public_key_base64url' => $p256,
        'private_key' => 'no',
    ]);
}, 'Fill-key private material must be rejected.');

fwrite(STDOUT, "use_only_contract ok\n");
