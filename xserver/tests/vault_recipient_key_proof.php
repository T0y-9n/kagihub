<?php
declare(strict_types=1);

use KeyVault\XServer\Security;
use KeyVault\XServer\VaultRecipientKeyProof;

require dirname(__DIR__) . '/src/autoload.php';

function requireResult(bool $result, string $description): void
{
    if (!$result) throw new RuntimeException($description);
}

$signing = sodium_crypto_sign_keypair();
$public = Security::base64Url(sodium_crypto_sign_publickey($signing));
$receiver = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$point = openssl_pkey_get_details($receiver)['ec'];
$claim = [
    'organizationId' => Security::uuidV4(),
    'userId' => Security::uuidV4(),
    'deviceId' => Security::uuidV4(),
    'signingKeyId' => Security::uuidV4(),
    'signingGeneration' => 1,
    'recipientGeneration' => 1,
    'recipientPublicKey' => Security::base64Url("\x04" .
        str_pad($point['x'], 32, "\0", STR_PAD_LEFT) . str_pad($point['y'], 32, "\0", STR_PAD_LEFT)),
];
$sign = static function (array $value, string $purpose = 'key-vault/vault-recipient-key/v1') use ($signing): string {
    $bytes = json_encode([
        $purpose, $value['organizationId'], $value['userId'], $value['deviceId'], $value['signingKeyId'],
        $value['signingGeneration'], $value['recipientGeneration'], $value['recipientPublicKey'],
    ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    return Security::base64Url(sodium_crypto_sign_detached($bytes, sodium_crypto_sign_secretkey($signing)));
};

$proof = $sign($claim);
$trusted = array_intersect_key($claim, array_flip(['organizationId', 'userId', 'deviceId', 'signingKeyId', 'signingGeneration']));
$trusted['signingPublicKey'] = $public;
requireResult(VaultRecipientKeyProof::verify($claim, $proof, $trusted), 'valid proof rejected');
foreach (['organizationId', 'userId', 'deviceId', 'signingKeyId', 'signingGeneration'] as $field) {
    $changed = array_replace($claim, [$field => $field === 'signingGeneration' ? 2 : Security::uuidV4()]);
    requireResult(!VaultRecipientKeyProof::verify($changed, $sign($changed), $trusted), "wrong binding accepted: $field");
}
$changed = array_replace($claim, ['recipientGeneration' => 2]);
requireResult(!VaultRecipientKeyProof::verify($changed, $proof, $trusted), 'substituted generation accepted');
$invalid = array_replace($claim, ['recipientPublicKey' => Security::base64Url("\x04" . str_repeat("\0", 64))]);
requireResult(!VaultRecipientKeyProof::verify($invalid, $sign($invalid), $trusted), 'invalid point accepted');
requireResult(!VaultRecipientKeyProof::verify($claim, $sign($claim, 'key-vault/use-only-fill-key/v1'), $trusted),
    'different proof purpose accepted');
echo "Vault recipient key proof OK\n";
